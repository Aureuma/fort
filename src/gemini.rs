//! Gemini (Google AI Studio) API key issuance.
//!
//! Fort holds a Google minter credential in the safe (under policy scopes)
//! and mints Google Cloud API keys through the API Keys v2 API:
//! create (long-running operation) -> poll until done -> `getKeyString` once.
//! The stored credential may be a raw OAuth2 access token, a service
//! account JSON key, or an authorized-user JSON credential; the latter
//! two are exchanged for a fresh access token (cached in process until
//! shortly before expiry). See `resolve_bearer`.
//!
//! Issued key values are returned once to the caller and are never stored by
//! Fort. Rotation guidance is advisory only: API keys do not expire, so the
//! configured rotation interval is reported to callers but is NOT
//! platform-enforced.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_GEMINI_API_BASE: &str = "https://apikeys.googleapis.com";
const POLL_ATTEMPTS: u32 = 30;
const POLL_DELAY: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct GeminiError {
    pub status: u16,
    pub detail: String,
}

#[derive(Debug)]
pub struct IssuedKey {
    /// Full resource name, e.g. `projects/p/locations/global/keys/abc123`.
    pub name: String,
    /// Key value. Returned once; Fort never stores it.
    pub key_string: String,
}

#[derive(Debug, Clone)]
pub struct KeySummary {
    pub name: String,
    pub display_name: String,
    /// True when Google reports the key as soft-deleted: the GET returns the
    /// key WITH a deleteTime marker (and usually state DELETED) instead of 404
    /// until the ~30-day purge. Such keys are revoked and must not validate.
    pub deleted: bool,
}

/// True when an API Keys v2 key payload carries soft-delete markers: a
/// non-empty deleteTime, or a state of DELETED (case-insensitive).
pub fn is_deleted_key(payload: &serde_json::Value) -> bool {
    if payload
        .get("deleteTime")
        .and_then(|value| value.as_str())
        .is_some_and(|value| !value.trim().is_empty())
    {
        return true;
    }
    payload
        .get("state")
        .and_then(|value| value.as_str())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("DELETED"))
}

/// Rejects `ttl_seconds` for Gemini keys: they do not expire, so a TTL is
/// meaningless. Rotation every `rotation_days` is advisory only and NOT
/// platform-enforced.
pub fn reject_ttl_seconds(
    ttl_seconds: &Option<serde_json::Value>,
    rotation_days: u64,
) -> Result<(), GeminiError> {
    if ttl_seconds.is_some() {
        return Err(GeminiError {
            status: 400,
            detail: format!(
                "ttl_seconds is not supported for gemini keys: keys do not expire; rotate every {rotation_days} days (advisory only, NOT platform-enforced)"
            ),
        });
    }
    Ok(())
}

/// Detail for a `getKeyString` failure after the key was created: the key
/// exists and its value was never returned, so it must be deleted or rotated
/// by hand.
pub fn key_string_failure_detail(key_name: &str, cause: &str) -> String {
    format!(
        "created key {key_name} but getKeyString failed ({cause}); the value was never returned: delete or rotate {key_name} by hand"
    )
}

fn api_client() -> Result<reqwest::blocking::Client, GeminiError> {
    reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|error| GeminiError {
            status: 500,
            detail: error.to_string(),
        })
}

fn api_base_url(api_base: &str) -> Result<String, GeminiError> {
    let base = api_base.trim().trim_end_matches('/').to_string();
    if base.is_empty() {
        return Err(GeminiError {
            status: 500,
            detail: "gemini api base is empty".to_string(),
        });
    }
    Ok(base)
}

fn provider_error(status: u16, payload: &serde_json::Value) -> GeminiError {
    let detail = payload
        .get("error")
        .and_then(|error| error.get("message"))
        .and_then(|message| message.as_str())
        .unwrap_or("google rejected the request")
        .to_string();
    GeminiError { status, detail }
}

const DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const ACCESS_TOKEN_SCOPE: &str = "https://www.googleapis.com/auth/cloud-platform";
const TOKEN_CACHE_SKEW: Duration = Duration::from_secs(60);

fn token_cache() -> &'static Mutex<HashMap<String, (String, Instant)>> {
    static CACHE: LazyLock<Mutex<HashMap<String, (String, Instant)>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    &CACHE
}

fn cached_access_token(key: &str) -> Option<String> {
    let cache = token_cache()
        .lock()
        .expect("gemini token cache lock poisoned");
    cache
        .get(key)
        .filter(|(_, expires_at)| *expires_at > Instant::now())
        .map(|(token, _)| token.clone())
}

fn cache_access_token(key: String, token: String, expires_in_secs: u64) {
    let ttl = Duration::from_secs(expires_in_secs).saturating_sub(TOKEN_CACHE_SKEW);
    let expires_at = Instant::now() + ttl;
    let mut cache = token_cache()
        .lock()
        .expect("gemini token cache lock poisoned");
    cache.insert(key, (token, expires_at));
}

/// Resolves the stored minter credential to a Google OAuth2 access token.
///
/// Stored values come in three shapes:
/// - a raw OAuth2 access token (`ya29.…`): used as-is (it expires within
///   the hour, so stored plaintext tokens go stale — see S07-16),
/// - a service-account JSON key (`client_email` + `private_key`):
///   exchanged via a signed JWT bearer grant,
/// - an authorized-user JSON credential (`client_id` + `client_secret`
///   + `refresh_token`): exchanged via the refresh-token grant.
///
/// Exchanged tokens are cached in process until shortly before expiry.
pub fn resolve_bearer(stored: &str) -> Result<String, GeminiError> {
    let stored = stored.trim();
    if !stored.starts_with('{') {
        return Ok(stored.to_string());
    }
    let parsed: serde_json::Value = serde_json::from_str(stored).map_err(|error| GeminiError {
        status: 500,
        detail: format!("gemini minter credential JSON is invalid: {error}"),
    })?;
    let field = |name: &str| {
        parsed
            .get(name)
            .and_then(|value| value.as_str())
            .filter(|value| !value.trim().is_empty())
            .map(str::to_string)
    };
    let token_uri = field("token_uri").unwrap_or_else(|| DEFAULT_TOKEN_URI.to_string());
    if let (Some(email), Some(private_key)) = (field("client_email"), field("private_key")) {
        if let Some(token) = cached_access_token(&email) {
            return Ok(token);
        }
        let (token, expires_in) = exchange_service_account_token(&email, &private_key, &token_uri)?;
        cache_access_token(email, token.clone(), expires_in);
        return Ok(token);
    }
    if let (Some(client_id), Some(client_secret), Some(refresh_token)) = (
        field("client_id"),
        field("client_secret"),
        field("refresh_token"),
    ) {
        let cache_key = format!("refresh:{client_id}");
        if let Some(token) = cached_access_token(&cache_key) {
            return Ok(token);
        }
        let (token, expires_in) =
            exchange_refresh_token(&client_id, &client_secret, &refresh_token, &token_uri)?;
        cache_access_token(cache_key, token.clone(), expires_in);
        return Ok(token);
    }
    Err(GeminiError {
        status: 500,
        detail: "gemini minter credential JSON must be a service account key \
                 (client_email + private_key) or an authorized-user credential \
                 (client_id + client_secret + refresh_token)"
            .to_string(),
    })
}

fn token_exchange_error(status: u16, payload: &serde_json::Value) -> GeminiError {
    let detail = payload
        .get("error_description")
        .and_then(|value| value.as_str())
        .or_else(|| payload.get("error").and_then(|value| value.as_str()))
        .unwrap_or("token exchange failed")
        .to_string();
    GeminiError { status, detail }
}

fn post_token_form(
    token_uri: &str,
    form: &[(&str, &str)],
) -> Result<serde_json::Value, GeminiError> {
    let client = api_client()?;
    let response = client
        .post(token_uri)
        .form(form)
        .send()
        .map_err(|error| GeminiError {
            status: 502,
            detail: format!("token request failed: {error}"),
        })?;
    let status = response.status().as_u16();
    let payload: serde_json::Value = response.json().unwrap_or(serde_json::Value::Null);
    if !(200..300).contains(&status) {
        return Err(token_exchange_error(status, &payload));
    }
    Ok(payload)
}

fn access_token_from(payload: &serde_json::Value) -> Result<(String, u64), GeminiError> {
    let token = payload
        .get("access_token")
        .and_then(|value| value.as_str())
        .filter(|value| !value.is_empty())
        .ok_or_else(|| GeminiError {
            status: 502,
            detail: "token endpoint response missing access_token".to_string(),
        })?
        .to_string();
    let expires_in = payload
        .get("expires_in")
        .and_then(|value| value.as_u64())
        .unwrap_or(3600);
    Ok((token, expires_in))
}

fn exchange_service_account_token(
    email: &str,
    private_key_pem: &str,
    token_uri: &str,
) -> Result<(String, u64), GeminiError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| GeminiError {
            status: 500,
            detail: format!("system clock before epoch: {error}"),
        })?
        .as_secs();
    let claims = serde_json::json!({
        "iss": email,
        "scope": ACCESS_TOKEN_SCOPE,
        "aud": token_uri,
        "exp": now + 3600,
        "iat": now,
    });
    let key =
        jsonwebtoken::EncodingKey::from_rsa_pem(private_key_pem.as_bytes()).map_err(|error| {
            GeminiError {
                status: 500,
                detail: format!("invalid service account private key: {error}"),
            }
        })?;
    let assertion = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256),
        &claims,
        &key,
    )
    .map_err(|error| GeminiError {
        status: 500,
        detail: format!("sign service account assertion: {error}"),
    })?;
    let payload = post_token_form(
        token_uri,
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", &assertion),
        ],
    )?;
    access_token_from(&payload)
}

fn exchange_refresh_token(
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
    token_uri: &str,
) -> Result<(String, u64), GeminiError> {
    let payload = post_token_form(
        token_uri,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("refresh_token", refresh_token),
        ],
    )?;
    access_token_from(&payload)
}

fn provider_post(
    api_base: &str,
    bearer: &str,
    path: &str,
    body: &serde_json::Value,
) -> Result<serde_json::Value, GeminiError> {
    let base = api_base_url(api_base)?;
    let bearer = resolve_bearer(bearer)?;
    let client = api_client()?;
    let response = client
        .post(format!("{base}{path}"))
        .bearer_auth(bearer)
        .json(body)
        .send()
        .map_err(|error| GeminiError {
            status: 502,
            detail: format!("google request failed: {error}"),
        })?;
    let status = response.status().as_u16();
    let payload: serde_json::Value = response.json().unwrap_or(serde_json::Value::Null);
    if !(200..300).contains(&status) {
        return Err(provider_error(status, &payload));
    }
    Ok(payload)
}

fn provider_get(
    api_base: &str,
    bearer: &str,
    path: &str,
) -> Result<serde_json::Value, GeminiError> {
    let base = api_base_url(api_base)?;
    let bearer = resolve_bearer(bearer)?;
    let client = api_client()?;
    let response = client
        .get(format!("{base}{path}"))
        .bearer_auth(bearer)
        .send()
        .map_err(|error| GeminiError {
            status: 502,
            detail: format!("google request failed: {error}"),
        })?;
    let status = response.status().as_u16();
    let payload: serde_json::Value = response.json().unwrap_or(serde_json::Value::Null);
    if !(200..300).contains(&status) {
        return Err(provider_error(status, &payload));
    }
    Ok(payload)
}

fn provider_delete(
    api_base: &str,
    bearer: &str,
    path: &str,
) -> Result<serde_json::Value, GeminiError> {
    let base = api_base_url(api_base)?;
    let bearer = resolve_bearer(bearer)?;
    let client = api_client()?;
    let response = client
        .delete(format!("{base}{path}"))
        .bearer_auth(bearer)
        .send()
        .map_err(|error| GeminiError {
            status: 502,
            detail: format!("google request failed: {error}"),
        })?;
    let status = response.status().as_u16();
    let payload: serde_json::Value = response.json().unwrap_or(serde_json::Value::Null);
    if !(200..300).contains(&status) {
        return Err(provider_error(status, &payload));
    }
    Ok(payload)
}

/// Normalizes a caller-supplied key reference to a full resource name.
pub fn key_resource(project: &str, key_name: &str) -> Result<String, GeminiError> {
    let key_name = key_name.trim();
    if key_name.is_empty() {
        return Err(GeminiError {
            status: 400,
            detail: "key_name is required".to_string(),
        });
    }
    if key_name.starts_with("projects/") {
        return Ok(key_name.to_string());
    }
    let project = project.trim();
    if project.is_empty() {
        return Err(GeminiError {
            status: 500,
            detail: "gemini project id is not configured".to_string(),
        });
    }
    Ok(format!(
        "projects/{project}/locations/global/keys/{key_name}"
    ))
}

/// Blocking call: POST /v2/projects/{project}/locations/global/keys.
/// Returns the long-running operation name.
pub fn create_key(
    api_base: &str,
    bearer: &str,
    project: &str,
    display_name: &str,
) -> Result<String, GeminiError> {
    if display_name.trim().is_empty() {
        return Err(GeminiError {
            status: 400,
            detail: "display_name is required".to_string(),
        });
    }
    let path = format!("/v2/projects/{}/locations/global/keys", project.trim());
    let payload = provider_post(
        api_base,
        bearer,
        &path,
        &serde_json::json!({ "displayName": display_name.trim() }),
    )?;
    if payload.get("done").and_then(|done| done.as_bool()) == Some(true)
        && let Some(name) = payload
            .get("response")
            .and_then(|response| response.get("name"))
            .and_then(|name| name.as_str())
    {
        return Ok(name.to_string());
    }
    payload
        .get("name")
        .and_then(|name| name.as_str())
        .map(str::to_string)
        .ok_or_else(|| GeminiError {
            status: 502,
            detail: "unexpected google response: missing operation name".to_string(),
        })
}

/// Blocking call: GET /v2/{operation}. Polls until done and returns the
/// created key resource name.
pub fn poll_operation_key(
    api_base: &str,
    bearer: &str,
    operation: &str,
) -> Result<String, GeminiError> {
    let path = format!("/v2/{operation}");
    for _ in 0..POLL_ATTEMPTS {
        let payload = provider_get(api_base, bearer, &path)?;
        if payload.get("done").and_then(|done| done.as_bool()) == Some(true) {
            if let Some(error) = payload.get("error") {
                let message = error
                    .get("message")
                    .and_then(|message| message.as_str())
                    .unwrap_or("google key creation failed");
                return Err(GeminiError {
                    status: 502,
                    detail: message.to_string(),
                });
            }
            if let Some(name) = payload
                .get("response")
                .and_then(|response| response.get("name"))
                .and_then(|name| name.as_str())
            {
                return Ok(name.to_string());
            }
            return Err(GeminiError {
                status: 502,
                detail: "unexpected google response: operation finished without a key".to_string(),
            });
        }
        std::thread::sleep(POLL_DELAY);
    }
    Err(GeminiError {
        status: 502,
        detail: format!(
            "timed out waiting for google operation {operation}; the key may have been created — list keys and check by displayName, then delete it by hand if needed"
        ),
    })
}

/// Blocking call: GET /v2/{key}/keyString. The value is readable only
/// through this method and is fetched exactly once per issuance.
pub fn get_key_string(
    api_base: &str,
    bearer: &str,
    key_resource: &str,
) -> Result<String, GeminiError> {
    let path = format!("/v2/{key_resource}/keyString");
    let payload = provider_get(api_base, bearer, &path)?;
    payload
        .get("keyString")
        .and_then(|value| value.as_str())
        .filter(|value| !value.trim().is_empty())
        .map(str::to_string)
        .ok_or_else(|| GeminiError {
            status: 502,
            detail: "unexpected google response: missing keyString".to_string(),
        })
}

/// Blocking mint -> poll -> getKeyString-once flow.
pub fn issue_key_once(
    api_base: &str,
    bearer: &str,
    project: &str,
    display_name: &str,
) -> Result<IssuedKey, GeminiError> {
    let operation = create_key(api_base, bearer, project, display_name)?;
    let name = if operation.starts_with("projects/") {
        operation
    } else {
        poll_operation_key(api_base, bearer, &operation)?
    };
    match get_key_string(api_base, bearer, &name) {
        Ok(key_string) => Ok(IssuedKey { name, key_string }),
        Err(error) => Err(GeminiError {
            status: 502,
            detail: key_string_failure_detail(&name, &error.detail),
        }),
    }
}

/// Blocking call: GET /v2/{key} metadata (never a key value).
pub fn get_key(
    api_base: &str,
    bearer: &str,
    key_resource: &str,
) -> Result<KeySummary, GeminiError> {
    let path = format!("/v2/{key_resource}");
    let payload = provider_get(api_base, bearer, &path)?;
    let name = payload
        .get("name")
        .and_then(|name| name.as_str())
        .unwrap_or(key_resource)
        .to_string();
    let display_name = payload
        .get("displayName")
        .and_then(|name| name.as_str())
        .unwrap_or_default()
        .to_string();
    Ok(KeySummary {
        name,
        display_name,
        deleted: is_deleted_key(&payload),
    })
}

/// Blocking call: GET /v2/projects/{project}/locations/global/keys (all pages).
/// Follows `nextPageToken` until exhausted so keys beyond the first page are
/// never silently dropped. A repeated token ends the loop defensively.
pub fn list_keys(
    api_base: &str,
    bearer: &str,
    project: &str,
) -> Result<Vec<KeySummary>, GeminiError> {
    const LIST_PAGE_SIZE: u32 = 100;
    let mut keys = Vec::new();
    let mut page_token = String::new();
    loop {
        let mut path = format!(
            "/v2/projects/{}/locations/global/keys?pageSize={LIST_PAGE_SIZE}",
            project.trim()
        );
        if !page_token.is_empty() {
            path.push_str("&pageToken=");
            path.push_str(&encode_query_value(&page_token));
        }
        let payload = provider_get(api_base, bearer, &path)?;
        if let Some(items) = payload.get("keys").and_then(|keys| keys.as_array()) {
            for item in items {
                let name = item
                    .get("name")
                    .and_then(|name| name.as_str())
                    .unwrap_or_default()
                    .to_string();
                if name.is_empty() {
                    continue;
                }
                let deleted = is_deleted_key(item);
                keys.push(KeySummary {
                    name,
                    display_name: item
                        .get("displayName")
                        .and_then(|name| name.as_str())
                        .unwrap_or_default()
                        .to_string(),
                    deleted,
                });
            }
        }
        let next = payload
            .get("nextPageToken")
            .and_then(|token| token.as_str())
            .unwrap_or_default();
        if next.is_empty() || next == page_token {
            break;
        }
        page_token = next.to_string();
    }
    Ok(keys)
}

/// Percent-encodes a query value (RFC 3986 unreserved set passes through)
/// without adding a dependency; page tokens are opaque and may carry
/// reserved characters.
fn encode_query_value(value: &str) -> String {
    const UNRESERVED: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if UNRESERVED.contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// Blocking call: DELETE /v2/{key}. The delete returns an operation; a
/// finished operation (or 200 with no operation) counts as deleted.
pub fn delete_key(api_base: &str, bearer: &str, key_resource: &str) -> Result<(), GeminiError> {
    let path = format!("/v2/{key_resource}");
    let payload = provider_delete(api_base, bearer, &path)?;
    if let Some(operation) = payload.get("name").and_then(|name| name.as_str())
        && !operation.starts_with("projects/")
    {
        poll_delete_operation(api_base, bearer, operation)?;
    }
    Ok(())
}

fn poll_delete_operation(api_base: &str, bearer: &str, operation: &str) -> Result<(), GeminiError> {
    let path = format!("/v2/{operation}");
    for _ in 0..POLL_ATTEMPTS {
        let payload = provider_get(api_base, bearer, &path)?;
        if payload.get("done").and_then(|done| done.as_bool()) == Some(true) {
            if let Some(error) = payload.get("error") {
                let message = error
                    .get("message")
                    .and_then(|message| message.as_str())
                    .unwrap_or("google key deletion failed");
                return Err(GeminiError {
                    status: 502,
                    detail: message.to_string(),
                });
            }
            return Ok(());
        }
        std::thread::sleep(POLL_DELAY);
    }
    Err(GeminiError {
        status: 502,
        detail: format!("timed out waiting for google operation {operation}"),
    })
}

/// Blocking rotate: issue a replacement, then delete the old key. The new
/// value is returned once; Fort never stores it.
pub fn rotate_key_once(
    api_base: &str,
    bearer: &str,
    project: &str,
    old_key_resource: &str,
    display_name: &str,
) -> Result<IssuedKey, GeminiError> {
    let issued = issue_key_once(api_base, bearer, project, display_name)?;
    if let Err(error) = delete_key(api_base, bearer, old_key_resource) {
        return Err(GeminiError {
            status: 502,
            detail: format!(
                "created replacement {} but failed to delete old key {} ({}); delete {} by hand",
                issued.name, old_key_resource, error.detail, old_key_resource
            ),
        });
    }
    Ok(issued)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    #[test]
    fn ttl_seconds_is_always_rejected() {
        let error =
            reject_ttl_seconds(&Some(serde_json::json!(3600)), 7).expect_err("ttl must fail");
        assert_eq!(error.status, 400);
        assert!(error.detail.contains("NOT platform-enforced"));
        assert!(reject_ttl_seconds(&None, 7).is_ok());
    }

    #[test]
    fn key_string_failure_names_key_and_remediation() {
        let detail = key_string_failure_detail("projects/p/locations/global/keys/k1", "boom");
        assert!(detail.contains("projects/p/locations/global/keys/k1"));
        assert!(detail.contains("delete or rotate"));
    }

    #[test]
    fn key_resource_accepts_full_or_short_names() {
        assert_eq!(
            key_resource("p", "projects/p/locations/global/keys/k1").unwrap(),
            "projects/p/locations/global/keys/k1"
        );
        assert_eq!(
            key_resource("p", "k1").unwrap(),
            "projects/p/locations/global/keys/k1"
        );
        assert_eq!(key_resource("p", "  ").unwrap_err().status, 400);
    }

    struct MockScript {
        requests: Arc<Mutex<Vec<(String, String)>>>,
    }

    /// Minimal hermetic mock of the API Keys v2 surface: create -> poll done
    /// -> getKeyString, plus list/get/delete.
    fn start_mock(
        expected_key_string: &'static str,
        fail_key_string: bool,
    ) -> (String, MockScript) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock gemini");
        let base = format!("http://{}", listener.local_addr().expect("mock addr"));
        let requests: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        std::thread::spawn(move || {
            // create, poll, getKeyString, get, list, delete, delete-poll
            for _ in 0..8 {
                let (mut stream, _) = listener.accept().expect("accept mock gemini");
                let mut raw = vec![0u8; 8192];
                let Ok(read) = stream.read(&mut raw) else {
                    break;
                };
                let head = String::from_utf8_lossy(&raw[..read]).to_string();
                let mut lines = head.lines();
                let start = lines.next().unwrap_or_default().to_string();
                let mut len = 0usize;
                for line in lines {
                    if line.trim().is_empty() {
                        break;
                    }
                    if let Some(rest) = line.strip_prefix("Content-Length:") {
                        len = rest.trim().parse().unwrap_or(0);
                    }
                }
                recorded
                    .lock()
                    .expect("lock")
                    .push((start.clone(), String::new()));
                let _ = len;
                let body = if start.starts_with("POST /v2/projects/p/locations/global/keys ") {
                    r#"{"name":"operations/op1","done":false}"#.to_string()
                } else if start.starts_with("GET /v2/operations/op1 ") {
                    r#"{"name":"operations/op1","done":true,"response":{"name":"projects/p/locations/global/keys/k1"}}"#.to_string()
                } else if start
                    .starts_with("GET /v2/projects/p/locations/global/keys/k1/keyString ")
                {
                    if fail_key_string {
                        let payload = r#"{"error":{"message":"permission denied"}}"#;
                        let head = format!(
                            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            payload.len()
                        );
                        let _ = stream.write_all(format!("{head}{payload}").as_bytes());
                        continue;
                    }
                    format!(r#"{{"keyString":"{expected_key_string}"}}"#)
                } else if start.starts_with("GET /v2/projects/p/locations/global/keys/k1 ") {
                    r#"{"name":"projects/p/locations/global/keys/k1","displayName":"fort-test"}"#
                        .to_string()
                } else if start.starts_with("GET /v2/projects/p/locations/global/keys?pageSize=")
                    || start.starts_with("GET /v2/projects/p/locations/global/keys ")
                    || start == "GET /v2/projects/p/locations/global/keys HTTP/1.1"
                {
                    r#"{"keys":[{"name":"projects/p/locations/global/keys/k1","displayName":"fort-test"}]}"#.to_string()
                } else if start.starts_with("DELETE /v2/projects/p/locations/global/keys/k1 ")
                    || start.starts_with("GET /v2/operations/del1 ")
                {
                    r#"{"name":"operations/del1","done":true}"#.to_string()
                } else {
                    let payload = r#"{"error":{"message":"not found"}}"#;
                    let head = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        payload.len()
                    );
                    let _ = stream.write_all(format!("{head}{payload}").as_bytes());
                    continue;
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(format!("{head}{body}").as_bytes());
            }
        });
        (base, MockScript { requests })
    }

    #[test]
    fn issue_flow_mints_polls_and_reads_value_once() {
        let (base, mock) = start_mock("AIzaMOCKVALUE", false);
        let issued = issue_key_once(&base, "sa-token", "p", "fort-test").expect("issue");
        assert_eq!(issued.name, "projects/p/locations/global/keys/k1");
        assert_eq!(issued.key_string, "AIzaMOCKVALUE");
        let seen: Vec<String> = mock
            .requests
            .lock()
            .expect("lock")
            .iter()
            .map(|(line, _)| line.clone())
            .collect();
        assert!(
            seen.iter()
                .filter(|line| line.contains("keyString"))
                .count()
                == 1,
            "keyString must be fetched exactly once: {seen:?}"
        );
        assert!(seen.iter().any(|line| line.contains("operations/op1")));
    }

    #[test]
    fn issue_flow_maps_key_string_failure_with_remediation() {
        let (base, _mock) = start_mock("AIzaMOCKVALUE", true);
        let error = issue_key_once(&base, "sa-token", "p", "fort-test").expect_err("must fail");
        assert_eq!(error.status, 502);
        assert!(error.detail.contains("projects/p/locations/global/keys/k1"));
        assert!(error.detail.contains("delete or rotate"));
    }

    #[test]
    fn list_and_get_never_return_values() {
        let (base, _mock) = start_mock("AIzaMOCKVALUE", false);
        let keys = list_keys(&base, "sa-token", "p").expect("list");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].name, "projects/p/locations/global/keys/k1");
        let summary =
            get_key(&base, "sa-token", "projects/p/locations/global/keys/k1").expect("get");
        assert_eq!(summary.display_name, "fort-test");
        delete_key(&base, "sa-token", "projects/p/locations/global/keys/k1").expect("delete");
    }

    #[test]
    fn get_key_reports_soft_deleted_keys() {
        // Google returns a soft-deleted key WITH a deleteTime instead of 404
        // until the ~30-day purge; Fort must surface that as deleted.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock gemini deleted");
        let base = format!("http://{}", listener.local_addr().expect("mock addr"));
        std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept mock gemini deleted");
            let mut raw = vec![0u8; 8192];
            let Ok(read) = stream.read(&mut raw) else {
                return;
            };
            let _ = String::from_utf8_lossy(&raw[..read]).to_string();
            let body = r#"{"name":"projects/p/locations/global/keys/k9","displayName":"revoked","deleteTime":"2026-11-25T01:00:00Z","state":"DELETED"}"#;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(format!("{head}{body}").as_bytes());
        });
        let summary =
            get_key(&base, "sa-token", "projects/p/locations/global/keys/k9").expect("get deleted");
        assert!(summary.deleted, "soft-deleted key must be reported deleted");
    }

    #[test]
    fn deleted_markers_cover_time_and_state() {
        assert!(!is_deleted_key(&serde_json::json!({"name": "k1"})));
        assert!(!is_deleted_key(
            &serde_json::json!({"name": "k1", "state": "ACTIVE"})
        ));
        assert!(is_deleted_key(
            &serde_json::json!({"name": "k1", "deleteTime": "2026-11-25T01:00:00Z"})
        ));
        assert!(is_deleted_key(
            &serde_json::json!({"name": "k1", "state": "deleted"})
        ));
        assert!(!is_deleted_key(
            &serde_json::json!({"name": "k1", "deleteTime": "   "})
        ));
    }

    #[test]
    fn list_follows_next_page_token_until_exhausted() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock gemini pages");
        let base = format!("http://{}", listener.local_addr().expect("mock addr"));
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().expect("accept mock gemini pages");
                let mut raw = vec![0u8; 8192];
                let Ok(read) = stream.read(&mut raw) else {
                    break;
                };
                let head = String::from_utf8_lossy(&raw[..read]).to_string();
                let start = head.lines().next().unwrap_or_default().to_string();
                recorded.lock().expect("lock").push(start.clone());
                let body = if start.contains("pageToken=") {
                    r#"{"keys":[{"name":"projects/p/locations/global/keys/k2","displayName":"second"}]}"#
                } else {
                    r#"{"keys":[{"name":"projects/p/locations/global/keys/k1","displayName":"first"}],"nextPageToken":"tok-2"}"#
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(format!("{head}{body}").as_bytes());
            }
        });
        let keys = list_keys(&base, "sa-token", "p").expect("paged list");
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0].name, "projects/p/locations/global/keys/k1");
        assert_eq!(keys[1].name, "projects/p/locations/global/keys/k2");
        assert_eq!(keys[1].display_name, "second");
        let seen = seen.lock().expect("lock").clone();
        assert_eq!(seen.len(), 2, "both pages must be fetched: {seen:?}");
        assert!(seen[0].contains("pageSize=100"), "first page: {seen:?}");
        assert!(
            !seen[0].contains("pageToken="),
            "first page sends no token: {seen:?}"
        );
        assert!(
            seen[1].contains("pageToken=tok-2"),
            "second page resumes: {seen:?}"
        );
    }

    #[test]
    fn encode_query_value_leaves_unreserved_and_escapes_reserved() {
        assert_eq!(encode_query_value("tok-2_~.x"), "tok-2_~.x");
        assert_eq!(encode_query_value("a/b+c"), "a%2Fb%2Bc");
    }

    fn test_rsa_pem() -> String {
        let output = std::process::Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("run openssl genpkey for test RSA key");
        assert!(
            output.status.success(),
            "openssl genpkey failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("openssl output utf8")
    }

    struct TokenMock {
        base: String,
        requests: Arc<Mutex<Vec<(String, String, String)>>>,
    }

    fn start_token_mock(access_token: &'static str, expected_requests: usize) -> TokenMock {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock token endpoint");
        let base = format!("http://{}", listener.local_addr().expect("mock addr"));
        let requests: Arc<Mutex<Vec<(String, String, String)>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&requests);
        std::thread::spawn(move || {
            for _ in 0..expected_requests {
                let (mut stream, _) = listener.accept().expect("accept mock token request");
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .expect("read timeout");
                let mut raw: Vec<u8> = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(read) => {
                            raw.extend_from_slice(&buf[..read]);
                            let text = String::from_utf8_lossy(&raw);
                            if let Some(header_end) = text.find("\r\n\r\n") {
                                let len = text[..header_end]
                                    .lines()
                                    .filter_map(|line| {
                                        line.to_lowercase()
                                            .strip_prefix("content-length:")
                                            .map(str::to_string)
                                    })
                                    .next()
                                    .and_then(|rest| rest.trim().parse::<usize>().ok())
                                    .unwrap_or(0);
                                if raw.len() >= header_end + 4 + len {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
                let text = String::from_utf8_lossy(&raw).to_string();
                let mut lines = text.lines();
                let start = lines.next().unwrap_or_default().to_string();
                let mut authorization = String::new();
                let mut len = 0usize;
                for line in lines {
                    if line.trim().is_empty() {
                        break;
                    }
                    let lowered = line.to_lowercase();
                    if let Some(rest) = lowered.strip_prefix("authorization:") {
                        authorization = rest.trim().to_string();
                    }
                    if let Some(rest) = lowered.strip_prefix("content-length:") {
                        len = rest.trim().parse().unwrap_or(0);
                    }
                }
                let body_start = text
                    .find("\r\n\r\n")
                    .map(|idx| idx + 4)
                    .unwrap_or(text.len());
                let body = text
                    .get(body_start..body_start + len)
                    .unwrap_or("")
                    .to_string();
                recorded
                    .lock()
                    .expect("lock")
                    .push((start.clone(), authorization, body));
                let payload = if start.starts_with("POST /token") {
                    format!(
                        r#"{{"access_token":"{access_token}","expires_in":3600,"token_type":"Bearer"}}"#
                    )
                } else {
                    r#"{"keys":[{"name":"projects/p/locations/global/keys/k1","displayName":"fort-test"}]}"#
                        .to_string()
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(format!("{head}{payload}").as_bytes());
            }
        });
        TokenMock { base, requests }
    }

    #[test]
    fn resolve_bearer_passes_raw_access_tokens_through() {
        assert_eq!(resolve_bearer("ya29.fake").expect("raw token"), "ya29.fake");
        assert_eq!(
            resolve_bearer("  ya29.fake\n").expect("trimmed token"),
            "ya29.fake"
        );
    }

    #[test]
    fn resolve_bearer_rejects_malformed_json_credentials() {
        assert!(resolve_bearer("{not json").is_err());
        assert!(resolve_bearer("{}").is_err());
        assert!(resolve_bearer(r#"{"client_email":"a@b.c"}"#).is_err());
    }

    #[test]
    fn service_account_json_exchanges_signed_jwt_for_access_token() {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        let mock = start_token_mock("mock-sa-token", 3);
        let email = "minter@r2-16-sa-test.iam.gserviceaccount.com";
        let stored = serde_json::json!({
            "type": "service_account",
            "client_email": email,
            "private_key": test_rsa_pem(),
            "token_uri": format!("{}/token", mock.base),
        })
        .to_string();

        let keys = list_keys(&mock.base, &stored, "p").expect("first list");
        assert_eq!(keys.len(), 1);
        let keys = list_keys(&mock.base, &stored, "p").expect("second list");
        assert_eq!(keys.len(), 1);

        let requests = mock.requests.lock().expect("lock").clone();
        let token_hits: Vec<_> = requests
            .iter()
            .filter(|(line, _, _)| line.starts_with("POST /token"))
            .collect();
        assert_eq!(
            token_hits.len(),
            1,
            "second list must reuse cached token: {requests:?}"
        );
        let list_hits: Vec<_> = requests
            .iter()
            .filter(|(line, _, _)| line.starts_with("GET /v2/projects/p/locations/global/keys"))
            .collect();
        assert_eq!(list_hits.len(), 2);
        assert!(
            list_hits.iter().all(|(_, authorization, _)| {
                authorization.eq_ignore_ascii_case("Bearer mock-sa-token")
            }),
            "list calls must carry the exchanged token: {requests:?}"
        );

        let body = &token_hits[0].2;
        assert!(
            body.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"),
            "token form missing jwt-bearer grant: {body}"
        );
        let assertion = body
            .split("assertion=")
            .nth(1)
            .expect("assertion form field");
        let header_b64 = assertion.split('.').next().expect("jwt header");
        let header_raw = URL_SAFE_NO_PAD
            .decode(header_b64)
            .expect("decode jwt header");
        let header: serde_json::Value = serde_json::from_slice(&header_raw).expect("header json");
        assert_eq!(header["alg"], "RS256");
        let payload_b64 = assertion.split('.').nth(1).expect("jwt payload");
        let payload_raw = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .expect("decode jwt payload");
        let claims: serde_json::Value = serde_json::from_slice(&payload_raw).expect("claims json");
        assert_eq!(claims["iss"], email);
        assert_eq!(claims["aud"], format!("{}/token", mock.base));
        assert_eq!(
            claims["scope"],
            "https://www.googleapis.com/auth/cloud-platform"
        );
    }

    #[test]
    fn authorized_user_json_exchanges_refresh_token() {
        let mock = start_token_mock("mock-refresh-token", 2);
        let stored = serde_json::json!({
            "type": "authorized_user",
            "client_id": "r2-16-refresh-test-client",
            "client_secret": "test-secret",
            "refresh_token": "test-refresh-token",
            "token_uri": format!("{}/token", mock.base),
        })
        .to_string();

        let keys = list_keys(&mock.base, &stored, "p").expect("list");
        assert_eq!(keys.len(), 1);

        let requests = mock.requests.lock().expect("lock").clone();
        let token_hits: Vec<_> = requests
            .iter()
            .filter(|(line, _, _)| line.starts_with("POST /token"))
            .collect();
        assert_eq!(token_hits.len(), 1);
        let body = &token_hits[0].2;
        assert!(body.contains("grant_type=refresh_token"), "body: {body}");
        assert!(
            body.contains("refresh_token=test-refresh-token"),
            "body: {body}"
        );
        assert!(
            body.contains("client_id=r2-16-refresh-test-client"),
            "body: {body}"
        );
        let list_hits: Vec<_> = requests
            .iter()
            .filter(|(line, _, _)| line.starts_with("GET /v2/"))
            .collect();
        assert_eq!(list_hits.len(), 1);
        assert!(
            list_hits[0]
                .1
                .eq_ignore_ascii_case("Bearer mock-refresh-token"),
            "list call must carry the exchanged token: {requests:?}"
        );
    }

    /// Live probe against the real Google API. Gated: runs only when
    /// `FORT_GEMINI_LIVE_TEST=1` with `FORT_GEMINI_LIVE_SA_TOKEN` and
    /// `FORT_GEMINI_LIVE_PROJECT` set. Never runs in normal `cargo test`.
    #[test]
    #[ignore]
    fn live_issue_probe() {
        if std::env::var("FORT_GEMINI_LIVE_TEST").unwrap_or_default() != "1" {
            return;
        }
        let token = std::env::var("FORT_GEMINI_LIVE_SA_TOKEN").expect("live sa token");
        let project = std::env::var("FORT_GEMINI_LIVE_PROJECT").expect("live project");
        let issued = issue_key_once(DEFAULT_GEMINI_API_BASE, &token, &project, "fort-live-probe")
            .expect("live issue");
        assert!(!issued.key_string.is_empty());
        delete_key(DEFAULT_GEMINI_API_BASE, &token, &issued.name).expect("live cleanup");
    }
}
