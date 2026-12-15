# Fort Guiding Principles

## Mission
Fort is the policy/authentication boundary and the only secret store.

Fort is not a secret database of its own: it remains a thin API over the encrypted `safe` files. Vault is the dotenv file format and local encryption tooling, not a secret store; secret material is held only as Vault-format ciphertext in `safe`, and every secret read goes through Fort.

## Core Invariants
- Fort never persists secret plaintext key/value material.
- Fort never exposes unauthenticated bootstrap or bypass paths.
- Secret operations are policy-scoped by `repo/env/op`.

## Authentication Model
- Workloads use short-lived JWT access tokens.
- Remote machines log in with GitHub fine-grained PATs, verified live via `GET /user` and bound to agents by peppered HMAC-SHA256 fingerprints (PATs never persisted).
- Refresh uses rotating opaque refresh tokens.
- Only one active refresh session is allowed per agent at a time.
- Refresh-token reuse is compromise and revokes session state.
- `fort-breakglass-admin` token re-issuance revokes prior active break-glass tokens and refresh sessions.
- Agent credential rotation invalidates old tokens and refresh sessions.

## Secret Handling Model
- Refresh tokens and signing keys are file-backed secrets.
- Required file mode is `0600` (or stricter).
- Vault ciphertext files (`safe/<repo>/.env.<env>`) are required to be regular files with `0600` (or stricter).
- Vault keyring entries must converge on one canonical keypair across all `repo/env` scopes.
- Vault keyring material is file-backed JSON state (default `~/.vault/keyring.json`), not OS keychain storage.
- Refresh tokens are not passed via environment variables.
- Secret scope reads fail fast when `.env.<env>` or keyring scope material is missing.

## What Was Hardened
- Documented and enforced file-only refresh-token handling.
- Added/kept integration coverage for:
  - Fort container smoke flow
  - Fort↔Vault end-to-end flow
  - manual Vault decrypt parity checks

## Non-Goals
- Fort-owned secret persistence
- alternate auth backdoors
- shadow vault formats or private secret stores outside Fort

## Unified Contract

### Scope Boundaries
- Vault is the file format and tooling: it owns the local `.env`
  encryption/decryption format and the keyring file. It is not a secret
  store.
- Fort owns remote authentication/authorization and policy enforcement,
  and is the only secret store: secrets live only as Vault-format
  ciphertext in `safe` and are accessed only through Fort.

#### Registered scopes with no secret file

`fort scope list` registers 46 scopes. The 17 below are registered but
have no secret file (`fort list` returns 404 `secret scope not found`).
Each is unbound, kept: the registration stays until the scope is given
secrets or is explicitly dropped.

- `development/dev` — unbound, kept
- `luma/dev` — unbound, kept
- `nova/dev` — unbound, kept
- `orbit/dev` — unbound, kept
- `orbit/prod` — unbound, kept
- `porta/prod` — unbound, kept
- `python/dev` — unbound, kept
- `ruby/dev` — unbound, kept
- `shawn/dev` — unbound, kept
- `si/dev` — unbound, kept
- `sociara/dev` — unbound, kept
- `sociara/prod` — unbound, kept
- `static/dev` — unbound, kept
- `sun/prod` — unbound, kept
- `terrabillion/staging` — unbound, kept
- `viva_old/dev` — unbound, kept
- `viva_old/prod` — unbound, kept

### Secret Data Plane
- Source of truth for secrets: `safe/<repo>/.env.<env>`.
- Ciphertext format: `encrypted:vault:...` only. Legacy labels are rejected, not silently read; the `vault` tool's `migrate` relabels them.
- Fort `get/set/list/batch-get/run` resolves directly against Vault-backed `safe` files.

### Key Material Model
- Vault key material registry: `~/.vault/keyring.json` (or `FORT_VAULT_KEYRING_FILE`); production reads `/var/lib/fort/vault-keyring.json`.
- This keyring is file-backed JSON state, not OS keychain storage.
- One canonical keypair is enforced across all `repo/env` keyring scopes.
- `backup_private_keys` sprawl is disallowed.

### Runtime Access Model
- Runtime workers access secrets through native `fort ...` with managed `$FORT_SESSION_DIR/` sessions (default `~/.fort/session/`).
- Direct local `vault` secret commands are blocked in managed runtime workers; all secret access goes through Fort.
- Host/admin operations may use `vault` for local maintenance workflows.
- Bootstrap/admin auth resolves from `FORT_BOOTSTRAP_TOKEN_FILE`.
- Runtime sessions resolve from the managed Fort session directory; `FORT_TOKEN_PATH` and `FORT_REFRESH_TOKEN_PATH` are internal runtime env values, not general operator fallbacks.

### Token & Session Security
- Access tokens are short-lived JWT bearer tokens.
- Refresh sessions use rotating opaque refresh tokens with reuse detection.
- Normal operator refresh sessions are bounded and default to 30 days unless explicitly shortened for a workload.
- Single active refresh session per agent.
- Refresh and signing secrets are file-backed only (`0600`), not env-injected secret values.

### File/Permission Invariants
- `safe/<repo>/.env.<env>`: regular file, `0600` or stricter.
- `~/.vault/keyring.json`: `0600`.
- `~/.vault/keys/age.key` (if file backend): `0600`.
- Fort refresh token and signing key files: `0600`.

### Deployment Invariants
- Hosted Fort endpoint is configured in `~/.fort/settings.toml` (`[fort].host`).
- Production and operator-facing Fort access must resolve through the public HTTPS endpoint, for example `https://fort.aureuma.ai`.
- Loopback addresses, local container IPs, and ad-hoc private hostnames are not valid steady-state runtime endpoints for Fort-backed workflows.
- Localhost and private-address exposure are permitted only for development, isolated integration tests, or break/fix debugging that is explicitly temporary.
- Fort deploy path is via Viva manifests and public routing, not ad-hoc local-only exposure.

### Regression Definition
- auth bypass or hidden bootstrap path
- Fort-owned secret persistence
- env-injected refresh/JWT signing secrets
- Vault keypair sprawl across scopes
