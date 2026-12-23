# Releasing and Changelog Guide

This document is the single source for Fort release policy and the release
checklist. It follows Semantic Versioning and keeps a human-focused changelog.
It is written for Fort's single-crate layout and GitHub + Homebrew-only
distribution.

## Versioning Rules

- Use the SemVer shape `MAJOR.MINOR.PATCH`, but apply it operationally in
  this repo.
- Keep one hard-coded Fort version source of truth: root `Cargo.toml` under
  `[package].version`.
- Treat every other Fort version surface as derived data from that root
  version, not as an independently maintained version.
- Every commit must bump PATCH in the same commit.
- A published release bumps MINOR, resets PATCH to `0`, and uses a release
  tag of `vX.Y.0`.
- Only minor release versions are tagged and published to GitHub Releases or
  external distribution channels.
- Use the `v` prefix consistently for release tags and GitHub Releases. The
  canonical release/tag form is `vX.Y.0`; bare forms such as `1.1.0` are
  non-canonical and must not be introduced.
- Patch versions such as `vX.Y.1` remain commit-scoped working versions only.
  They are not release tags and must not have GitHub Release entries.
- There must be exactly one canonical GitHub Release per minor release tag.
  Do not leave duplicate release entries for both a bare tag and a
  `v`-prefixed tag on the same version line.
- MAJOR changes remain exceptional and must be called out explicitly when
  they happen.
- Grandfathered exceptions predating this policy: tag `v1.0.8` and its
  GitHub Release, tag `v1.6.1` and its GitHub Release (2026-11-24), and tag
  `v1.3.0`, an annotated tag with no GitHub Release. These three are the only
  published patch tags; no further patch tags will be published.

## Changelog Format (Predefined)

Use this structure for each release entry:

```
## [vX.Y.0] - YYYY-MM-DD
### Added
- ...
### Changed
- ...
### Fixed
- ...
### Removed
- ...
### Security
- ...
```

Guidelines:

- Newest first.
- Use only the sections that apply.
- Short, user-facing bullets in past tense.
- Dates are UTC in YYYY-MM-DD.

## Release Process (Best-Practice Sequence)

This sequence follows typical maintainer workflows: verify state, prepare
release notes, update versions, tag, push, then publish a GitHub Release.

### 0) Pre-flight checks (clean repo, sync tags)

```
git status -sb
git fetch --tags origin
git switch main
git pull --ff-only
```

- Run local gates green on `main` (`./scripts/local-gates.sh all`; Fort runs zero GitHub Actions).
- Ensure you can push tags and create GitHub releases.
- Ensure the working tree is clean and the branch is up to date.
- Make sure you have all remote tags locally before picking the next version.
- Inspect existing release/tag state before cutting a new release:

```
gh release list --repo Aureuma/fort
git tag -l
```

- Confirm there are no stray patch-version releases (other than the
  grandfathered `v1.0.8` and `v1.6.1`; `v1.3.0` is a grandfathered tag with
  no release), no bare-tag releases such as `1.1.0`, and no duplicate
  release entries for the same minor line.

### 1) Determine the next version + release name

- Decide the next release version `vX.Y.0`.
- Choose a short suggested name for the release title.
- Title format for GitHub Release: `vX.Y.0 - Suggested Name`.
- Do not cut release tags or release titles in bare form such as
  `1.1.0 - Suggested Name`.

### 2) Draft the changelog entry (authoritative notes)

1. Move the `Unreleased` section in `CHANGELOG.md` to a new `vX.Y.0` entry
   with today's UTC date, leaving a fresh empty `Unreleased` section.
2. Summarize user-facing changes in 2–6 bullets per section.
3. Keep language past tense and user-focused.
4. Cover the full set of patch-bump commits since the previous minor release.

### 3) Bump version strings in code

Update release version metadata:

- root `Cargo.toml` `version = "X.Y.0"`
- `Cargo.lock` follows that same version update in the same commit
  (`cargo update -p fort` must touch only the fort entry).

Do not invent or hand-maintain separate Fort versions in packaging templates
or docs. Those must derive from the root version.

### 4) Verify and commit the release prep

```
cargo fmt --all -- --check
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo run --quiet --locked --bin fort-release -- self validate-version --tag vX.Y.0
cargo run --quiet --locked --bin fort-release -- installer smoke-host
cargo run --quiet --locked --bin fort-release -- self assets --out-dir .artifacts/release-preflight
cargo run --quiet --locked --bin fort-release -- self verify --version vX.Y.0 --out-dir .artifacts/release-preflight
git add CHANGELOG.md Cargo.toml Cargo.lock
git commit -m "release: vX.Y.0"
```

- Keep release prep changes in a dedicated commit.
- The release-assets preflight confirms archive packaging before publishing
  a GitHub Release.
- `fort-release self assets` reads the canonical version from root
  `Cargo.toml` when `--version` is omitted.
- The Homebrew smoke lane (`installer smoke-homebrew`) runs after the
  upload in step 9.

### 5) Create an annotated tag for the release commit

```
git tag -a vX.Y.0 -m "vX.Y.0"
```

- Annotated tags are recommended for releases and are the best practice
  (they store metadata like tagger, date, and message).
- Do not create patch tags such as `vX.Y.1`.
- Do not create bare tags such as `X.Y.0`.

### 6) Push commits and the new tag

```
git push
git push origin vX.Y.0
```

- Push the tag explicitly to avoid conflicts with existing tags.
- `gh release create` can auto-create a tag if it doesn't exist; using
  `--verify-tag` ensures you only release a tag you already created
  and pushed.

- Confirm `git rev-list -n 1 vX.Y.0` prints the release commit SHA before
  step 7; `--verify-tag` there is the backstop.

### 7) Prepare release notes and publish release

If you need a quick summary of commits since the last release:

```
git log --oneline "$(git describe --tags --abbrev=0)..HEAD"
```

GitHub Releases should include a clear, hand-written release note (not just
a verbatim copy of `CHANGELOG.md`). Use the changelog and commit history as
inputs, then write a concise, user-facing summary of what changed since the
last published GitHub Release. Because only minor releases are tagged, this
range is the full set of patch-bump commits that must be reflected in the
release notes. The release entry itself must target the canonical `vX.Y.0`
tag. Do not publish releases against patch tags or bare tags.

Option A: Use the changelog entry as the release body.

1. Extract the new `vX.Y.0` section into `release-notes.md` (manual or script).
2. Create the release with a title and notes file:

```
gh release create vX.Y.0 \
  --repo Aureuma/fort \
  --title "vX.Y.0 - Suggested Name" \
  --notes-file release-notes.md \
  --verify-tag
```

Option B: Use the annotated tag message as the release body.

```
gh release create vX.Y.0 \
  --repo Aureuma/fort \
  --title "vX.Y.0 - Suggested Name" \
  --notes-from-tag \
  --verify-tag
```

Notes:

- `--notes-from-tag` uses the annotated tag message when present; otherwise
  it falls back to the commit message.

Option C: Use GitHub auto-generated release notes and prepend highlights.

```
gh release create vX.Y.0 \
  --repo Aureuma/fort \
  --title "vX.Y.0 - Suggested Name" \
  --generate-notes \
  --notes-start-tag vA.B.0 \
  --notes "Highlights:\n- ...\n- ..." \
  --verify-tag
```

Notes:

- `--verify-tag` aborts if the tag doesn't already exist on the remote.
- `--generate-notes` uses GitHub's Release Notes API and can be combined
  with `--notes`.
- Add `--notes-start-tag vA.B.0` to define the start tag for generated
  notes when needed.
- Add `--fail-on-no-commits` if you want to prevent duplicate releases
  when there are no new commits.

### 8) Verify the published release

```
gh release view vX.Y.0 --repo Aureuma/fort --web
```

- Confirm title, notes, and tag target are correct.
- Confirm the release `tag_name` is exactly `vX.Y.0`.
- Confirm there is no duplicate bare-tag release such as `X.Y.0`.
- Confirm there is no GitHub Release entry for any patch tag in that
  release line (other than the grandfathered `v1.0.8` and `v1.6.1`).

### 8.1) Canonicalize accidental duplicate release entries

If you discover a non-canonical release entry after publication:

- Keep the canonical `vX.Y.0` tag and GitHub Release.
- Remove patch-version GitHub Releases; patch versions are not published
  release lines in Fort (except the grandfathered `v1.0.8` and `v1.6.1`).
- Remove bare-tag GitHub Releases such as `1.1.0` when a canonical
  `v1.1.0` release already exists.
- If both local and remote git tags exist for a non-canonical tag, delete
  both:

```
git tag -d vX.Y.Z
git push origin :refs/tags/vX.Y.Z
```

- Re-fetch tags after cleanup so local state matches the remote:

```
git fetch --tags --prune origin
```

### 9) Build and publish release assets locally

Fort runs zero GitHub Actions: there is no release workflow. The maintainer
builds, verifies, uploads, and taps locally after publishing the GitHub
Release entry:

```
gh release view vX.Y.0 --repo Aureuma/fort --json assets --jq '.assets[].name'
```

1. Build one archive per target with `self assets` (build each target on a
   matching host or cross-compile):
   - `linux_amd64`, `linux_arm64`, and `darwin_arm64`, each with
     `cargo run --quiet --locked --bin fort-release -- self assets --out-dir <out>`
     in a clean checkout of the tagged source.
   - `darwin_amd64` on a Mac, with the normal pinned toolchain (install
     the target once with `rustup target add x86_64-apple-darwin`):

     ```
     cargo run --quiet --locked --bin fort-release -- self assets --target x86_64-apple-darwin --out-dir <out>
     ```

   `--target` passes the triple to `cargo build` and takes the binaries
   only from that triple's own folder. The build needs a Mac because
   linking needs Apple's tools and `self assets` runs the built `fort`
   to check its version; on Apple silicon that run needs Rosetta.
   Check the extracted binary with
   `file` and make sure it says `x86_64` before uploading it.
   `self assets` refuses to build when the `rustc --version` differs from
   the `channel` pinned in `rust-toolchain.toml`.
2. On each build host, run
   `cargo run --quiet --locked --bin fort-release -- self verify --version vX.Y.0 --out-dir <out>`
   over what `self assets` wrote there (one output folder per archive,
   because each run writes its own one-line `checksums.txt`); `self verify`
   runs the packed `fort`, so it can only check the archive built on that
   host. Then gather all four archives in one directory. Write one
   combined `checksums.txt` in that directory with one
   `<sha256>  <archive>` line per archive (for example
   `sha256sum fort_X.Y.0_*.tar.gz > checksums.txt`), replacing the
   one-line files that `self assets` wrote per host, and check it with
   `sha256sum -c checksums.txt`.
3. Upload all five files once:
   `gh release upload vX.Y.0 <dir>/fort_X.Y.0_*.tar.gz <dir>/checksums.txt --repo Aureuma/fort --clobber`.
4. Run the Homebrew smoke against the published checksums:

   ```
   cargo run --quiet --locked --bin fort-release -- installer smoke-homebrew --checksums https://github.com/Aureuma/fort/releases/download/vX.Y.0/checksums.txt
   ```

   This runs after the upload because it needs the published four-line
   `checksums.txt`, which does not exist until the combined file has been
   uploaded.
5. Update the Homebrew tap formula in `Aureuma/homebrew-fort` (requires push access), then verify sync:

```
curl -fsSL https://raw.githubusercontent.com/Aureuma/homebrew-fort/main/Formula/fort.rb | grep -c 'fort_<version>_'
```

Expected output is `4` — one match per platform asset URL — with
`<version>` replaced by the release version without the `v` prefix (for
example `1.10.0`).

Expected assets (one archive per target plus checksums):

- `fort_<version>_linux_amd64.tar.gz`
- `fort_<version>_linux_arm64.tar.gz`
- `fort_<version>_darwin_amd64.tar.gz`
- `fort_<version>_darwin_arm64.tar.gz`
- `checksums.txt`

Notes:

- Multi-arch archives must be built on matching hosts, or with
  `fort-release self assets --target <triple>` for a supported triple
  (`aarch64-apple-darwin`, `x86_64-apple-darwin`,
  `aarch64-unknown-linux-gnu`, `x86_64-unknown-linux-gnu`). Without
  `--target`, it builds for the current host's own triple. `--target` works only
  for a target the host can link and run, so it does not replace a
  Linux host for the Linux archives on a Mac, or the other way round.
- Validate the tag first: `fort-release self validate-version --tag vX.Y.0`.
- `fort-release self verify` checks checksums, archive contents, and the
  reported binary version on the host that built the archive, before
  upload; check the combined `checksums.txt` with
  `sha256sum -c checksums.txt`.
- If assets are missing after the release entry exists, the release notes
  shipped but the binaries did not: re-run the local build and upload.
- Use `cargo run --quiet --locked --bin fort-release -- homebrew
  render-tap-formula --version vX.Y.0 --checksums <file|url>
  --tap-dir <dir>` to refresh tap formula metadata; it defaults to the
  canonical Fort version from root `Cargo.toml` when `--version` is
  omitted.

## Tagging Rules

- Use annotated tags only for minor releases:
  `git tag -a vX.Y.0 -m "vX.Y.0" <commit>`.
- Tags should point at the release commit that includes the changelog update.
- Push tags explicitly: `git push origin vX.Y.0`.
- Tag names are canonical only in `vX.Y.0` form.
- Do not create bare release tags such as `1.1.0`.
- Do not create or keep patch-only release tags as part of the published
  release surface (except the grandfathered `v1.0.8`, `v1.6.1`, and the
  release-less tag `v1.3.0`).

## Release Notes Style

- Lead with 2–4 key changes.
- Balance Added/Changed/Fixed where possible.
- Keep tone concise and user-focused.
