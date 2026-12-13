# rosec Justfile
# https://just.systems
#
# Common tasks:
#   just build        Build debug binaries
#   just test         Run tests
#   just lint         Run clippy + fmt check
#   just version      Show current version info
#   just release-patch  Bump patch, commit, tag (dry-run)
#   just release-patch push  ...then push to trigger GHA release

set shell := ["bash", "-euo", "pipefail", "-c"]

# ---------------------------------------------------------------------------
# Version derivation — mirrors release.yml prepare job exactly.
#
# Snapshot (no tag or commits ahead of tag):
#   version     = {major}.{minor}.{next_patch}-dev.{commits}+{hash}
#   version_tag = v{major}.{minor}.{next_patch}-dev.{commits}
#
# On exact tag (0 commits ahead):
#   version     = {major}.{minor}.{patch}        (from Cargo.toml)
#   version_tag = v{major}.{minor}.{patch}
#
# The '+hash' build metadata is valid semver but omitted from git tags
# because GitHub does not allow '+' in tag names.
# ---------------------------------------------------------------------------

# Current version from workspace Cargo.toml (the authoritative source for releases)
cargo_version := `cargo metadata --no-deps --format-version 1 | python3 -c "import json,sys; ws=json.load(sys.stdin); print(next(p['version'] for p in ws['packages'] if p['name']=='rosecd'))"`

# Git-derived snapshot version (matches GHA logic)
_sha := `git rev-parse --short HEAD 2>/dev/null || echo "unknown"`

version := `
  DESCRIBE=$(git describe --tags --long --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' --exclude '*+*' 2>/dev/null || echo "")
  SHA=$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")
  if [[ "$DESCRIBE" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)-([0-9]+)-g([a-f0-9]+)$ ]]; then
    MAJOR="${BASH_REMATCH[1]}"
    MINOR="${BASH_REMATCH[2]}"
    PATCH="${BASH_REMATCH[3]}"
    COMMITS="${BASH_REMATCH[4]}"
    HASH="${BASH_REMATCH[5]}"
    if [[ "$COMMITS" == "0" ]]; then
      echo "${MAJOR}.${MINOR}.${PATCH}"
    else
      NEXT_PATCH=$((PATCH + 1))
      echo "${MAJOR}.${MINOR}.${NEXT_PATCH}-dev.${COMMITS}+${HASH}"
    fi
  else
    echo "0.0.0-dev.0+${SHA}"
  fi
`

version_tag := `
  DESCRIBE=$(git describe --tags --long --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' --exclude '*+*' 2>/dev/null || echo "")
  if [[ "$DESCRIBE" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)-([0-9]+)-g([a-f0-9]+)$ ]]; then
    MAJOR="${BASH_REMATCH[1]}"
    MINOR="${BASH_REMATCH[2]}"
    PATCH="${BASH_REMATCH[3]}"
    COMMITS="${BASH_REMATCH[4]}"
    if [[ "$COMMITS" == "0" ]]; then
      echo "v${MAJOR}.${MINOR}.${PATCH}"
    else
      NEXT_PATCH=$((PATCH + 1))
      echo "v${MAJOR}.${MINOR}.${NEXT_PATCH}-dev.${COMMITS}"
    fi
  else
    echo "v0.0.0-dev.0"
  fi
`

# Latest stable tag reachable from main (used to calculate next release version).
# Tags reachable only from feature branches are intentionally ignored — the
# release base is whatever shipped on main, not whatever is tagged anywhere.
_latest_tag := `git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' --exclude '*+*' main 2>/dev/null || echo "v0.0.0"`

# ---------------------------------------------------------------------------
# Default: list available recipes
# ---------------------------------------------------------------------------

[private]
default:
  @just --list

# ---------------------------------------------------------------------------
# Development
# ---------------------------------------------------------------------------

# Build debug binaries
build:
  cargo build --workspace

_native_bins := "rosec rosecd rosec-prompt rosec-pam-unlock"

# Build release binaries (native only)
build-release format='human':
  #!/usr/bin/env bash
  set -euo pipefail
  bins=()
  for name in {{ _native_bins }}; do bins+=(--bin "$name"); done
  cargo build --release --locked "${bins[@]}" --message-format={{ quote(format) }}

# Build WASM provider plugins (requires wasm32-wasip1 target)
build-wasm format='human':
  #!/usr/bin/env bash
  set -euo pipefail
  for crate in {{ _wasm_crates }}; do
    cargo build --locked --target wasm32-wasip1 --release --manifest-path "$crate/Cargo.toml" --message-format={{ quote(format) }}
  done

# Run all tests
test:
  cargo test --workspace --locked

# Test a disposable review worktree without writing incremental compilation caches.
review-test:
  CARGO_INCREMENTAL=0 just test

# profile-build emits target/profiling/rosecd: release-optimised with
# line-table debug info, suitable for samply / perf / heaptrack. Runtime
# cost vs the plain `release` profile is unmeasurable.

# Build rosecd at release-speed with profiling symbols (target/profiling/)
profile-build:
  cargo build --profile=profiling -p rosecd

# console-build emits the same with the `console` feature, enabling
# console-subscriber so tokio-console can attach. RUSTFLAGS=--cfg
# tokio_unstable is set automatically. Runtime cost: ~5-10 % per task —
# fine for diagnosis, don't ship.

# Build rosecd with tokio-console support (target/profiling/, --features=console)
console-build:
  RUSTFLAGS="--cfg tokio_unstable" cargo build --profile=profiling -p rosecd --features=console

# profile-record attaches samply to the running rosecd for `duration`
# seconds (default 30). Runs samply under sudo because rosecd sets
# PR_SET_DUMPABLE=0; without root the kernel refuses ptrace_may_access.
# Output opens in the Firefox profiler.
#
#   just profile-record         # 30 s
#   just profile-record 60      # 60 s

# Sample CPU of running rosecd via samply (sudo) for DURATION seconds
profile-record duration="30":
  #!/usr/bin/env bash
  set -euo pipefail
  PID=$(pgrep -x rosecd || true)
  if [[ -z "$PID" ]]; then
    echo "error: rosecd is not running" >&2
    exit 1
  fi
  # Resolve samply against the caller's PATH (sudo strips PATH, so plain
  # `sudo samply` would fail when samply lives in ~/.cargo/bin).
  SAMPLY=$(command -v samply || true)
  if [[ -z "$SAMPLY" ]]; then
    echo "error: 'samply' not found in PATH — install with: cargo install samply" >&2
    exit 1
  fi
  OUT="${TMPDIR:-/tmp}/rosecd-profile-$(date +%Y%m%d-%H%M%S).json"
  echo "Recording rosecd (PID $PID) for {{ duration }}s → $OUT"
  # samply's --duration is ignored in attach mode (it records until
  # interrupted). Drive the run length externally with `timeout
  # --signal=INT`: when the timer fires, samply receives SIGINT,
  # finalises the recording, writes the file, and exits cleanly.
  # exit 124 from timeout means "duration elapsed" — expected, not an error.
  sudo timeout --signal=INT --foreground "{{ duration }}" "$SAMPLY" record --save-only -o "$OUT" -p "$PID" || rc=$?
  if [[ "${rc:-0}" -ne 0 && "${rc:-0}" -ne 124 ]]; then
    echo "error: samply exited with $rc" >&2
    exit "$rc"
  fi
  # samply writes the file as root; chown back so the user can load it
  # without sudo and so cleanup doesn't need elevated permissions.
  sudo chown "$USER" "$OUT"
  echo ""
  echo "View with one of:"
  echo "  samply load $OUT                                # local: opens default browser"
  echo "  upload to https://profiler.firefox.com/         # Firefox or Chrome required (Safari can't import)"

# sign-wasm signs the .wasm + .wasm.policy.toml pairs with WASM_SIGNING_KEY
# and stages the result (incl. .wasm.minisig) under dist/providers/ — same
# layout the release workflow ships. The .minisig covers
# (wasm_bytes || policy_bytes), so substituting either file invalidates it.
#
# Copy dist/providers/* to your provider install dir to exercise the
# wasm_verify = "required" code path locally.
#
# Delegates to rosec-package-wasm (rosec-tools crate), which validates each
# policy schema before signing. Downstream plugin authors should use that
# binary directly — see docs/developers/wasm-policy-sidecar.
#
# Requires:
#   - WASM_SIGNING_KEY env var: contents of an rsign/minisign secret-key file
#     (generate one with: rosec-package-wasm keygen)
#   - 'just build-wasm' has produced the .wasm artefacts

# Sign + stage WASM providers (uses WASM_SIGNING_KEY env var)
sign-wasm:
  #!/usr/bin/env bash
  set -euo pipefail

  if [[ -z "${WASM_SIGNING_KEY:-}" ]]; then
    echo "error: WASM_SIGNING_KEY is not set." >&2
    echo "" >&2
    echo "Set it to the contents of an rsign/minisign secret-key file:" >&2
    echo "  export WASM_SIGNING_KEY=\"\$(cat path/to/rosec-wasm-signing.key)\"" >&2
    echo "  just sign-wasm" >&2
    echo "" >&2
    echo "The corresponding public key is embedded in" >&2
    echo "rosec-wasm/src/keys/mod.rs (WASM_SIGNING_PUBKEY)." >&2
    exit 1
  fi

  wasm_srcs=()
  for crate in {{ _wasm_crates }}; do
    stem="${crate//-/_}"
    wasm_src="${crate}/target/wasm32-wasip1/release/${stem}.wasm"
    policy_src="${crate}/${stem}.wasm.policy.toml"

    if [[ ! -f "${wasm_src}" ]]; then
      echo "error: ${wasm_src} not found — run 'just build-wasm' first" >&2
      exit 1
    fi
    if [[ ! -f "${policy_src}" ]]; then
      echo "error: ${policy_src} not found — provider crate is missing its policy" >&2
      exit 1
    fi

    # The bundler locates the sidecar next to the .wasm; the in-tree policy
    # lives at the crate root, so stage a copy alongside the build artefact.
    install -m 644 "${policy_src}" "${wasm_src}.policy.toml"
    wasm_srcs+=("${wasm_src}")
  done

  install -d -m 755 dist/providers
  cargo run --quiet --release -p rosec-tools --bin rosec-package-wasm -- \
    sign --no-password --output-dir dist/providers "${wasm_srcs[@]}"

  echo ""
  echo "Output staged in dist/providers/ — to test wasm_verify = \"required\":"
  echo "  install -d -m 755 \"{{ _plugin_dir }}\""
  echo "  install -m 644 dist/providers/* \"{{ _plugin_dir }}/\""
  echo "  systemctl --user restart rosecd"

# ---------------------------------------------------------------------------
# Source installation. Build as the login user; elevate only the native install.
# The host and its bundled providers share a system installation.
# ---------------------------------------------------------------------------

_data_dir := env_var_or_default("XDG_DATA_HOME", env_var_or_default("HOME", "") + "/.local/share")
_plugin_dir := _data_dir + "/rosec/providers"

# Production guest directories for the WASM build and source installation.
_wasm_crates := "rosec-bitwarden-pm rosec-bitwarden-sm rosec-gnome-keyring rosec-keepassxc-file rosec-protonpass"

# Bind the native host to the exact source-built providers before installation.
install:
  #!/usr/bin/env bash
  set -euo pipefail
  stage=$(mktemp -d)
  trap 'rm -rf -- "$stage"' EXIT
  # Keep each guest paired with the policy from this checkout through staging.
  CARGO_TARGET_DIR="$stage/wasm-target" just build-wasm json-render-diagnostics > "$stage/guests.jsonl"
  provider_dir=$(cargo run --quiet --locked --target host-tuple -p rosec-tools --no-default-features --bin rosec-package-wasm -- \
    stage --output "$stage/bundle" --install-dir /usr/local/lib/rosec/providers {{ _wasm_crates }} < "$stage/guests.jsonl")
  install -m644 LICENSE "$stage/bundle/providers/LICENSE-rosec"
  # A build in the shared Cargo target can replace executables after Cargo reports them.
  CARGO_TARGET_DIR="$stage/native-target" ROSEC_PACKAGED_PROVIDERS="$stage/bundle/manifest.json" \
    just build-release json-render-diagnostics > "$stage/artifacts.jsonl"
  cargo run --quiet --locked --target host-tuple -p rosec-tools --no-default-features --example stage-source-binaries -- "$stage/bin" {{ _native_bins }} < "$stage/artifacts.jsonl"
  sudo make -C contrib/pam install-cli CLI_BUILD_DIR="$stage/bin" CLI_BUNDLE_DIR="$stage/bundle/providers" CLI_PROVIDER_DIR="$provider_dir"
  echo "Installed the native binaries, verified providers and system-bus identity verifier."
  echo "Reload the system bus configuration and systemd units as described in doc/manual/installation/from-source.md."

# Keep the installed daemon and its build-time provider hashes in sync.
install-bin: install

# The host and its verified providers must be upgraded together.
install-wasm: install

# Only remove files recorded by this system installation.
uninstall:
  sudo make -C contrib/pam uninstall-cli

# Run clippy (warnings as errors) + fmt check
lint:
  cargo clippy --workspace --locked -- -D warnings
  cargo fmt --all -- --check

# Run clippy + fmt check, auto-fix fmt
lint-fix:
  cargo clippy --workspace --locked -- -D warnings
  cargo fmt --all

# Check compilation without building
check:
  cargo check --workspace

# Fail if any advisory accepted in .cargo/audit.toml has been fixed upstream
audit-stale:
  ./contrib/check-stale-audit-ignores.sh

# Show current version information
version:
  @echo "Cargo version:  {{ cargo_version }}"
  @echo "Git version:    {{ version }}"
  @echo "Git tag:        {{ version_tag }}"
  @echo "Latest tag:     {{ _latest_tag }}"
  @echo "Commit:         {{ _sha }}"

# ---------------------------------------------------------------------------
# Release
#
# The release recipes use cargo-release to bump the version in
# [workspace.package], create a signed commit and tag, then optionally push.
#
# Install: cargo install cargo-release
#
# Dry-run (default) — inspect what will happen:
#   just release-patch
#   just release-minor
#   just release-major
#   just release-rc
#   just release 1.2.3
#
# Execute + push (triggers GHA release workflow):
#   just release-patch push
#   just release 1.2.3 push
# ---------------------------------------------------------------------------

# Calculate next patch/minor/major versions from latest tag
_next_patch := `
  TAG=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' --exclude '*+*' main 2>/dev/null || echo "v0.0.0")
  TAG="${TAG#v}"
  MAJOR=$(echo "$TAG" | cut -d. -f1)
  MINOR=$(echo "$TAG" | cut -d. -f2)
  PATCH=$(echo "$TAG" | cut -d. -f3 | cut -d- -f1)
  echo "${MAJOR}.${MINOR}.$((PATCH + 1))"
`

_next_minor := `
  TAG=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' --exclude '*+*' main 2>/dev/null || echo "v0.0.0")
  TAG="${TAG#v}"
  MAJOR=$(echo "$TAG" | cut -d. -f1)
  MINOR=$(echo "$TAG" | cut -d. -f2)
  echo "${MAJOR}.$((MINOR + 1)).0"
`

_next_major := `
  TAG=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' --exclude '*+*' main 2>/dev/null || echo "v0.0.0")
  TAG="${TAG#v}"
  MAJOR=$(echo "$TAG" | cut -d. -f1)
  echo "$((MAJOR + 1)).0.0"
`

# Bump patch version (e.g. 0.0.1 → 0.0.2). Pass 'push' to push after tagging.
release-patch push="":
  @just _release "{{ _next_patch }}" "{{ push }}"

# Bump minor version (e.g. 0.0.1 → 0.1.0). Pass 'push' to push after tagging.
release-minor push="":
  @just _release "{{ _next_minor }}" "{{ push }}"

# Bump major version (e.g. 0.0.1 → 1.0.0). Pass 'push' to push after tagging.
release-major push="":
  @just _release "{{ _next_major }}" "{{ push }}"

# Cut a release candidate (e.g. just release-rc 0.1.0). Pass 'push' to push.
release-rc version push="":
  @just _release "{{ version }}-rc.1" "{{ push }}"

# Cut a release with an explicit version (e.g. just release 1.2.3). Pass 'push' to push.
release version push="":
  @just _release "{{ version }}" "{{ push }}"

# Internal: run cargo-release for a given version, optionally push
[private]
_release version push="":
  #!/usr/bin/env bash
  set -euo pipefail
  VERSION="{{ version }}"
  PUSH="{{ push }}"

  CARGO_VER="{{ cargo_version }}"
  MAIN_TAG_VER="$(echo '{{ _latest_tag }}' | sed 's/^v//')"

  echo "Cargo.toml:       ${CARGO_VER}"
  echo "Latest tag(main): {{ _latest_tag }}"
  echo "Releasing:        ${VERSION}  (tag: v${VERSION})"
  echo ""

  if [[ "${CARGO_VER}" != "${MAIN_TAG_VER}" ]]; then
    echo "ERROR: Cargo.toml (${CARGO_VER}) and latest tag on main (${MAIN_TAG_VER}) disagree."
    echo ""
    echo "Likely causes:"
    echo "  - A previous release tag points at an orphan commit (rebased into main"
    echo "    under a different SHA), so 'git describe main' can't see it."
    echo "  - Cargo.toml was bumped without a release tag, or vice versa."
    echo ""
    echo "Resolution:"
    echo "  1. If main contains an equivalent 'chore: release vX.Y.Z' commit at a"
    echo "     different SHA, retarget the tag at that commit:"
    echo "       git log --oneline main | grep 'chore: release v${CARGO_VER}'"
    echo "       git tag -f v${CARGO_VER} <main-commit-sha>"
    echo "       git push origin v${CARGO_VER} --force   # only if origin needs it"
    echo "  2. If Cargo.toml is wrong, set [workspace.package].version to match"
    echo "     the latest tag and commit."
    echo "  3. If the missing release commit was never landed on main, cherry-pick"
    echo "     it onto main first, then retag."
    echo ""
    exit 1
  fi


  if [[ "$PUSH" == "push" ]]; then
    echo "Mode: EXECUTE + PUSH — this will commit, tag, and push to origin"
    echo ""
    cargo release "${VERSION}" --execute --no-confirm
    # Push branch and tag separately so GitHub fires distinct workflow events.
    # --follow-tags in a single push can cause GitHub to only trigger for the
    # branch ref, which then skips (it sees the tag on HEAD). The tag ref
    # never gets its own workflow run.
    git push origin HEAD
    git push origin "v${VERSION}"
    echo ""
    echo "Pushed v${VERSION} — GHA release workflow will now build and publish."
  else
    echo "Mode: DRY-RUN — no changes will be made (pass 'push' to execute)"
    echo ""
    cargo release "${VERSION}"
  fi
