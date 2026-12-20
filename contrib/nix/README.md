# Maintaining the Rosec flake

See the [installation guide](../../doc/manual/installation/nix.md) for the NixOS
module and CLI. The flake builds the checkout independently of the
[nixpkgs package](https://github.com/NixOS/nixpkgs/tree/master/pkgs/by-name/ro/rosec).
Mikilio contributed the original [package, module and VM test](https://github.com/NixOS/nixpkgs/pull/519494).
We reuse the module and login fixture from the revision in `flake.lock`.

## Test from Linux

With Nix, `nix-command` and `flakes` enabled, run these commands from the
repository root. Add new files to Git first so Nix includes them.

```sh
nix flake check --no-build --all-systems
nix build -L .#checks.x86_64-linux.providers
cat result/report
```

The first command evaluates the Linux outputs. The provider check runs native
Cargo tests, loads a KeePassXC guest, checks all five providers and rejects an
unsigned copy in a user directory. On ARM64 use `checks.aarch64-linux.providers`.

For a local build without installing Nix, use a clean checkout and rootless Podman.

```sh
podman run --rm -v "$PWD:/src:ro" -w /src docker.io/nixos/nix:2.28.5 \
  nix --extra-experimental-features 'nix-command flakes' \
  build -L --no-link path:/src#checks.x86_64-linux.providers
```

The container uses an unsandboxed Nix build. The **Nix packaging** workflow
in GitHub Actions checks the pinned package and providers on native x86-64
and ARM64 runners when a stable tag such as `v1.2.3` is pushed. Prerelease
tags and snapshots skip this workflow. It runs independently of release
publication.

Manual runs default to x86-64. Select `arm64` to include the native ARM64
runner and `unstable` to check current nixos-unstable on x86-64.

## Manual NixOS smoke test

On x86-64 Linux with KVM, run the [VM test](smoke.nix) from the repository root.

```sh
nix build -L .#nixos-smoke
```

Only the explicit smoke build boots the two VMs. The packaging workflow and
`nix flake check` run without KVM.

- The [login VM](login.py) exercises on-demand D-Bus activation, portal registration,
  PAM login, the identity service, provider verification and the UHID broker.
  It stops the daemon to test D-Bus activation, then locks the vault, removes
  the password helper and ends the session. A fresh TTY login must retrieve
  the secret with `rosec get --no-unlock` using normal service startup.
- The [desktop VM](desktop.py) keeps the module defaults. It checks automatic
  startup with PAM and UHID off, opens a vault written by the pinned nixpkgs
  release, compares SSH agent and FUSE public keys, checks the TOTP mount,
  and enrolls a cached Bitwarden fixture for offline unlock.

Tests use disposable accounts and a loopback server. No personal vault,
host session bus or signing secrets are needed. Browser WebAuthn ceremonies
are outside the scope of the test.

## Update dependencies

Dependabot checks `flake.lock` monthly and opens a PR when the pinned
nixpkgs input has an update. To test the new pin before merging, run
**Nix packaging** on the PR branch with `arm64` selected. For an out-of-cycle
update, run `nix flake update nixpkgs`, rerun the checks and commit the lockfile.
Keep the provider list in sync with the Justfile and the VM assertions.
The package version comes from Cargo.toml. Each guest has its own Cargo.lock.

Each guest builds from its own directory. Proton Pass also includes the
minimal workspace files needed to resolve its native test dependencies.
The combined bundle adds the source revision after compilation, so a new
commit alone does not invalidate the five guest builds.

Build the guests before the host. The host's pre-build hook runs
`rosec-package-wasm manifest` against each guest's immutable store path and
adjacent policy. The host embeds those paths and both hashes through
`ROSEC_PACKAGED_PROVIDERS`. Keep these references to the actual guest outputs
when changing the combined provider directory. User-installed providers still
need signatures. See [packager guidance](../../doc/manual/developers/packagers.md).

The NixOS extension keeps the login PAM rules on the same package as the
daemon. The enrollment stack uses pam_unix directly to avoid recursion.
The optional broker units and udev rule are registered together when
`services.rosec.uhid.enable` is set.
