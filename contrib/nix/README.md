# Maintaining the Rosec flake

See the [installation guide](../../doc/manual/installation/nix.md) for the NixOS
module and CLI. The flake builds the checkout independently of the
[nixpkgs package](https://github.com/NixOS/nixpkgs/tree/master/pkgs/by-name/ro/rosec).
Mikilio contributed the original [package, module and VM test](https://github.com/NixOS/nixpkgs/pull/519494).
We reuse the module and test from the revision in `flake.lock`.

## Test from Linux

With Nix, `nix-command` and `flakes` enabled, run these commands from the
repository root. Add new files to Git first so Nix includes them.

```sh
nix flake check --no-build --all-systems
nix build -L .#checks.x86_64-linux.providers
cat result/report
nix build -L .#checks.x86_64-linux.nixos
```

The first command evaluates the Linux outputs. The provider check runs native
Cargo tests, loads a KeePassXC guest, checks all five providers and rejects an
unsigned copy in a user directory. On ARM64 use `checks.aarch64-linux.providers`.
The x86-64 VM needs KVM. It boots NixOS, exercises D-Bus activation, the portal
and PAM login, and checks the selected PAM library, identity service, enrollment
stack, UHID broker handshake, device ownership and provider report. The VM does not exercise hardware FIDO2
ceremonies. Upstream's TTY login test is x86-64 specific.

For a local build without installing Nix, use a clean checkout and rootless Podman.

```sh
podman run --rm -v "$PWD:/src:ro" -w /src docker.io/nixos/nix:2.28.5 \
  nix --extra-experimental-features 'nix-command flakes' \
  build -L --no-link path:/src#checks.x86_64-linux.providers
```

The container uses an unsandboxed Nix build. CI uses sandboxed builds on Ubuntu
with KVM. No personal vault, host session bus or signing secrets are needed.

## Update dependencies

Run `nix flake update nixpkgs`, rerun the checks and commit the lockfile.
Scheduled and manual CI also build against current unstable without writing a
lockfile. Keep the provider list in sync with the Justfile and the VM assertions.
The package version comes from Cargo.toml. Each guest has its own Cargo.lock.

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
