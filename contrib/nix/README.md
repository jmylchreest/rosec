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
in GitHub Actions runs only on manual dispatch. It checks the pinned package
and providers. Select the unstable input to also test current nixos-unstable.

## Manual NixOS smoke test

On x86-64 Linux with KVM, run the [VM test](smoke.nix) from the repository root.

```sh
nix build -L .#nixos-smoke
```

The VM boots only when explicitly built. Neither the GitHub workflow nor
`nix flake check` boots it. The test covers D-Bus activation, the portal,
PAM login, the identity service, the enrollment stack, provider discovery
and verification, and the UHID broker handshake and device permissions.
It does not perform browser WebAuthn ceremonies. No personal vault, host
session bus or signing secrets are needed.

## Update dependencies

Run `nix flake update nixpkgs`, rerun the checks and commit the lockfile.
Keep the provider list in sync with the Justfile and the VM assertions.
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
