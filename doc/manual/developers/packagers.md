---
type: documentation
title: "Packagers"
---

[Service and device files](../../shipped-files/)



Most distributions start with `rosec` and `rosecd`, then decide which providers and desktop integrations to offer. `rosec-prompt` adds graphical prompts. PAM auto-unlock and the FIDO2 broker are optional and have their own system integration. The native components and WASM providers are built from the same source revision because the provider ABI follows the host release. The workspace's `rust-version` and committed lockfiles are the starting point for a reproducible build. [Build prerequisites](../../installation/from-source/)

The CLI's `rosec enable` command can generate the user service, D-Bus activation files, and portal registration. A package can ship its own versions of those files with the installed daemon path filled in. The AUR recipes are working examples of how the binaries, activation files, shell completions, and licenses fit together. The optional UHID package ships its own system socket and service. It shares a protocol with `rosecd`, so a package upgrade needs to restart both together. [Activation templates](https://github.com/jmylchreest/rosec/tree/main/rosec/src/enable/templates) · [AUR recipes](https://github.com/jmylchreest/rosec/tree/main/contrib/aur) · [FIDO2 setup](../../fido2-passkeys/)

## PAM and custom install paths

For a conventional package, the PAM module is built against the distro's PAM headers and installed in its PAM module directory. The module starts the helper at the path configured by its Makefile's `ROSEC_PAM_UNLOCK_PATH`. The helper in turn verifies that the running daemon matches an executable from a trusted system installation. `rosecd` still runs as the signed-in user. [PAM setup](../../pam/)

**An upgrade can affect packages that split the helper and daemon across prefixes.** The helper looks for `/usr/bin/rosecd` and for `bin/rosecd` in its own installation prefix. For example, the community Nix package puts the helper in `libexec/rosec` and the daemon in `bin` under the same store output. Both paths resolve without a packaging override. Helpers under `bin` or `lib/rosec` are also supported.

If your layout puts the daemon elsewhere, `ROSEC_PAM_DAEMON_PATH` is the build-time override for the Rust helper and CLI. It replaces the default list. For example, a package that supports two daemon locations can build the helper with:

```sh
ROSEC_PAM_DAEMON_PATH=/opt/rosec/bin/rosecd,/usr/bin/rosecd \
  cargo build --release --locked -p rosec-pam -p rosec
```

Root-started PAM unlock and password changes use a private verification worker forked by the module. Install the module with `make -C contrib/pam install` and ship the ordinary unprivileged helper. This works with rosec's embedded bus and requires no system-wide service.

For every interactive CLI unlock of a hardened daemon, cached-provider enrollment, and helpers invoked directly as an ordinary user, also run `make -C contrib/pam install-identity`. It installs D-Bus activation and policy files plus a systemd unit for systems that use it. Both install targets accept `DESTDIR`, `PREFIX`, and `ROSEC_PAM_UNLOCK_PATH`. The AUR packages include standalone support.

For a custom prefix, set `ROSEC_PAM_VERIFY_LOGIN_PATH` to the absolute installed verifier path when building `rosecd`. The PAM Makefile installs the verifier at `$(PREFIX)/lib/rosec/rosec-verify-login` by default and accepts the same variable for split layouts. For example:

```sh
export ROSEC_PAM_VERIFY_LOGIN_PATH=/opt/rosec/lib/rosec/rosec-verify-login
cargo build --release --locked -p rosecd
make -C contrib/pam PREFIX=/opt/rosec DESTDIR="$pkgdir" install
```

These paths refer to the installed system, outside the staging directory. An entry beginning with `@ORIGIN@/` is resolved from the directory containing the installed PAM helper. Only a root-owned daemon in a trusted installation qualifies. If the helper cannot verify it, OS login continues. The user can unlock the vault manually and may need to update its unlock password separately.

## How provider packages establish trust

A provider ships as a WASM file and its matching policy sidecar. The usual system location is `/usr/lib/rosec/providers`. If you build providers yourself, each has its own locked Cargo build for `wasm32-wasip1`. For example, the Git AUR recipe clears native compiler and linker flags for those builds and leaves fixture features such as Proton Pass's `test-http` off. [WASM policy format](../wasm-policy-sidecar/)

**Repackaging an upstream release.** The release bundles already contain a Minisign signature covering the exact WASM and policy bytes. The archive checksums help verify downloads, and `rosec-package-wasm verify` checks the bundles against rosec's embedded release keys. The three bundle files travel together into the package.

**Building the host and providers together.** This is how `rosec-git` works. It builds the providers first, then records the SHA-256 hashes of each WASM file and policy alongside the final install path. `ROSEC_PACKAGED_PROVIDERS` tells the host build where to find that manifest. The host can then trust those exact packages without a distributor signing key. A package store can use its output paths in the same way.

```sh
cargo run --quiet --locked --target host-tuple -p rosec-tools --no-default-features --bin rosec-package-wasm -- manifest \
  --bundle build/example.wasm example.wasm.policy.toml \
  /usr/lib/rosec/providers/example.wasm > packaged-providers.json
ROSEC_PACKAGED_PROVIDERS="$PWD/packaged-providers.json" \
  cargo build --release --locked --bin rosecd --bin rosec
```

The manifest describes the final bytes after any packaging transformations. A provider rebuilt with different bytes, or moved to a different path, needs a corresponding host rebuild to use this trust mechanism. [Manifest format and more examples](https://github.com/jmylchreest/rosec/blob/main/contrib/packaged-providers.md)

**Shipping independently updated provider packages.** A distributor-managed Minisign key lets you sign each provider release separately. The `rosec-package-wasm` tool generates keys and signs and verifies bundles. The private key stays in the signing environment. The public key goes in a config fragment that the user explicitly includes under `[[service.wasm_trusted_key]]`, optionally scoped to the provider kinds it signs. [Signing commands and trust configuration](../wasm-provider-guide/signing/)

Every provider bundle includes a `SOURCE.txt` naming the shared source archive published in the same release. CI builds the modules it signs directly from that archive with an empty Cargo home and network access disabled in Cargo. The host and providers retain their own licences. Proton Pass packages additionally ship the GPL text, upstream provenance, and dependency notices. [Build from a release snapshot](../../installation/from-source/#build-from-a-release-snapshot)

## Source install build order

`just install` builds the packaging executable for the machine running Cargo and the providers for `wasm32-wasip1`. The native daemon build consumes the output of both.

```mermaid
flowchart TD
    accTitle: Dependencies of a Rosec source installation
    guests["Five guest crates and their lockfiles"] --> wasm["Release WASM modules"]
    wasm --> bundles["Staged modules and policy sidecars"]
    policies["Policies from the same checkout"] --> bundles
    tool["Native rosec-package-wasm stage"] --> manifest["Trust manifest with final install paths"]
    bundles --> manifest
    manifest --> host["Native Cargo build embeds hashes"]
    host --> stage["Stage the four executables reported by Cargo"]
    bundles --> install["Install matching providers, binaries and activation files"]
    stage --> install
```

1. The recipe builds the five providers into a temporary Cargo target directory and records the artifact paths Cargo reports. Apply any stripping or optimization before hashing.
2. Cargo builds `rosec-package-wasm` for `host-tuple` with `--no-default-features`. This build provides `stage` and `manifest` using Rust hashing and JSON dependencies. The default `signing` feature adds `rosec-wasm`, Minisign, and password prompting for the [signing commands](../wasm-provider-guide/signing/).
3. The `stage` command reads the Cargo build messages, copies each requested module beside its policy from the same checkout, and hashes an initial manifest to name the provider directory under `/usr/local/lib/rosec/providers/`. It then generates the manifest again with that directory in every install path. A distro with fixed paths can generate the manifest once, as in the example above.
4. The recipe sets `ROSEC_PACKAGED_PROVIDERS` to the final JSON file for the native build. The `rosec-wasm` build script embeds those paths and hashes in the host. Cargo reports the exact native executable paths, which the installer uses to stage the four binaries.
5. The privileged step installs the matching provider set, binaries, and identity-verifier activation files. At load time the host checks the installed path and both file hashes. If you change a module, policy, or install path, regenerate the manifest and rebuild the host.

## Trying the finished package

A clean install catches the issues that a build tree can hide. Once the desktop session starts, `rosec provider kinds` should show the provider kinds you shipped, and the journal should identify the expected trust source. A disposable vault lets you try both PAM login unlock and password-change sync using the package's actual paths. If you ship UHID, start the packaged broker and daemon together and check that the per-user authenticator appears.
