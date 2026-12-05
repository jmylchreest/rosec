---
type: documentation
title: "Package and sign a provider"
---

## Packaging, signing, and distribution

For independent distribution, install the following three files together. A distributor building the host and providers together can also [embed the provider hashes during the host build](../../packagers/#source-install-build-order).

| File | What it is |
|------|------------|
| `foo.wasm` | your compiled provider (`cargo build --target wasm32-wasip1 --release`) |
| `foo.wasm.policy.toml` | the policy sidecar declaring your network/filesystem needs and options — see the [WASM policy sidecar](../../wasm-policy-sidecar/) |
| `foo.wasm.minisig` | one minisign signature over `(wasm_bytes || policy_bytes)` — substituting either file invalidates it |

Build the native packaging tool from the repository root. With the default Cargo target directory, the executable is `target/release/rosec-package-wasm`. The examples below assume it is on your PATH.

```sh
cargo build --locked --release -p rosec-tools --bin rosec-package-wasm
```

The default build provides `keygen`, `sign`, `verify`, `manifest`, and `stage`. Use the first three for signed bundles. Use `manifest` to record exact install paths and SHA-256 hashes for a source-built host. The [packagers’ guide](../../packagers/#how-provider-packages-establish-trust) describes the source installation’s `stage` command and how to build the tool without signing dependencies.

### `keygen` — create your signing keypair (once)

```console
$ rosec-package-wasm keygen --output-dir ~/keys --prefix acme-signing
```

Prompts for a password (`--no-password` for a key destined for a CI secret,
equivalent to `rsign generate -W`). Writes `acme-signing.key` (0600) and
`acme-signing.pub`, and prints the `[[service.wasm_trusted_key]]` snippet your
users will need (below). Keys are standard rsign/minisign format — if you
already have an rsign key, use it directly; the tools are interchangeable.

### `sign` — validate the policy and sign the bundle

```console
$ rosec-package-wasm sign --key ~/keys/acme-signing.key \
    target/wasm32-wasip1/release/acme_vault.wasm
```

The policy sidecar must sit next to the `.wasm` and is **schema-validated
before anything is signed** — a typo'd policy fails here, not on your users'
machines. `--output-dir dist/` stages a distributable copy of all three files
instead of signing in place. Non-interactive signing reads the key from the
`WASM_SIGNING_KEY` env var (file *contents*) and the password from
`WASM_SIGNING_KEY_PASSWORD`.

Key rotation is the same command with a new key pointed at existing bundles —
signing never rebuilds the wasm:

```console
$ rosec-package-wasm sign --key ~/keys/new-signing.key dist/
```

### `verify` — check bundles before shipping

```console
$ rosec-package-wasm verify --pubkey ~/keys/acme-signing.pub dist/
$ rosec-package-wasm verify dist/   # against the rosec release keys instead
```

For per-user package integration, a public trust key can live in a separate
TOML file explicitly included by the user's main config. This lets Home Manager
manage the key without owning the writable main file. See
[config fragments and Home Manager](../../../configuration/#include-user-configuration-fragments).
A package installation alone does not automatically trust its signing key.

Source distributions can instead embed exact provider paths and SHA-256 hashes
of both the WASM and policy in the host at compile time. This delegates trust to
the distributor of the host, without a private signing key or disabling checks
for user-installed plugins. The AUR `rosec-git` recipe uses this mechanism; it also supports Nix packaging.
See the [source packaging instructions](https://github.com/jmylchreest/rosec/blob/main/contrib/packaged-providers.md)
for the manifest format, build order and security boundary. Providers must be
rebuilt together with the host; copied files at other paths still need signatures.

### Getting users to trust your plugin

Stock rosec builds only load plugins signed by a rosec release key. Your
users have two options, in order of preference:

1. **Trust anchor** (recommended) — they add your public key to their
   `config.toml`, scoped to your plugin's kind. Verification stays on for
   everything else, and rosecd logs the extended trust at startup:

   ```toml
   [[service.wasm_trusted_key]]
   key   = "RWQ..."          # your .pub file's second line
   name  = "acme-corp"
   kinds = ["acme-vault"]
   ```

2. **`wasm_verify = "disabled"`** — development only; turns verification off
   for *all* plugins. Fine on your own machine while iterating (no `.minisig`
   needed, the policy sidecar is still required and enforced); never ask
   users to do this.

Either way, users can audit exactly what they are enabling before they enable
it:

```console
$ rosec provider validate --wasm ./acme_vault.wasm
```

shows your signature's provenance, your policy claim, and the resolved
sandbox against their config. Point your install instructions at it.
