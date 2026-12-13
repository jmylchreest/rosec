---
type: documentation
title: "Troubleshooting"
---


## Chrome / Vivaldi / Chromium — "Encrypted keystore changed or is now unavailable"

This happens when Chromium-based browsers find their "Chrome Safe Storage"
encryption key has a different value than expected. The most common cause when
running rosec is **cross-provider duplication**: the same item exists in two
providers (e.g. `gnome-keyring` and your `local` vault) with different secret
values, and deduplication picks the wrong copy.

### Find the competing copies

With both providers unlocked, inspect their Safe Storage records directly. The following example uses `gnome-keyring` and `local` as provider IDs and requires `jq`. It displays IDs, labels and public attributes. The raw JSON also contains the secret, so keep the pipe to `jq` in place.

```bash
for provider in gnome-keyring local; do
  rosec search --no-dedup --provider "$provider" --format=json application=chrome |
    jq '.[] | {provider, id, label, attributes}'
done
```

Check the application, label and `xdg:schema` on each record. Browser variants can use different values. Identify which provider holds the key that worked with this browser profile before Rosec took over. The newest record can contain a newly generated key.

### Restore a known working key

Close the browser. The following Python 3 example replaces the secret in one existing, generic Safe Storage record in the local vault. Set the two IDs and both schema values to the ones you inspected. It keeps the destination label and client attributes, passes the original key bytes to Rosec as base64 over stdin, and reads the result back to verify it. It stops if the destination filter matches multiple records.

```bash
python3 - <<'PY'
import json
import subprocess

source_id = "REPLACE_WITH_ORIGINAL_ITEM_ID"
target_id = "REPLACE_WITH_LOCAL_ITEM_ID"
application = "chrome"
source_schema = "chrome_libsecret_os_crypt_password_v2"
target_schema = "chrome_libsecret_os_crypt_password_v2"

def records(provider, schema):
    command = ["rosec", "search", "--no-dedup", "--provider", provider,
               "--format=json", "application=" + application, "xdg:schema=" + schema]
    return json.loads(subprocess.check_output(command))

source = [r for r in records("gnome-keyring", source_schema) if r["id"] == source_id]
target = records("local", target_schema)
if len(source) != 1 or not source[0]["secret_base64"]:
    raise SystemExit("Missing source record or unreadable secret")
if len(target) != 1 or target[0]["id"] != target_id:
    raise SystemExit("Destination must match exactly one record with the selected ID")

item = target[0]
if item["attributes"].get("rosec:type", "generic") != "generic":
    raise SystemExit("This example expects a generic Safe Storage item")
quote = lambda s: json.dumps(s, ensure_ascii=False)
lines = ["[item]", "label = " + quote(item["label"]), 'type = "generic"', "[attributes]"]
lines += [quote(k) + " = " + quote(v) for k, v in item["attributes"].items()
          if not k.startswith("rosec:")]
key = source[0]["secret_base64"]
lines += ["[secrets]", "secret = { base64 = " + quote(key) + " }"]
subprocess.run(["rosec", "item", "import", "--provider", "local", "--force"],
               input="\n".join(lines), text=True, check=True)
restored = records("local", target_schema)
if len(restored) != 1 or restored[0]["id"] != target_id or restored[0]["secret_base64"] != key:
    raise SystemExit("The destination could not be verified")
print("Local Safe Storage key restored and verified.")
PY
```

Reopen the browser with the same profile.

> **Alternative:** if you'd rather keep the original copy as the live source,
> set `dedup_strategy = "priority"` and list its provider **first** in
> `[[provider]]` ordering. The dedup layer will then surface it as the winner
> automatically — no copying needed. This affects every cross-provider
> duplicate, not just `application=chrome`, so prefer the targeted import
> above unless you know all the duplicates should flip together.

> **Why does this happen?** When rosec replaced `gnome-keyring-daemon` as the
> Secret Service provider, Chromium's `CreateItem` call stored a new encryption
> key in rosec's write target (your local vault). The original key in
> gnome-keyring was still present but had a different value. Depending on which
> copy won deduplication, Chromium could see the wrong key on its next startup.

## Self-signed certificates / Vaultwarden with private CA

By default, rosec uses Mozilla's bundled root certificates for TLS verification.
Self-signed certs or certs signed by a private CA are not in this bundle, so
connections will fail even if your OS trusts the CA.

Set `tls_mode = "system"` on your provider to use the OS trust store instead:

```toml
[[provider]]
id   = "bitwarden"
kind = "bitwarden-pm"
tls_mode = "system"

[provider.options]
email    = "user@example.com"
base_url = "https://vaultwarden.example.com"
```

Make sure your CA certificate is installed in the system trust store (e.g. via
`update-ca-certificates` on Debian/Ubuntu or `trust anchor` on Arch/Fedora).

> **Important:** The certificate presented by the server must be a leaf
> (end-entity) certificate signed by the CA in the trust store. A bare
> self-signed certificate added directly as a trust anchor will be rejected with
> a `CaUsedAsEndEntity` error because TLS libraries treat trust-store entries as
> CA certificates, which are not valid end-entity certificates.
>
> To set this up correctly, create a private CA and use it to sign a server
> certificate:
>
> ```bash
> # 1. Create a CA
> openssl req -x509 -newkey rsa:2048 -keyout ca-key.pem -out ca-cert.pem \
>   -days 365 -nodes -subj "/CN=My Private CA" \
>   -addext "basicConstraints=critical,CA:true" \
>   -addext "keyUsage=critical,keyCertSign,cRLSign"
>
> # 2. Create a server key + CSR
> openssl req -newkey rsa:2048 -keyout server-key.pem -out server.csr \
>   -nodes -subj "/CN=vaultwarden.example.com"
>
> # 3. Sign the server cert with the CA
> openssl x509 -req -in server.csr -CA ca-cert.pem -CAkey ca-key.pem \
>   -CAcreateserial -out server-cert.pem -days 365 \
>   -extfile <(printf 'subjectAltName=DNS:vaultwarden.example.com,IP:127.0.0.1\nbasicConstraints=CA:false\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth')
> ```
>
> Install `ca-cert.pem` in the system trust store and configure your server with
> `server-cert.pem` and `server-key.pem`.

By default, readiness probes inherit the same TLS mode. You can override this
separately with `tls_mode_probe` (accepts `"bundled"`, `"system"`, or
`"disabled"` to skip TLS verification entirely).

## Removing a v0.1.0 offline provider snapshot

v0.1.0 stored offline vault snapshots at
`$XDG_DATA_HOME/rosec/cache/<provider-id>.bin` (by default
`~/.local/share/rosec/cache/<provider-id>.bin`). The file records no configuration
path or account identity. Disabling offline caching for a managed provider
removes its current, account-scoped snapshot. If a matching legacy file exists,
the daemon logs its path for review.

Before deleting it, check all configurations and older rosec installations that
use this data directory and provider ID, including custom plugins. Once the
snapshot is no longer needed, run the following command as its owning user.
The command also works after a provider has been removed.

```sh
rosec provider --id work purge-legacy-cache --yes
```

This removes only the legacy vault snapshot for `work`. It leaves enrollment,
remembered authentication, and current account-scoped snapshots intact.

## A provider stays locked after `rosec unlock`

Run `rosec unlock` in a terminal or `rosec unlock --gui` for dialogs.
Rosec first tries eligible local methods. An enrolled provider can use your
Linux login password to open its cached vault. Native and local file providers
can use their local vault keys. The opening prompt lists only providers that
can try a local password. If none can, Rosec goes straight to provider sign-in.

If a provider needs online authentication, Rosec identifies the provider and
asks for its own credentials. For Bitwarden, enter your Bitwarden master
password at that prompt and complete any registration or two-step challenge.
In the terminal, press Enter at the first empty sign-in field to skip that
provider and continue with the others.

A successful online sign-in refreshes the offline vault when caching is
enabled. If an existing login-password enrollment needs repair, Rosec offers
to restore it. If you already entered a Linux login password during this
terminal unlock, answer `y` to reuse it for this provider. Otherwise, enter
your Linux login password at the restore prompt. Rosec verifies it locally
with PAM before restoring access. Press Enter at either prompt to leave
the vault unlocked for this session and decide later.

Use `rosec unlock --local-only` to skip all online authentication attempts.
Each successful result identifies the local key, file-provider password, or
enrolled snapshot that opened it. Interactive local success refreshes the local
item inventory. Background sync can later use a provider session according to
its configured schedule. PAM follows `service.pam_allowed_providers`. Its default
uses native vault passwords and enrolled snapshots locally. Adding `"remote"`
allows an unenrolled remote provider to use the Linux password online.
See [PAM provider selection](../pam/#choose-which-providers-pam-may-unlock).
