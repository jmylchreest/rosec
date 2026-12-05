---
type: documentation
title: "Supported operations and limits"
---

## Supported behavior

| Feature | Current behavior |
|---|---|
| Sync | Full sync of direct vault shares, including nested folders. A temporary outage can leave a fresh encrypted snapshot readable. A confirmed authentication rejection locks the provider. See [sync recovery](../recovery/#sync-recovery). |
| Login | Username, email and first URL are public; password, notes and primary TOTP are sensitive. |
| TOTP | Primary and additional custom TOTP fields work with `rosec totp get`; additional fields appear as separate entries. |
| Note | Note contents are sensitive. |
| Card | Number, cardholder, CVV, expiry and PIN are sensitive. Canonical fields include `cardholder`, `number`, `code`, `exp_month`, `exp_year` and `pin`. |
| Identity | All mapped identity values are sensitive, including contact and address details. |
| SSH key | Public/private attributes and SSH-agent enumeration/signing. Signing requires confirmation. |
| Wi-Fi | SSID/security type are public; password is sensitive. |
| Alias | The alias email address is public. Alias management and mailbox destinations are not exposed. |
| Custom | Text, hidden, TOTP and timestamp values are sensitive, named `custom.SECTION.FIELD` or `custom.FIELD`. Duplicate names reject the sync. |
| Passkeys | Existing ES256 and Ed25519 synced credentials can sign through rosec FIDO2. Creation and counter updates are unsupported. |
| Offline cache | Encrypted local snapshot bound to the installation and PAT registration, with optional Linux login-password unlock; maximum age defaults to ten days (`[provider.cache].max_age_days`). |
| Notifications | No push subscription; use periodic/manual full sync. |
| Write / password change | Intentionally unsupported. Use Proton's applications to edit vault contents. |

Capabilities are `Sync`, `Totp`, `Ssh`, `Fido2` and `OfflineCache`. Item types are `login`, `note`,
`card`, `identity`, `ssh-key` or `generic`. Wi-Fi, alias and custom items also have
`proton_type`. The public attributes are visible to Secret Service clients, so
SSIDs, usernames, login URLs and alias addresses are not treated as secrets.

## Current limits and failure behavior

The provider supports direct vault shares and item content formats 1 through 8. The guest accepts at most 32 shares, 10,000 active items and 32 MiB
of decrypted content per sync. Individual item content is capped at 1 MiB; API
responses are capped at 8 MiB in the guest. Duplicate IDs, malformed responses,
authentication failures and exceeded limits clear the snapshot and lock it.
If the connectivity probe fails during unlock, rosec can restore the encrypted
snapshot. It contains no PAT or session tokens. Cached data is marked unconfirmed;
remote revocation cannot be checked offline. Unlock again with connectivity to
resume online sync. Setting `offline_cache = false` disables this feature.
Each vault supports at most 1,024 folders; cycles and missing parents are rejected.
Cache snapshots over 24 MiB of serialized data are not saved. Host cache format v2
uses Argon2id; older host caches need an online unlock to regenerate.

Register the PAT once with a separate local passphrase. The host encrypts it using
Argon2id, a random salt and the installation key; later unlocks use the passphrase.
Wrong passwords preserve the saved registration. Re-run `rosec provider proton unlock --force` to
replace the PAT/passphrase. Restore the installation key alongside encrypted
credentials, or re-register if that key or passphrase is lost.

Access-token expiry permits one refresh attempt. Permission denials do not retry.
Normal lock attempts to revoke this API session and clears local state even if the
network request fails. Cancellation/traps may prevent remote logout; lock does not
revoke the registered PAT. Worker cancellation, timeout and malformed responses
invalidate the guest before later requests can access its state.

The host uses Extism 1.40.0 with Wasmtime 48 LTS (48.0.11 or newer) and requires Rust 1.96 or newer.
Both host and guest cap Proton responses at 8 MiB. Guest execution is capped at
60 seconds, caller waits at 65 seconds, and individual HTTP operations at 10 seconds.
Secret cleanup covers owned guest allocations and rosec transport buffers, but
complete erasure of upstream library and compiler copies is not proven.

The provider tries to decode items in unknown content formats. After each sync it logs a count for each unknown format with a link to report it. An unreadable item is logged and
skipped so other items in the vault can still sync.

Passkeys with unknown encodings, unsupported curves or nonzero stored counters
are rejected rather than silently misused. Canonical identity fields include
`ssn`, `phone`, `address1`, `postal_code`, `state` and `country`; other Proton
fields retain their original names. Public attributes can also be retrieved via
the protected secret lookup interface. Custom field values and notes are never
published as public attributes.

Remote revocation cannot invalidate an already downloaded offline cache.
Folder hierarchy and passkeys have synthetic fixture coverage; a browser/UHID
login with a real Proton-stored passkey has not been verified. Group shares,
non-vault shares and PRF/hmac-secret extensions are unsupported.
