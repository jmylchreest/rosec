---
type: documentation
title: "Provider setup guides"
---


Each provider declares a set of capabilities — the optional pieces of functionality it supports beyond the bare Secret Service contract. The CLI shows capabilities that have a display code as single letters in the **CAPS** column of `rosec provider list` and `rosec status`.

For provider unlock with a physical USB security key, see [Unlock with a USB security key](../local/#unlock-with-a-usb-security-key). Rosec supports enrollment for native vaults and eligible offline caches.

## Linux login-password enrollment

Rosec can offer [PAM enrollment](../../pam/) when it can wrap a key or credential that unlocks the provider locally.

- **Local providers** need a key or credential that Rosec can wrap safely. Native vaults wrap the vault key. KeePassXC wraps the password component and opens the live database with any configured key file.
- **Remote providers** need an enabled offline cache. Rosec wraps the snapshot key and can restore a fresh snapshot for Bitwarden Password Manager, Bitwarden Secrets Manager, and Proton Pass.

## Provider declarations

[Compare current capabilities and policy options](../). For setup and usage, choose a provider guide.

- [Local vault](../local/)
- [Bitwarden Password Manager](../bitwarden/)
- [Bitwarden Secrets Manager](../bitwarden-sm/)
- [GNOME Keyring](../gnome-keyring/)
- [KeePassXC file](../keepassxc-file/)
- [Proton Pass](../protonpass/)
