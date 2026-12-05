---
type: documentation
title: "Provider setup guides"
---


Each provider declares a set of capabilities — the optional pieces of functionality it supports beyond the bare Secret Service contract. The CLI shows capabilities that have a display code as single letters in the **CAPS** column of `rosec provider list` and `rosec status`.

For provider unlock with a physical USB security key, see [Unlock with a USB security key](../local/#unlock-with-a-usb-security-key). Rosec supports enrollment for native vaults and eligible offline caches.

For PAM login-password enrollment, Bitwarden Password Manager, Bitwarden Secrets Manager, and Proton Pass can restore a fresh offline snapshot. Enable offline caching on the provider first. Native vaults can use a matching vault password directly. [Set up login unlock](../../pam/)

## Provider declarations

[Compare current capabilities and policy options](../). For setup and usage, choose a provider guide.

- [Local vault](../local/)
- [Bitwarden Password Manager](../bitwarden/)
- [Bitwarden Secrets Manager](../bitwarden-sm/)
- [GNOME Keyring](../gnome-keyring/)
- [KeePassXC file](../keepassxc-file/)
- [Proton Pass](../protonpass/)
