---
type: documentation
title: "Introduction"
---

Rosec brings your local vault and password managers into the Linux desktop. Applications can request a secret through the standard [Secret Service API](https://specifications.freedesktop.org/secret-service/latest/), while Rosec retrieves it from the appropriate provider.

## Where to next

- **[Install Rosec](installation/)** and enable it for your desktop session.
- **[Try the quickstart](quickstart/)** to save a sample password and read it back with `secret-tool`.
- **[Compare providers](providers/)** if you already have a Bitwarden account, a KeePassXC database, or another supported store.

More chapters cover the [CLI](cli/), [configuration](configuration/), [contributing to Rosec](developers/contributing/), [packaging](developers/packagers/), and [troubleshooting](troubleshooting/). Look up commands, settings, and plugin contracts in the [reference](reference/generated/).

## Why rosec

One user service presents a unified collection to applications that use `libsecret`. The built-in local vault works offline. Additional providers run as WASM plugins with access governed by their policies.

Rosec can also expose [SSH keys](ssh-agent/), [one-time codes](totp/), and [passkeys](fido2-passkeys/). [PAM](pam/) can unlock enrolled providers at login, and the [Secret portal](portal/) serves Flatpak applications.

## Status

KeePassXC file and Proton Pass support are experimental in this edition. Check the [release notes](https://github.com/jmylchreest/rosec/releases) when upgrading.
