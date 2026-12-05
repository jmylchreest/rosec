---
type: documentation
title: "Installation"
---

Install the CLI and daemon, enable Rosec for your desktop session, then add your first provider.

## Arch Linux (AUR)

```bash
yay -S rosec-bin
```

Start with the built-in local vault, or install the plugin for your provider. See [Compare providers](../providers/capabilities/).

`rosec` (release source) or `rosec-git` (latest `main`, bundles all WASM providers including Proton Pass) are also available. Both require the Rust toolchain. For a manual build, follow [Build from source](from-source/).

## Enable as the Secret Service daemon

Once installed, `rosec enable` writes the systemd user units and D-Bus activation files that make rosec the implementation of `org.freedesktop.secrets` for your session. Use `rosec enable --mask` if you need to suppress a competing GNOME Keyring service.

```bash
rosec enable
systemctl --user start rosecd

# Confirm it's the active Secret Service
busctl --user list | grep secrets
```

If `gnome-keyring-daemon` keeps grabbing the bus name on login, run `rosec enable --force --mask` to update the existing activation files and check the [Troubleshooting guide](../troubleshooting/).

## Add your first provider

```bash
rosec provider add local --id local
rosec provider local unlock
```

[Follow the quickstart](../quickstart/) to store and read your first item.

## Optional packages

- `rosec-provider-bitwarden-pm-bin`
- `rosec-provider-bitwarden-sm-bin`
- `rosec-provider-gnome-keyring-bin`
- `rosec-provider-keepassxc-file-bin` (experimental)
- `rosec-provider-protonpass-bin` (experimental)

For browser passkeys, [install the UHID broker](passkeys/). For package paths and service roles, see [installed components](components/).

## Disabling rosec

To hand the Secret Service back to gnome-keyring, `rosec disable` removes the
D-Bus activation overrides and un-hides the upstream autostart files:

```bash
rosec disable
systemctl --user stop rosecd
```

Your providers and config are left untouched — rerun `rosec enable` to switch
back.
