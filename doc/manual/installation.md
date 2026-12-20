---
type: documentation
title: "Installation"
---

Install the CLI and daemon, enable Rosec for your desktop session, then add your first provider.

## Nix and NixOS

[Install with the Rosec flake](nix/) for all five WASM providers, NixOS service integration and optional PAM unlock and FIDO2 support.

## Arch Linux (AUR)

```bash
yay -S rosec-bin
```

Start with the built-in local vault, or install the plugin for your provider. See [Compare providers](../providers/capabilities/).

`rosec-git` builds the latest `main` and bundles all WASM providers, including Proton Pass. To build a stable version, use the [release source archive](from-source/#build-from-a-release-snapshot). Both source builds require the Rust toolchain.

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

## Upgrading from v0.1.0

- Upgrade the daemon, CLI, prompt, and PAM helper together, then restart the daemon. For an older user-local source install, follow the [activation and identity-verifier migration](from-source/#upgrade-from-a-user-local-installation).
- Preserve the original 32-byte `machine-key` in the Rosec data directory (normally `~/.local/share/rosec`). Rosec requires a user-owned real directory and key file and uses permissions `0700` and `0600` respectively. If either was symlinked, move the original data into place before restarting. Existing encrypted provider credentials depend on that key.
- Authenticate online once to refresh old provider snapshots before depending on offline unlock. For PAM, enroll each eligible cached provider using the [quickstart](../quickstart/). Native vaults with a matching login password work under the default policy.
- Before enrolling a USB security key, read the [vault format and downgrade guidance](../providers/local/#unlock-with-a-usb-security-key). Disabling an offline cache also affects enrolled credentials. [Offline cache settings](../configuration/)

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
