---
sidebar_position: 2
---

# Installation

## Arch Linux (AUR)

```bash
# Pre-built binary release (recommended)
yay -S rosec-bin

# Optional providers (each a separate package — install only what you need)
yay -S rosec-provider-bitwarden-pm-bin
yay -S rosec-provider-bitwarden-sm-bin
yay -S rosec-provider-gnome-keyring-bin
yay -S rosec-provider-keepassxc-file-bin    # experimental
yay -S rosec-provider-protonpass-bin       # experimental
```

Source-build alternatives: `rosec` (release source) or `rosec-git` (latest `main`, bundles all WASM providers including Proton Pass). Both require the Rust toolchain.

## Build from source

Building the full project requires Rust 1.96 or newer and the `wasm32-wasip1` target. The standalone Bitwarden PM, Bitwarden SM, GNOME Keyring and KeePassXC providers can also be built with Rust 1.89.

```bash
git clone https://github.com/jmylchreest/rosec
cd rosec
rustup target add wasm32-wasip1

just install
```

Run `just install` as your ordinary user. It builds the project, uses `sudo` to install the four native binaries in `/usr/local/bin` and registers the identity verifier on the system bus. Bundled providers and their policies go in `/usr/local/lib/rosec/providers`. The host verifies both files against hashes embedded during the same build. The `just install-bin` and `just install-wasm` recipes both run the full install so the daemon and providers stay in sync. Use one native installation method per machine. Distribution packages and source installations register the same D-Bus service.

On a running systemd host, reload the service definitions and D-Bus configuration:

```bash
sudo systemctl daemon-reload
sudo busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
```

Interactive `rosec unlock` needs a trusted, root-owned daemon. With the standard hardened daemon it also needs a running system bus, an activated identity verifier, and a session or embedded bus that supplies the process file descriptor. This applies to password-only unlock too. On a host without systemd, reload the system D-Bus configuration using the host's service manager. The verifier supports direct D-Bus activation.

`just uninstall` removes system files recorded by the source installer. It preserves modified and replaced files. If installation reports an unmanaged file, check which package or earlier installation owns it and move it aside or uninstall that package before retrying.

### Upgrade from a user-local installation

After `just install`, put `/usr/local/bin` ahead of the old rosec binaries in your shell's PATH. Run these commands as the desktop user to rewrite the existing activation files and start the newly installed daemon:

```bash
/usr/local/bin/rosec enable --force
systemctl --user restart rosecd
/usr/local/bin/rosec unlock
```

If you launch the daemon yourself, update the launch command to `/usr/local/bin/rosecd` and restart it. The new daemon uses the existing user configuration and vault files.

## Enable as the Secret Service daemon

Once installed, `rosec enable` writes the systemd user units and D-Bus activation files that make rosec the implementation of `org.freedesktop.secrets` for your session. It also masks `gnome-keyring-daemon` so the two don't fight over the bus name.

```bash
rosec enable
systemctl --user start rosecd

# Confirm it's the active Secret Service
busctl --user list | grep secrets
```

If `gnome-keyring-daemon` keeps grabbing the bus name on login, rerun `rosec enable --force` and check the [Troubleshooting guide](./troubleshooting).

## Disabling rosec

To hand the Secret Service back to gnome-keyring, `rosec disable` removes the
D-Bus activation overrides and un-hides the upstream autostart files:

```bash
rosec disable
systemctl --user stop rosecd
```

Your providers and config are left untouched — rerun `rosec enable` to switch
back.

## Add your first provider

```bash
# Local encrypted vault — fully writable, offline-only
rosec provider add local

# Or an existing remote source
rosec provider add bitwarden       # prompts for email + master password
rosec provider add keepassxc-file path=~/Passwords.kdbx
rosec provider add protonpass --id proton  # see the Proton Pass guide for PAT setup
```

Then unlock it:

```bash
rosec unlock                   # all configured providers
rosec provider auth <id>       # one specific provider
```

## FIDO2 / WebAuthn support {#fido2}

Optional. Install this only if you want rosec to serve your passkeys to
browsers as a virtual security key. See [FIDO2 passkeys](fido2-passkeys) for
what it does and how to use it.

It needs one extra system service, the **`rosec-uhid` broker**. `/dev/uhid`
(the kernel's virtual-HID facility) is root-only, so a tiny privileged broker
creates the device and hands it to your unprivileged daemon — rosecd itself
never runs as root.

On Arch, install the separate package:

```bash
paru -S rosec-uhid-bin      # or your AUR helper of choice
sudo systemctl enable --now rosec-uhid.socket
```

Or install it by hand from `contrib/uhid/` in the source tree:

```bash
sudo install -Dm755 rosec-uhid         /usr/bin/rosec-uhid
sudo install -Dm644 rosec-uhid.socket   /usr/lib/systemd/system/rosec-uhid.socket
sudo install -Dm644 rosec-uhid.service  /usr/lib/systemd/system/rosec-uhid.service
sudo install -Dm644 modules-load.conf   /usr/lib/modules-load.d/rosec-uhid.conf
sudo install -Dm644 69-rosec-uhid.rules /usr/lib/udev/rules.d/69-rosec-uhid.rules
sudo systemctl enable --now rosec-uhid.socket
```

The `uhid` module must be loaded for `/dev/uhid` to exist — the
`modules-load.d` file loads it at the next boot; to use it now without
rebooting, `sudo modprobe uhid`. (The broker's unit is hardened with
`ProtectKernelModules=yes`, so it cannot load the module itself.)

Then enable the frontend for your session — set `fido2 = true` under
`[service]` in your [configuration](configuration) and restart the daemon:

```bash
systemctl --user restart rosecd
```

This is a per-user, opt-in desktop feature: each user's device is isolated
(owned by that user at `0600`), so it is safe alongside other local users —
there is just no reason to install the broker on a headless server.

## What runs where

| Component | Path | Role |
|-----------|------|------|
| `rosecd` | `/usr/bin/rosecd` | The daemon. Hosts D-Bus, SSH agent, FUSE mounts. Long-lived systemd user service. |
| `rosec` | `/usr/bin/rosec` | CLI for managing providers, items, locking. |
| `rosec-prompt` | `/usr/bin/rosec-prompt` | The default GUI prompter binary the daemon spawns when it needs a password. |
| `rosec-uhid` | `/usr/bin/rosec-uhid` | Optional privileged broker for [FIDO2 passkeys](fido2-passkeys). Socket-activated system service; creates the virtual security-key device and exits. |
| `rosec-pam-unlock` | `/usr/lib/rosec/rosec-pam-unlock` | PAM helper; unlocks providers using your login password. |
| `pam_rosec.so` | `/usr/lib/security/pam_rosec.so` | The PAM module that captures the login password and forks `rosec-pam-unlock`. |
| Provider WASM | `/usr/lib/rosec/providers/*.wasm` | Sandboxed guest plugins. Each `.wasm` carries a `.wasm.minisig` signature checked by the host on load. |

Source installs put native binaries under `/usr/local/bin/` and bundled providers under `/usr/local/lib/rosec/providers/`.
