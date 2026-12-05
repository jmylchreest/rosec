---
type: documentation
title: "Installed components"
---

These are the Arch package paths.

| Component | Path | Role |
|-----------|------|------|
| `rosecd` | `/usr/bin/rosecd` | The daemon. Hosts D-Bus, SSH agent, FUSE mounts. Long-lived systemd user service. |
| `rosec` | `/usr/bin/rosec` | CLI for managing providers, items, locking. |
| `rosec-prompt` | `/usr/bin/rosec-prompt` | The default GUI prompter binary the daemon spawns when it needs a password. |
| `rosec-uhid` | `/usr/bin/rosec-uhid` | Optional privileged broker for [FIDO2 passkeys](../../fido2-passkeys/). Socket-activated system service; retains the virtual device and relays FIDO reports to the daemon. |
| `rosec-pam-unlock` | `/usr/lib/rosec/rosec-pam-unlock` | PAM helper; unlocks providers using your login password. |
| `pam_rosec.so` | `/usr/lib/security/pam_rosec.so` | The PAM module that captures the login password and forks `rosec-pam-unlock`. |
| Provider WASM | `/usr/lib/rosec/providers/*.wasm` | Sandboxed guest plugins. The host checks bundle trust against its configured keys or packaged hashes. |

User-local installs put binaries under `~/.local/bin/` and provider WASM under `~/.local/share/rosec/providers/`.
