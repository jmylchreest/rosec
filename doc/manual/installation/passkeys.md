---
type: documentation
title: "Install passkey support"
---

Optional. Install this only if you want rosec to serve your passkeys to
browsers as a virtual security key. See [FIDO2 passkeys](../../fido2-passkeys/) for
what it does and how to use it.

It needs one extra system service, the **`rosec-uhid` broker**. `/dev/uhid`
(the kernel's virtual-HID facility) is root-only, so a tiny privileged broker
owns the virtual device. Your user daemon communicates with it through a report socket.

On Arch, install the separate package:

```bash
paru -S rosec-uhid-bin      # or your AUR helper of choice
sudo systemctl enable --now rosec-uhid.socket
```

Building manually? [Install the UHID broker from source](../from-source/#install-the-uhid-broker-from-source).

## Enable passkeys for your session

The `uhid` module must be loaded for `/dev/uhid` to exist — the
`modules-load.d` file loads it at the next boot; to use it now without
rebooting, `sudo modprobe uhid`. (The broker's unit is hardened with
`ProtectKernelModules=yes`, so it cannot load the module itself.)

Enable the frontend for your session — set `fido2 = true` under
`[service]` in your [configuration](../../configuration/) and restart the daemon:

```bash
systemctl --user restart rosecd
```

This is a per-user, opt-in desktop feature: each user's device is isolated
(owned by that user at `0600`), so it is safe alongside other local users —
there is just no reason to install the broker on a headless server.
