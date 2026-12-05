---
type: documentation
title: "Flatpak app secrets (Secret Portal)"
---



Rosec supplies a per-application secret through the XDG Secret portal. Run `rosec enable` to install the backend registration for your session.

If your desktop already selects another Secret backend, add the following entry to the `[preferred]` section of its active portal configuration:

```ini
org.freedesktop.impl.portal.Secret=rosec
```

To create a per-user override, copy the desktop’s active portal configuration to `$XDG_CONFIG_HOME/xdg-desktop-portal/portals.conf` (usually under `~/.config`) before editing it. The broker uses the first matching file, so preserve the existing choices for other portals. Restart your desktop session to apply the selection. See `man 5 portals.conf` for the search order.

## How it works

Each confined app has a stable **app ID** (for example
`com.belmoussaoui.Authenticator`). When the app asks the portal for its secret,
rosec:

1. Searches your providers for an item whose `app_id` attribute matches, ranked
   by provider priority (then by whether it carries an `xdg:schema` hint).
2. If one exists, returns its secret. If not, it **generates a random secret,
   stores it** in your configured write provider (or the first writable provider by default), and returns that — so the app
   gets the same secret on every launch.

The secret is written straight to the app's file descriptor and never appears on
the bus. If your vault is **locked**, the request fails cleanly (the app sees no
secret) until you unlock.

## Migrating from gnome-keyring or oo7

rosec reads portal secrets that `gnome-keyring-daemon` or `oo7-portal` already
stored: it matches on `app_id` and accepts the secret under either the `secret`
or `password` attribute, so existing Flatpak apps keep working after you switch.

## Inspecting a portal secret

Portal items are ordinary vault items — find one by its `app_id` attribute:

```bash
rosec search app_id=com.belmoussaoui.Authenticator
```
