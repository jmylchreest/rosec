---
type: documentation
title: "PAM Auto-Unlock"
---

By default, a password login or screen unlock can restore providers with an explicit login-password enrollment. Use `service.pam_allowed_providers` to choose whether other locked providers can also try your Linux password.

## Setup

**Check the installation.** On Arch, the `rosec`, `rosec-bin` and `rosec-git` AUR packages install the helper. The binary package includes the module when its release archive supplies it. Check both installed files with:

```bash
pacman -Qo /usr/lib/rosec/rosec-pam-unlock /usr/lib/security/pam_rosec.so
```

For a source build, follow the [PAM installation steps](../installation/from-source/#install-pam-support).

**Prepare your provider.** Replace `<id>` with the ID from `rosec provider list`.

- **Local vault:** With `local` or `all`, if your vault password matches your login password, the vault is ready. Otherwise run `rosec provider <id> password add --label pam` and add your login password as another unlock password.
- **GNOME Keyring:** With `local` or `all`, if the keyring password matches your Linux password, PAM can unlock it directly.
- **Cached provider:** Enable offline caching on a [provider that supports enrollment](../providers/capabilities/). Run `rosec provider <id> password add --login-password --label pam` while online. Rosec checks your provider credentials, refreshes its snapshot, and verifies your Linux password through `/etc/pam.d/rosec-enroll`. The shipped verifier uses `pam_unix`; directory-backed accounts need a verifier for their password.

### Choose which providers PAM may unlock

| `service.pam_allowed_providers` | Eligible providers |
| --- | --- |
| `"none"` or `false` | Disable login and screen auto-unlock. |
| `"enrolled-only"` or `"enrolled"` (default) | Restore providers with an explicit login-password enrollment. |
| `"local"` | Also try matching passwords on unenrolled local providers, including native vaults and GNOME Keyring. |
| `"remote"` | Try enrolled providers and unenrolled remote providers. Ordinary local vaults stay locked. |
| `"all"` or `true` | Try enrolled providers and both kinds of unenrolled provider. |

**How Rosec distinguishes local from remote.** Local and remote describe how an unenrolled provider checks its primary password. Native Rosec vaults are local. For a WASM provider, Rosec checks its effective network host allowlist, configured readiness probes and notifications capability. It classifies the provider as local only when the allowlist and probes are both empty and notifications are unsupported. GNOME Keyring meets those conditions. Proton Pass uses a remote unlock path even when it has a snapshot on disk.

For example, to let GNOME Keyring and an unenrolled Proton Pass provider both try your login password:

```sh
rosec config set service.pam_allowed_providers all
```

With `remote` or `all`, each eligible unenrolled remote provider can use your Linux password for online authentication. A provider that requests another factor stays locked for interactive unlock. In every enabled mode, a provider with an enrolled slot uses that slot exclusively, including when its snapshot is unusable or the password fails.

Upgrade the daemon and PAM helper together. Select `local` to retain the previous default. A native vault password labeled `pam` is an ordinary vault password. These settings govern login and screen unlock. Password changes use the separate PAM password-change hook.

### Common configurations

Use the PAM service that your local login or locker actually runs, such as `greetd`, `gdm-password`, or `swaylock`. Check its existing includes first. Keep a working login session open while testing changes.

| When | Rule to include | Where it belongs |
| --- | --- | --- |
| Password login or screen unlock | `auth include rosec` | After the authentication module that supplies the password. This hook alone can unlock an already-running vault for swaylock. |
| Opening the login session | `session include rosec` | In the local login session stack. It retries if the daemon was starting during authentication. |
| Changing the Linux password | `password include rosec` | After the module that updates the Linux password, in the password-change stack. |

The package supplies the optional module rules in `/etc/pam.d/rosec`. Scope the includes to the intended local services. A shared stack such as `system-login` can also affect SSH.

### Fallback: pam_exec (no native module)

For a locker that only runs the authentication phase, the helper can also read the password through `pam_exec`. It cannot retry during session startup in this configuration.

```text
auth optional pam_exec.so expose_authtok quiet /usr/lib/rosec/rosec-pam-unlock
```

## If the vault stays locked

- **After boot or a password change:** Unlock the provider online, then repeat enrollment if the cached snapshot expired or the stored password no longer works.
- **Only in a user-run screen locker:** Check the [daemon identity verifier](#daemon-identity). The optional PAM hook lets the screen unlock even when the vault stays locked.
- **After replacing a provider token or moving machines:** Enroll again for that installation and account. To inspect or revoke a slot, use `rosec provider <id> password list` or `rosec provider <id> password remove <entry-id>`.

## Daemon identity

The helper verifies the user and executable behind the daemon’s D-Bus connection before passing a password through a pipe. A root-started PAM login can verify a hardened daemon through a private worker. A user-run locker and interactive CLI unlock need the system-bus identity service to verify a hardened daemon.

### On-demand activation of the system verifier

The AUR packages and `just install` ship the activation files and system-bus policy. D-Bus starts the verifier on demand. [Source installation and system-bus reload](../installation/from-source/#build-and-install) · [Packager instructions](../developers/packagers/)

### Trusted daemon paths

For a custom layout, configure the trusted daemon location at build time. See the [packager guide](../developers/packagers/).

## Security

A full Rosec data backup can include the installation secret and cached enrollment. Protect it as vault data. Restoring an old full backup can also restore an earlier enrollment.
