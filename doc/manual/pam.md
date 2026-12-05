---
type: documentation
title: "PAM Auto-Unlock"
---

When you log in or unlock your screen, Rosec tries your Linux password against locked vaults that can check it locally. For online providers, PAM can unlock a local snapshot using an enrolled login password. Set up the provider first and confirm that you can unlock it with Rosec.

## Setup

**Check the installation.** On Arch, the `rosec`, `rosec-bin` and `rosec-git` AUR packages install the helper. The binary package includes the module when its release archive supplies it. Check both installed files with:

```bash
pacman -Qo /usr/lib/rosec/rosec-pam-unlock /usr/lib/security/pam_rosec.so
```

For a source build, follow the [PAM installation steps](../installation/from-source/#install-pam-support).

**Prepare your provider.** Replace `<id>` with the ID from `rosec provider list`.

- **Local vault:** If your vault password matches your login password, the vault is ready. Otherwise run `rosec provider <id> password add --label pam` and add your login password as another unlock password.
- **GNOME Keyring:** If the keyring password matches your Linux password, PAM can unlock it directly.
- **Cached provider:** Enable offline caching on a [provider that supports enrollment](../providers/capabilities/). Run `rosec provider <id> password add --login-password --label pam` while online. Rosec checks your provider credentials, refreshes its snapshot, and verifies your Linux password through `/etc/pam.d/rosec-enroll`. The shipped verifier uses `pam_unix`; directory-backed accounts need a verifier for their password.

### Restrict unlock to enrolled providers

To allow only providers with an explicit login-password enrollment, run:

```sh
rosec config set service.pam_enrolled_only true
```

This skips GNOME Keyring and native vaults, including native vaults with a password labeled `pam`. Set the value to `false` to restore the default. This setting applies to login and screen unlock. The PAM password-change hook keeps its existing rotation behavior.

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
