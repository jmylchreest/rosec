# PAM Auto-Unlock

rosec ships a native PAM module (`pam_rosec.so`) that captures your login
password during the `auth` phase and passes it to `rosec-pam-unlock` during
the `session` phase. This unlocks your providers automatically at both
**initial login** and **screen unlock**.

If the session D-Bus is not yet available when the helper runs (e.g. very
early in the login sequence), rosecd automatically falls back to a private
embedded bus at `$XDG_RUNTIME_DIR/rosec/bus`. The PAM helper knows to check
that path. Once the session bus becomes available, rosecd migrates to it
transparently. No extra configuration is needed for this to work.

The module also handles **password changes** (`passwd`): when the `password`
PAM phase fires, it sends the old and new passwords to the daemon, which
updates local vault wrapping entries automatically.

## Setup

**1.** Install the PAM module and helper:

```bash
# From the AUR package (installed automatically):
#   /usr/lib/security/pam_rosec.so
#   /usr/lib/rosec/rosec-pam-unlock
#   /etc/pam.d/rosec

# Or build manually:
cd contrib/pam && make && sudo make install
```

**2.** If your login password differs from your vault master password, add it
as a wrapping entry:

```bash
rosec provider add-password <vault-id> --label pam
```

Enter your **login password** when prompted. If it matches your vault master
password, skip this step.

**3.** Add rosec to the PAM config for your display manager and screen locker.
A drop-in snippet is installed at `/etc/pam.d/rosec` — include it from
whichever PAM service files are used for login and screen unlock on your system.

The include needs to appear in the PAM files that are actually executed during
login and screen unlock. Whether `system-local-login` is in that chain depends
on your distribution and display manager — check which files your DM and screen
locker include, and add the rosec include to the appropriate ones.

### Common configurations

```
# /etc/pam.d/system-local-login — covers any DM or locker that includes this file:
auth      include   rosec
session   include   rosec
password  include   rosec
```

Do **not** add rosec to `/etc/pam.d/system-login` — that file is also used by
SSH and other remote services where there is no D-Bus session bus.

If your display manager uses a dedicated PAM config that does not include
`system-local-login`, add the rosec include there directly:

| Display manager / locker | PAM config |
|---|---|
| greetd | `/etc/pam.d/greetd` |
| GDM | `/etc/pam.d/gdm-password` |
| SDDM | `/etc/pam.d/sddm` |
| hyprlock | `/etc/pam.d/hyprlock` |
| swaylock | `/etc/pam.d/swaylock` |
| i3lock | `/etc/pam.d/i3lock` |

For example, on a greetd + hyprlock setup where greetd does not include
`system-local-login`:

```
# /etc/pam.d/greetd — add at the end:
auth      include   rosec
session   include   rosec
password  include   rosec

# /etc/pam.d/hyprlock — add at the end:
auth      include   rosec
session   include   rosec
```

### Fallback: pam_exec (no native module)

If you prefer not to install `pam_rosec.so`, the helper works standalone
via `pam_exec`. This only works for **screen unlock** (not initial login),
because `pam_exec expose_authtok` runs during the `auth` phase only — there
is no stash-and-replay for the `session` phase:

```
# /etc/pam.d/hyprlock — after auth:
auth  optional  pam_exec.so  expose_authtok quiet /usr/lib/rosec/rosec-pam-unlock
```

## Daemon identity

The daemon runs as the signed-in user. For automatic PAM unlock, the helper
verifies that the daemon is running a root-owned executable from a trusted
installation. It discovers `bin/rosecd` in the same installation as the
helper, including helpers installed under `lib/rosec` or `libexec/rosec`.
It also checks `/usr/bin/rosecd`.
A user profile can point into a system-managed package store.

Linux restricts access to the executable of a non-dumpable process. When
PAM starts as root, the module creates a private socket and a short-lived
verification worker before dropping to the login user. The unprivileged
helper pins the unique D-Bus owner and sends its broker-supplied process FD
to the worker. The worker checks the target UID and returns the executable's
device and inode. The helper compares these with the trusted installation
before sending a credential pipe to that same owner. This path works on the
session bus or rosec's embedded bus without a system bus or service manager.

A helper invoked directly as an ordinary user, including by an unprivileged
PAM application, uses the optional system-bus verifier `org.rosec.PamIdentity1`
for protected daemons. D-Bus activates the existing helper in verifier mode
on demand. The AUR packages ship its activation files. Source installations
can add them with `make -C contrib/pam install-identity` as root. Both paths
require the session or embedded broker to supply `ProcessFD` when the
daemon's executable cannot be inspected directly.

For split packages or custom layouts, set `ROSEC_PAM_DAEMON_PATH` at build
time to a comma-separated list of absolute or helper-relative daemon paths. This replaces the
default list. If the helper cannot
verify the daemon, or the installation is user-writable, OS login proceeds
and the vault can be unlocked manually.

## Security

- **Cannot block login:** `pam_rosec.so` returns `PAM_SUCCESS` on every
  error path — stash failure, fork failure, helper timeout, helper crash.
  The PAM config line uses `optional` as defence-in-depth.
- **Password zeroization:** The stashed password is zeroized with
  `explicit_bzero()` + volatile barrier on cleanup (PAM transaction end,
  stash overwrite, or explicit clear after use).
- **Password sent via pipe:** Never appears as a D-Bus message, argv
  argument, or environment variable. `rosec-pam-unlock` reads from stdin,
  passes to `rosecd` via pipe fd (SCM_RIGHTS).
- **Fire-and-forget:** The helper runs in the background (double-forked).
  Login and screen unlock are never delayed.
- **Minimal attack surface:** The `.so` is 17 KB of C with no runtime
  dependencies beyond libc and libpam. All crypto and D-Bus logic lives
  in the separate `rosec-pam-unlock` binary.
- **Process isolation:** All fds above stderr are closed in the child
  before exec. stdout/stderr are redirected to `/dev/null`.
