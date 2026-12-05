---
type: documentation
title: "Quickstart"
---

Save a sample password in a local vault, then retrieve it using a standard Secret Service client. Start with [Rosec installed and enabled](../installation/#enable-as-the-secret-service-daemon) and the `secret-tool` command available.

## 1. Create a local vault

If you added a local vault during installation, skip to the unlock step. Otherwise, run:

```bash
rosec provider add local --id local
```

Choose and confirm a master password when prompted.

## 2. Unlock it

```bash
rosec provider local unlock
```

Enter the vault password at the prompt. Substitute your provider ID if you chose a different one.

## 3. Add an item

With the local vault as your session’s write provider, store a disposable example through Secret Service:

```bash
printf '%s' 'rosec-demo-value' | secret-tool store --label='Quickstart example' uri quickstart.example.invalid
```

## 4. Read it back

```bash
secret-tool lookup uri quickstart.example.invalid
```

You should see `rosec-demo-value`. This read goes through the desktop Secret Service, just as it would for another application.

## 5. Unlock at login with PAM (optional)

Install the PAM helper and module, then enable the Rosec hooks for the login manager or screen locker you use. The [PAM setup guide](../pam/#common-configurations) shows where the hooks go. Keep your current session open while testing.

**For the local vault you just created**, PAM can already unlock it if its password matches your Linux login password. If the passwords differ, add your login password as a second vault password:

```bash
rosec provider local password add --label pam
```

**For a cached provider**, such as Bitwarden Password Manager or Proton Pass, enroll while online. Bitwarden Secrets Manager also supports enrollment when you enable its offline cache. Find the provider ID with `rosec provider list`, then substitute it for `<id>`:

```bash
rosec provider <id> password add --login-password --label pam
rosec status
```

Follow the prompts for your provider credentials and Linux login password. In `CLASSES`, an enrolled remote provider shows `enrolled,remote`. The native vault shows `native-vault`. Both match the default PAM policy. To test, lock the vault with `rosec lock`, unlock your screen with your password, and check the provider’s `STATE` with `rosec status`.

## What's next

- [Configure Rosec](../configuration/) to change locking behavior or add another provider.
- [List SSH keys through the agent](../ssh-agent/).
- [Read one-time codes from the CLI or FUSE](../totp/).
- [Connect another provider](../providers/) or [set up login unlock](../pam/).
