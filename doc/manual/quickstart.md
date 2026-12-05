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

## What's next

- [Configure Rosec](../configuration/) to change locking behavior or add another provider.
- [List SSH keys through the agent](../ssh-agent/).
- [Read one-time codes from the CLI or FUSE](../totp/).
- [Connect another provider](../providers/) or [set up login unlock](../pam/).
