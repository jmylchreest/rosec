# rosec

rosec integrates multiple secret backends into one secure desktop experience on Linux. Configure providers once and a single systemd user service serves them everywhere your system already looks: the [`org.freedesktop.secrets`](https://specifications.freedesktop.org/secret-service/latest/) Secret Service, an SSH agent, live TOTP files, FIDO2/WebAuthn passkeys, and PAM unlock at login. No application changes required.

📖 **Documentation:** [jmylchreest.github.io/rosec](https://jmylchreest.github.io/rosec)

## Features

| | |
|---|---|
| **Providers** | Local encrypted vault, Bitwarden Password Manager, Bitwarden Secrets Manager, read-only [Proton Pass](https://jmylchreest.github.io/rosec/providers/protonpass) (experimental), KeePassXC `.kdbx` files, read-only GNOME Keyring (for migration). All appear as one unified collection. |
| **Secret Service** | Drop-in `org.freedesktop.secrets` implementation, replacing GNOME Keyring's. Works with `libsecret`, `secret-tool`, and anything that talks to the bus directly. |
| **SSH agent** | Unlocked providers advertising SSH support supply keys to the built-in agent at `$XDG_RUNTIME_DIR/rosec/agent.sock`. Optional FUSE tree exposes public keys and generated `~/.ssh/config` snippets. |
| **TOTP** | Items with a TOTP seed appear as live files under `$XDG_RUNTIME_DIR/rosec/totp/`. `cat` for the current code. |
| **FIDO2 passkeys** | Opt-in virtual security key. Browsers register passkeys with an unlocked writable FIDO2 provider and sign in with credentials from supported providers. Requires the optional `rosec-uhid` broker. |
| **PAM unlock** | By default PAM tries native vault passwords and restores enrolled provider caches. You can opt in to other local providers or remote authentication. |
| **XDG Portal** | Sandboxed apps (Flatpak, Snap) get per-app secrets via the `org.freedesktop.impl.portal.Secret` backend. |
| **Sandboxed plugins** | Non-built-in providers run as Extism WASM guests with per-file allow-listing. A plugin cannot read anything you did not authorise. |

## Install

### Nix and NixOS

[Install with the Rosec flake](doc/manual/installation/nix.md) for all five WASM providers, NixOS service integration and optional PAM unlock and FIDO2 support.

### Arch Linux (AUR)

```bash
yay -S rosec-bin                              # daemon, CLI, PAM helper

yay -S rosec-provider-bitwarden-pm-bin        # optional providers, install only what you need
yay -S rosec-provider-bitwarden-sm-bin
yay -S rosec-provider-gnome-keyring-bin
yay -S rosec-provider-keepassxc-file-bin      # experimental
yay -S rosec-provider-protonpass-bin          # experimental

yay -S rosec-uhid-bin                         # optional privileged broker for FIDO2 passkeys
sudo systemctl enable --now rosec-uhid.socket # only needed with rosec-uhid-bin
```

For the latest source build, `rosec-git` bundles all WASM providers, including Proton Pass.

### Build from source

```bash
git clone https://github.com/jmylchreest/rosec
cd rosec
rustup target add wasm32-wasip1
just install        # builds as your user, then uses sudo to install the CLI and identity verifier
```

The source installer puts the native binaries in `/usr/local/bin` and installs their verified provider bundles under `/usr/local/lib/rosec/providers`. Reload the system bus configuration after installation. If you previously installed under `~/.local/bin`, update the activation paths before restarting the daemon. [Source installation and upgrade steps](https://jmylchreest.github.io/rosec/docs/branches/dev/installation/from-source/)

The optional [FIDO2 passkey](https://jmylchreest.github.io/rosec/fido2-passkeys) broker (`rosec-uhid`) is a privileged system service and is not covered by `just install`. Install it from `contrib/uhid/` following the [installation guide](https://jmylchreest.github.io/rosec/docs/branches/dev/installation/passkeys/).

### Enable

```bash
rosec enable        # writes systemd and D-Bus activation files
systemctl --user start rosecd
```

Full installation guide, including PAM and display-manager setup: [docs site](https://jmylchreest.github.io/rosec/installation).

## Quick start

```bash
# Add a provider, unlock it
rosec provider add local --id local
rosec provider local unlock

# Use it from any libsecret-aware tool
printf '%s' 'demo-value' | secret-tool store --label='GitHub demo' service github-demo
secret-tool lookup service github-demo       # prints: demo-value
```

For password login or screen unlock, configure the PAM hooks for your login manager or locker. A native vault can use a matching Linux login password. For a cached provider, enroll online with `rosec provider <id> password add --login-password --label pam` and check for `enrolled` in `rosec status`. [Quickstart and PAM setup](https://jmylchreest.github.io/rosec/quickstart/)

### SSH agent

The local vault, Bitwarden Password Manager, KeePassXC and Proton Pass can supply SSH keys. To list the keys available in your session:

```bash
$ export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/rosec/agent.sock"
$ ssh-add -l
256 SHA256:zBO1FdFfWhPfGfAJJMEPS2aog5C1b/06o7h0m2t1W/o rosec-kpxc-test (ED25519)
3072 SHA256:GDyUpSY2eyXYHCkUeADBhoWn/LWLvM3GI8cO8DQBI7k jmylchreest-github (RSA)

$ ssh git@github.com         # signs with the matching key, no ssh-add needed
```

Public keys and a generated SSH config are also exposed via FUSE:

```text
$XDG_RUNTIME_DIR/rosec/ssh/
├── keys/
│   ├── by-name/<item>.pub        # public key per vault item
│   ├── by-fingerprint/<sha256>.pub
│   └── by-host/<host>.pub        # one per ssh_host attribute
├── config.d/<provider>-<item>.conf  # ssh config snippet, `Host <pattern>` blocks pointing at agent.sock
└── allowed_signers               # one line per (principal × key) for items
                                  # tagged with `custom.ssh_signing_principal`
```

Add an `Include` with the expanded path, such as `Include /run/user/1000/rosec/ssh/config.d/*`, near the top of `~/.ssh/config` and any item with an `ssh_host` attribute routes through rosec.

For git commit verification, tag a key with `custom.ssh_signing_principal=you@example.com` and point `git config gpg.ssh.allowedSignersFile` at the FUSE `allowed_signers` file. Locking rosec or removing the tag revokes trust. Details in the [SSH agent docs](https://jmylchreest.github.io/rosec/ssh-agent#git-signature-verification-allowed_signers).

### TOTP

```bash
$ ls "$XDG_RUNTIME_DIR/rosec/totp/by-name/"
github  gitlab  github_signing

$ cat "$XDG_RUNTIME_DIR/rosec/totp/by-name/github"
384295        # live, recomputed on every read
```

To print a code from the CLI, run `rosec totp get --stdout name=GitHub`.

## Review worktrees

Run `just review-test` for a one-off workspace test. It runs `just test` with
incremental compilation disabled. For several checks in a fresh worktree,
`export CARGO_INCREMENTAL=0` in its shell before the first build. This saves
disk space at the cost of slower recompilation after edits.

## FAQ

Full set on the [docs FAQ](https://jmylchreest.github.io/rosec/faq).

**Is this a drop-in for GNOME Keyring?** For the Secret Service API, yes. rosec also ships its own SSH agent, and `rosec enable --mask` can suppress the competing GNOME Keyring services. The one component it does not provide is the **PKCS#11** module (certificate / crypto-token storage); keep gnome-keyring installed for that if you depend on it.

**Does the daemon sync between machines?** No. rosec is a local daemon; sync happens within individual providers (Bitwarden and Proton Pass APIs, KeePassXC kdbx via Syncthing, etc.).

**How is the master password stored?** For a local vault, each password entry uses a random salt and PBKDF2-SHA256 to derive a wrapping key. The vault stores the encrypted vault key and its authentication tag. Unlocking derives the wrapping key again.

**Can I write a custom provider?** Yes. Providers other than `local` are Extism WASM guests. See the [WASM Provider Guide](https://jmylchreest.github.io/rosec/developers/wasm-provider-guide).

**`gnome-keyring-daemon` keeps grabbing the bus name back.** Run `rosec enable --force --mask` to rewrite the autostart and D-Bus mask files, then re-login. Full diagnosis on the [troubleshooting page](https://jmylchreest.github.io/rosec/troubleshooting).

**Chromium / Vivaldi / Brave says "Encrypted keystore changed".** Cross-provider duplicate; dedup served the wrong copy. Find the right value with `rosec search --no-dedup --provider <id> application=chrome`, then replant it with `rosec item import --force --provider local` (piping the TOML). Full walk-through on the [troubleshooting page](https://jmylchreest.github.io/rosec/troubleshooting).

**Can git verify signed commits against rosec?** Yes. Tag the signing key item with `custom.ssh_signing_principal=you@example.com` and set `git config gpg.ssh.allowedSignersFile "$XDG_RUNTIME_DIR/rosec/ssh/allowed_signers"`. rosec synthesises the file from every tagged key; locking the daemon revokes trust automatically.

## Status

Active development. The `local`, `bitwarden-pm`, `bitwarden-sm`, and `gnome-keyring` providers are stable. The `keepassxc-file` and `protonpass` providers are **experimental**; interfaces and on-disk caching may change between releases.

## Licence

The host is [MIT](LICENSE). The Proton Pass WASM provider is [GPL-3.0-or-later](rosec-protonpass/LICENSE), with its own [provenance and distribution notices](rosec-protonpass/UPSTREAM.txt).
