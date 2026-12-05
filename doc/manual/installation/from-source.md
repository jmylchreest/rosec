---
type: documentation
title: "Build from source"
---

Building the full project requires Rust 1.96 or newer and the `wasm32-wasip1` target. The standalone Bitwarden PM, Bitwarden SM, GNOME Keyring and KeePassXC providers can also be built with Rust 1.89.

```bash
git clone https://github.com/jmylchreest/rosec
cd rosec
rustup target add wasm32-wasip1
```

## Build and install

Use the bundled Justfile to build the native binaries and WASM providers, then install them for your user:

```bash
just install
```

The native binaries are installed under `~/.local/bin`. The built-in local vault is ready to use. This recipe copies raw WASM modules without their policy sidecars or signatures. To use a WASM provider with the default verification policy, install a complete signed provider bundle, or use a distribution that packages the daemon and its trusted providers together. Check which providers the daemon can load with `rosec provider kinds`. See [provider packaging and signing](../../developers/wasm-provider-guide/signing/).

[Enable Rosec as your Secret Service](../#enable-as-the-secret-service-daemon).

## Individual Cargo builds

To build selected artifacts yourself, run the corresponding commands from the repository root.

```bash
# Native binaries: rosec, rosecd, rosec-prompt, rosec-pam-unlock
cargo build --release --bin rosec --bin rosecd --bin rosec-prompt --bin rosec-pam-unlock

# WASM provider plugins (out-of-workspace crates)
cargo build --target wasm32-wasip1 --release --manifest-path rosec-bitwarden-pm/Cargo.toml
cargo build --target wasm32-wasip1 --release --manifest-path rosec-bitwarden-sm/Cargo.toml
cargo build --target wasm32-wasip1 --release --manifest-path rosec-gnome-keyring/Cargo.toml
cargo build --target wasm32-wasip1 --release --manifest-path rosec-keepassxc-file/Cargo.toml
cargo build --locked --target wasm32-wasip1 --release --manifest-path rosec-protonpass/Cargo.toml
```

## Install the UHID broker from source

For browser passkeys, build the optional broker and install its system files. Run these commands from the Rosec repository root.

```bash
cargo build --release --locked --bin rosec-uhid
sudo install -Dm755 target/release/rosec-uhid /usr/bin/rosec-uhid
sudo install -Dm644 contrib/uhid/rosec-uhid.socket   /usr/lib/systemd/system/rosec-uhid.socket
sudo install -Dm644 contrib/uhid/rosec-uhid.service  /usr/lib/systemd/system/rosec-uhid.service
sudo install -Dm644 contrib/uhid/modules-load.conf   /usr/lib/modules-load.d/rosec-uhid.conf
sudo install -Dm644 contrib/uhid/69-rosec-uhid.rules /usr/lib/udev/rules.d/69-rosec-uhid.rules
sudo systemctl daemon-reload
sudo systemctl enable --now rosec-uhid.socket
```

[Finish the passkey setup](../passkeys/#enable-passkeys-for-your-session).

## Install PAM support

PAM verifies the running daemon against a trusted, root-owned executable. A daemon installed under your home directory will fail that check. For a manual system installation, build and install the matching daemon, CLI, prompter, helper, PAM module and identity service from the repository root. Use the distribution package instead if it already manages these paths.

```bash
cargo build --release --locked --bin rosec --bin rosecd --bin rosec-prompt --bin rosec-pam-unlock
sudo install -m755 target/release/{rosec,rosecd,rosec-prompt} /usr/bin/
sudo install -Dm755 target/release/rosec-pam-unlock /usr/lib/rosec/rosec-pam-unlock
make -C contrib/pam
sudo make -C contrib/pam install install-identity
```

Then run the system CLI as your desktop user. It selects the daemon beside it and updates the session activation files.

```bash
/usr/bin/rosec enable --force
systemctl --user daemon-reload
systemctl --user restart rosecd
```

[Continue with password enrollment and PAM configuration](../../pam/#setup).
