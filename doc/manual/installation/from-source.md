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

For login or screen-locker unlock with a source build, install the matching helper, PAM module, enrollment service files and identity service from the repository root:

```bash
cargo build --release --locked --bin rosec-pam-unlock
sudo install -Dm755 target/release/rosec-pam-unlock /usr/lib/rosec/rosec-pam-unlock
make -C contrib/pam
sudo make -C contrib/pam install install-identity
```

[Continue with password enrollment and PAM configuration](../../pam/#setup).
