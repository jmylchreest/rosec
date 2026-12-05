---
type: documentation
title: "Build from source"
---

## Build prerequisites

For a native Linux source installation, start with the following tools on the build machine.

| Build step | What you need |
| --- | --- |
| Compile Rosec | Rust 1.96 or newer, Cargo, a Linux C/C++ build toolchain with a linker, CMake, Make, and pkg-config for native dependencies. Cargo uses the workspace lockfile and the lockfiles in the standalone provider crates. For a Git checkout, the first build needs access to the dependencies or a populated Cargo cache. Release source snapshots include the dependencies. |
| Compile the five provider modules | The Rust `wasm32-wasip1` standard library. With rustup, add it to the toolchain you will use for the build. |
| Run the source installer | Git for the checkout, `just`, Bash, standard Linux utilities including `install`, Python 3 for installation bookkeeping, and `sudo` for the system install step. |
| Build the optional PAM module | Your distribution’s PAM development headers and library. See [Install PAM support](#install-pam-support). |

```bash
git clone https://github.com/jmylchreest/rosec
cd rosec
rustup target add wasm32-wasip1
```

## Build from a release snapshot

Download `rosec-<version>-source.tar.gz` and `checksums.txt` from the same Rosec release. Verify the archive against its entry in the checksum file and extract it. The top-level `SOURCE.txt` identifies the commit. The snapshot contains the workspace, provider sources and policies, lockfiles, and vendored Cargo dependencies. Each component retains its declared licence.

With the build prerequisites installed, run the following from the extracted directory to rebuild all production providers offline:

```bash
CARGO_NET_OFFLINE=true just build-wasm
```

## Build and install

From the repository root, build and install the native binaries and WASM providers together. Cargo builds the packaging tool as part of this recipe.

```bash
just install
```

Run `just install` as your ordinary user. It builds the project, uses `sudo` to install the four native binaries in `/usr/local/bin` and registers the identity verifier on the system bus. Bundled providers and their policies go into a directory under `/usr/local/lib/rosec/providers` identified by the content of the bundle set. An upgrade installs its complete bundle set before replacing the daemon. Older bundle sets stay available to earlier daemon binaries until `just uninstall`. The host verifies both files against hashes embedded during the same build. The `just install-bin` and `just install-wasm` recipes both run the full install so the daemon and providers stay in sync. Use one native installation method per machine. Distribution packages and source installations register the same D-Bus service.

For the build order, including how the host gets the hashes of the modules it will load, see the [provider packaging build chain](../../developers/packagers/#source-install-build-order).

On a running systemd host, reload the service definitions and D-Bus configuration:

```bash
sudo systemctl daemon-reload
sudo busctl --system call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig
```

Interactive `rosec unlock` needs a trusted, root-owned daemon. With the standard hardened daemon it also needs a running system bus, an activated identity verifier, and a session or embedded bus that supplies the process file descriptor. The same checks apply to password-only unlock and whenever provider authentication needs a terminal, including after adding a provider or syncing a locked provider. On a host without systemd, reload the system D-Bus configuration using the host's service manager. The verifier supports direct D-Bus activation.

`just uninstall` removes system files recorded by the source installer. It preserves modified and replaced files. If installation reports an unmanaged file, check which package or earlier installation owns it and move it aside or uninstall that package before retrying.

### Upgrade from a user-local installation

After `just install`, put `/usr/local/bin` ahead of the old rosec binaries in your shell's PATH. Run these commands as the desktop user to rewrite the existing activation files and start the newly installed daemon:

```bash
/usr/local/bin/rosec enable --force
systemctl --user daemon-reload
systemctl --user restart rosecd
/usr/local/bin/rosec unlock
```

If you launch the daemon yourself, update the launch command to `/usr/local/bin/rosecd` and restart it. The new daemon uses the existing user configuration and vault files.

[Enable Rosec as your Secret Service](../#enable-as-the-secret-service-daemon).

## Individual Cargo builds

To build selected artifacts yourself, run the corresponding commands from the repository root.

```bash
# Native binaries: rosec, rosecd, rosec-prompt, rosec-pam-unlock
cargo build --release --locked --bin rosec --bin rosecd --bin rosec-prompt --bin rosec-pam-unlock

# WASM provider plugins (out-of-workspace crates)
cargo build --locked --target wasm32-wasip1 --release --manifest-path rosec-bitwarden-pm/Cargo.toml
cargo build --locked --target wasm32-wasip1 --release --manifest-path rosec-bitwarden-sm/Cargo.toml
cargo build --locked --target wasm32-wasip1 --release --manifest-path rosec-gnome-keyring/Cargo.toml
cargo build --locked --target wasm32-wasip1 --release --manifest-path rosec-keepassxc-file/Cargo.toml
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

After completing the [source installation](#build-and-install), build the optional PAM module with the helper path used by that installation.

```bash
make -C contrib/pam ROSEC_PAM_UNLOCK_PATH=/usr/local/bin/rosec-pam-unlock
sudo make -C contrib/pam install ROSEC_PAM_UNLOCK_PATH=/usr/local/bin/rosec-pam-unlock
```

If you previously built the PAM module for another helper path, run `make -C contrib/pam clean` before rebuilding it. When using the `pam_exec` example, use `/usr/local/bin/rosec-pam-unlock` for a source install.

[Continue with password enrollment and PAM configuration](../../pam/#setup).
