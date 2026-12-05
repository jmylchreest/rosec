---
type: documentation
title: "Contributing to Rosec"
---

Follow the [source build instructions](../../installation/from-source/) to install the native build dependencies. From the repository root, run `cargo test --locked --workspace` for the native workspace. Each WASM guest has its own manifest and lockfile.

For changes to desktop integrations, follow `tests/RUNTIME_TESTS.md` in your checkout. It describes the session bus and desktop tools the runtime tests need. The [Proton development guide](../../providers/protonpass/development/) includes an isolated daemon setup and the production and fixture guest builds.

For a new guest, start with the [WASM provider guide](../wasm-provider-guide/). For distributing binaries and signed guest bundles, see [Packaging Rosec](../packagers/).

## Preview a manual change

Edit guides in `doc/manual/`. Run `cargo test --locked -p rosec-gendoc` after changing reference inputs. With Colophon installed, run `doc/preview.sh` from the repository root and use the local server command it prints. To check links and fragments, run `python3 doc/check-links.py` with the rendered directory and the preview base URL as its environment setting `ROSEC_DOCS_BASE_URL`.

After changing the CLI spec, refresh the tracked command and configuration key lists with `cargo run --locked -p rosec-gendoc -- --completions --out /tmp/rosec-reference`. The generator tests check both shell files for drift.
