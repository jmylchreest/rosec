//! `rosec-package-wasm` — author-side packaging for rosec WASM provider
//! plugins.
//!
//! A distributable plugin is a bundle of three files:
//!
//! - `foo.wasm` — the provider module
//! - `foo.wasm.policy.toml` — the signed policy sidecar (network/filesystem
//!   surface, required/optional options)
//! - `foo.wasm.minisig` — one minisign signature over
//!   `(wasm_bytes || policy_bytes)`, so substituting either file
//!   invalidates it
//!
//! This tool validates the policy schema, produces the combined signature
//! with an rsign/minisign secret key, and verifies existing bundles. Signing
//! never rebuilds the `.wasm`, so pointing `sign` at an existing bundle
//! directory with a new key is the key-rotation flow.
//!
//! See `doc/manual/developers/wasm-policy-sidecar.md` for the trust model.

use clap::{Parser, Subcommand};

mod manifest;
#[cfg(feature = "signing")]
mod signing;
mod stage;

#[derive(Parser)]
#[command(
    name = "rosec-package-wasm",
    version,
    about = "Package, sign, and verify rosec WASM provider plugins",
    long_about = "Package, sign, and verify rosec WASM provider plugin bundles \
                  (.wasm + .wasm.policy.toml + .wasm.minisig).\n\n\
                  The signature covers (wasm_bytes || policy_bytes): substituting \
                  either file invalidates it. Users verify with the public key \
                  embedded in their rosec build.\n\n\
                  Use manifest to record the installed paths and SHA-256 hashes of \
                  source-built providers before compiling the host."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    #[cfg(feature = "signing")]
    #[command(flatten)]
    Signing(signing::Command),
    /// Stage source-built providers from Cargo JSON build messages on stdin.
    Stage {
        /// New directory for providers/ and manifest.json.
        #[arg(long)]
        output: std::path::PathBuf,
        /// Absolute parent of the installed content-addressed provider directory.
        #[arg(long)]
        install_dir: std::path::PathBuf,
        /// Guest directories containing Cargo.toml and the matching policy.
        #[arg(required = true)]
        providers: Vec<std::path::PathBuf>,
    },
    /// Print a build-time trust manifest for the final WASM and policy bytes.
    Manifest {
        #[arg(long, required = true, num_args = 3, value_names = ["WASM", "POLICY", "INSTALLED_PATH"])]
        bundle: Vec<String>,
    },
}

fn main() {
    let result = match Cli::parse().command {
        #[cfg(feature = "signing")]
        Command::Signing(command) => signing::run(command),
        Command::Stage {
            output,
            install_dir,
            providers,
        } => stage::stage(&output, &install_dir, &providers, std::io::stdin().lock())
            .map(|generation| println!("{}", generation.display())),
        Command::Manifest { bundle } => manifest::manifest(&bundle).map(|json| println!("{json}")),
    };
    if let Err(e) = result {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
