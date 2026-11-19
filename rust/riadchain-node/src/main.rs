#![forbid(unsafe_code)]

use clap::Parser;
use riadchain_node::private_chain::DeploymentConfig;
use riadchain_node::{NodeError, Result};
use std::path::PathBuf;

/// Riadchain daemon. Use riadchain-cli for setup and operator commands.
#[derive(Parser)]
#[command(name = "riadchaind", version, about)]
struct Args {
    /// Configuration file; defaults to ./node.toml, then /etc/riadchain/node.toml.
    #[arg(long)]
    config: Option<PathBuf>,
}

fn main() {
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            error.exit()
        }
        Err(_) => {
            eprintln!(
                "invalid daemon arguments; use riadchaind --help (operator commands belong to riadchain-cli)"
            );
            std::process::exit(2);
        }
    };
    if let Err(error) = run(args) {
        eprintln!("riadchaind stopped: {error}");
        std::process::exit(if matches!(error, NodeError::ResourceExhausted(_)) {
            75
        } else {
            1
        });
    }
}

fn run(args: Args) -> Result<()> {
    reject_runtime_environment_overrides()?;
    DeploymentConfig::required(args.config.as_deref())?.run()
}

fn reject_runtime_environment_overrides() -> Result<()> {
    for name in [
        "RIADCHAIN_DATA_DIR",
        "RIADCHAIN_GENESIS_FILE",
        "RIADCHAIN_GENESIS_JSON",
        "RIADCHAIN_WALLET_KEY_PATH",
        "RIADCHAIN_VALIDATOR_KEY",
        "RIADCHAIN_NODE_HOST",
        "RIADCHAIN_NODE_PORT",
        "RIADCHAIN_PEERS",
        "RIADCHAIN_PEER_SYNC_INTERVAL_MS",
        "RIADCHAIN_CHECKPOINT_INTERVAL_BLOCKS",
        "RIADCHAIN_NODE_AUTH_TOKEN",
        "RIADCHAIN_P2P_ALLOWED_ADDRESSES",
        "RIADCHAIN_P2P_SHARED_SECRET",
        "RIADCHAIN_PROTOCOL_UPGRADES",
        "RIADCHAIN_MINE",
        "RIADCHAIN_ROLE",
        "RIADCHAIN_BLOCK_INTERVAL_MS",
        "RIADCHAIN_GOVERNANCE_VOTING_PERIOD_BLOCKS",
        "RIADCHAIN_GENESIS_VALIDATOR_SET",
    ] {
        if std::env::var_os(name).is_some() {
            return Err(NodeError::invalid(
                "environment",
                format!(
                    "{name} is unsupported; configure node.toml and protected credential files"
                ),
            ));
        }
    }
    Ok(())
}
