#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use riadchain_node::private_chain::{DeploymentConfig, OperatorCommand, protocol_capabilities};
use riadchain_node::{NodeError, ProtocolParams, Result};
use std::io::Read;
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "riadchain-cli",
    version,
    about = "Riadchain operator and inspection tools"
)]
struct Cli {
    /// Read node settings from this TOML file; otherwise discover local/system node.toml.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Inspect the installed binary's protocol rules or validate public parameters.
    Protocol {
        #[command(subcommand)]
        command: ProtocolCommand,
    },
    /// Verify a configured node or prepare its mounted storage.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Query live status through authenticated native RPC.
    Status,
    /// Check that the configured node is ready through authenticated native RPC.
    Healthcheck,
    #[command(flatten)]
    Operator(OperatorCommand),
}

#[derive(Subcommand)]
enum ProtocolCommand {
    /// Print the implemented private chain protocol rules.
    Capabilities,
    /// Validate bounded public genesis protocol parameters from JSON stdin.
    ValidateParams,
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Validate the configured machine and its existing artifacts.
    Check,
    /// Verify the configured physical or provider volume without replaying history.
    CheckStorage,
    /// Bind a fresh provider mount to its pinned identity and network.
    InitStorage {
        /// Existing prepared machine directory outside the target mount.
        #[arg(long)]
        prepared_state: PathBuf,
    },
}

fn main() {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if error.use_stderr() {
                // Invalid arguments can contain accidentally pasted credentials.
                eprintln!(
                    "invalid command arguments ({:?}); run riadchain-cli --help",
                    error.kind()
                );
            } else {
                let _ = error.print();
            }
            std::process::exit(error.exit_code());
        }
    };
    if let Err(error) = run(cli) {
        eprintln!("riadchain-cli: {error}");
        std::process::exit(if matches!(error, NodeError::ResourceExhausted(_)) {
            75
        } else {
            1
        });
    }
}

fn run(cli: Cli) -> Result<()> {
    let config_path = cli.config.as_deref();
    match cli.command {
        Command::Operator(command) => command.execute(config_path),
        Command::Protocol { command } => match command {
            ProtocolCommand::Capabilities => print_json(&protocol_capabilities()),
            ProtocolCommand::ValidateParams => {
                let mut bytes = Vec::new();
                std::io::stdin().take(65_537).read_to_end(&mut bytes)?;
                print_json(&validate_public_protocol_params(&bytes)?)
            }
        },
        Command::Config { command } => {
            let config = DeploymentConfig::required(config_path)?;
            match command {
                ConfigCommand::Check => print_json(&config.check()?),
                ConfigCommand::CheckStorage => print_json(&config.check_storage()?),
                ConfigCommand::InitStorage { prepared_state } => {
                    print_json(&config.initialize_storage(&prepared_state)?)
                }
            }
        }
        command @ (Command::Status | Command::Healthcheck) => {
            let config = DeploymentConfig::required(config_path)?;
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            if matches!(command, Command::Healthcheck) {
                runtime.block_on(config.healthcheck())
            } else {
                print_json(&runtime.block_on(config.status())?)
            }
        }
    }
}

fn validate_public_protocol_params(bytes: &[u8]) -> Result<ProtocolParams> {
    if bytes.len() > 65_536 {
        return Err(NodeError::invalid(
            "protocol_params",
            "public input exceeds 64 KiB limit",
        ));
    }
    let params: ProtocolParams = serde_json::from_slice(bytes)
        .map_err(|_| NodeError::invalid("protocol_params", "invalid public protocol parameters"))?;
    params.validate()?;
    Ok(params)
}

fn print_json(value: &impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string(value)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_backup_accepts_only_complete_valid_confirmation() {
        let genesis = "01".repeat(48);
        let anchor = "02".repeat(48);
        let invalid_hash = "zz".repeat(48);
        let base = [
            "riadchain-cli",
            "verify-backup",
            "backup",
            "--genesis",
            &genesis,
        ];
        assert!(Cli::try_parse_from(base).is_ok());
        assert!(
            Cli::try_parse_from(base.into_iter().chain([
                "--confirmed-height",
                "42",
                "--confirmed-hash",
                &anchor
            ]))
            .is_ok()
        );
        for additional in [
            &["--confirmed-height", "42"][..],
            &["--confirmed-hash", &anchor],
            &["--confirmed-height", "0", "--confirmed-hash", &anchor],
            &["--confirmed-height", "42", "--confirmed-hash", "02"],
            &[
                "--confirmed-height",
                "42",
                "--confirmed-hash",
                &invalid_hash,
            ],
        ] {
            assert!(
                Cli::try_parse_from(base.into_iter().chain(additional.iter().copied())).is_err()
            );
        }
    }

    #[test]
    fn the_cli_exposes_only_native_operator_commands() {
        for args in [
            &["riadchain-cli", "setup-capabilities"][..],
            &[
                "riadchain-cli",
                "init",
                "node-a",
                "reserved-b",
                "--standalone",
            ],
            &["riadchain-cli", "--config", "node.toml", "healthcheck"],
            &["riadchain-cli", "config", "check-storage"],
            &["riadchain-cli", "backup", "offline-copy"],
        ] {
            assert!(Cli::try_parse_from(args).is_ok());
        }
        for args in [
            &["riadchain-cli", "post-quantum", "setup-capabilities"][..],
            &["riadchain-cli", "genesis", "init"],
            &["riadchain-cli", "protocol", "check-upgrade"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }
}
