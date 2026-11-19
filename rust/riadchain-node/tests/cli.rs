use serde_json::Value;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const DAEMON: &str = env!("CARGO_BIN_EXE_riadchaind");
const CLI: &str = env!("CARGO_BIN_EXE_riadchain-cli");

fn command(binary: &str, directory: &Path) -> Command {
    let mut command = Command::new(binary);
    command.current_dir(directory).env_clear();
    command
}

fn run(binary: &str, args: &[&str]) -> Output {
    let directory = tempfile::tempdir().unwrap();
    command(binary, directory.path())
        .args(args)
        .output()
        .unwrap()
}

fn json(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

fn check_rejected(output: Output, protected_value: &str) -> String {
    assert!(!output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty());
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(!error.contains(protected_value), "{error}");
    assert!(!error.contains("panicked"), "{error}");
    error
}

fn init_standalone(directory: &Path) -> Value {
    json(
        command(CLI, directory)
            .args(["init", "producer", "reserved", "--standalone"])
            .output()
            .unwrap(),
    )
}

fn write_configuration(directory: &Path, state: &str, pin: &str) {
    std::fs::write(
        directory.join("node.toml"),
        format!("data_dir = '{state}'\n[network]\ngenesis = '{pin}'\npeers = []\n"),
    )
    .unwrap();
}

#[test]
fn both_executables_expose_help_and_version_without_reading_configuration() {
    for (binary, name) in [(DAEMON, "riadchaind"), (CLI, "riadchain-cli")] {
        for flag in ["--help", "-h"] {
            let output = run(binary, &[flag]);
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stdout).contains(name));
            assert!(output.stderr.is_empty());
        }
        for flag in ["--version", "-V"] {
            let output = run(binary, &[flag]);
            assert!(output.status.success(), "{output:?}");
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!("{name} {}\n", env!("CARGO_PKG_VERSION"))
            );
        }
    }
}

#[test]
fn public_protocol_commands_validate_native_bounds_without_loading_node_configuration() {
    let directory = tempfile::tempdir().unwrap();
    let capability = |args: &[&str]| {
        json(
            command(CLI, directory.path())
                .args(["--config", "absent.toml"])
                .args(args)
                .output()
                .unwrap(),
        )
    };
    let value = capability(&["protocol", "capabilities"]);
    assert_eq!(
        value["supported_protocol_versions"],
        serde_json::json!([riadchain_node::protocol_version::CHECKPOINT_PROTOCOL_VERSION])
    );
    assert_eq!(
        capability(&["setup-capabilities"])["genesis_format"],
        "ml-dsa-65"
    );
    let defaults: riadchain_node::ProtocolParams =
        serde_json::from_value(value["default_protocol_params"].clone()).unwrap();
    assert_eq!(defaults.block_interval_ms, 10_000);
    assert_eq!(defaults.file_min_peer_acks_for_mining, 0);
    assert_eq!(defaults.succession_timeout_ms, 3_600_000);

    let validate = |bytes: &[u8]| {
        let mut child = command(CLI, directory.path())
            .args(["--config", "absent.toml", "protocol", "validate-params"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(bytes).unwrap();
        child.wait_with_output().unwrap()
    };
    let accepted = validate(&serde_json::to_vec(&defaults).unwrap());
    assert_eq!(json(accepted), serde_json::to_value(&defaults).unwrap());
    let mut invalid = defaults;
    invalid.max_file_bytes = riadchain_node::protocol::HARD_MAX_FILE_BYTES + 1;
    for input in [
        serde_json::to_vec(&invalid).unwrap(),
        b"secret-public-fixture".to_vec(),
        vec![b' '; 65_537],
    ] {
        check_rejected(validate(&input), "secret-public-fixture");
    }
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
}

#[test]
fn daemon_rejects_operator_commands_and_runtime_arguments() {
    for args in [
        &["init", "producer", "reserved"][..],
        &["status"][..],
        &["--serve", "127.0.0.1:0"][..],
        &["--regtest"][..],
        &["--recover"][..],
        &["--data-dir", "data"][..],
    ] {
        check_rejected(run(DAEMON, args), "private-value-must-not-appear");
    }
}

#[test]
fn companion_rejects_unknown_arguments_without_echoing_secret_input() {
    let secret = "sensitive-mistaken-argument";
    for args in [
        &[secret][..],
        &["post-quantum", "setup-capabilities"][..],
        &["transfer", secret, "10"][..],
        &["restore", "--private-key", secret][..],
        &["verify-backup", "state", "--genesis"][..],
    ] {
        let error = check_rejected(run(CLI, args), secret);
        assert!(error.contains("invalid command arguments"), "{error}");
    }
}

#[test]
fn daemon_rejects_runtime_environment_without_echoing_values() {
    for name in [
        "RIADCHAIN_VALIDATOR_KEY",
        "RIADCHAIN_NODE_PORT",
        "RIADCHAIN_MINE",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let protected_value = "private-value-must-not-appear";
        let output = command(DAEMON, directory.path())
            .env(name, protected_value)
            .output()
            .unwrap();
        let error = check_rejected(output, protected_value);
        assert!(error.contains(name), "{error}");
    }
}

#[test]
fn config_discovers_and_validates_the_prepared_genesis_without_reinitializing() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let initialized = init_standalone(path);
    let pin = initialized["genesis"].as_str().unwrap();
    write_configuration(path, "producer", pin);
    let report = json(
        command(CLI, path)
            .args(["config", "check"])
            .output()
            .unwrap(),
    );
    assert_eq!(report["configured"], true);
    assert_eq!(report["genesis"], pin);
    assert_eq!(report["mode"], "private");
    assert_eq!(report["dataDir"], path.join("producer").to_str().unwrap());
    assert_eq!(report["standaloneBootstrap"], true);

    let history = path.join("producer/history.log");
    let original = std::fs::read(&history).unwrap();
    let output = command(CLI, path)
        .args(["init", "producer", "reserved", "--standalone"])
        .output()
        .unwrap();
    check_rejected(output, "private-value-must-not-appear");
    assert_eq!(std::fs::read(&history).unwrap(), original);

    let config = path.join("node.toml");
    let obsolete = std::fs::read_to_string(&config)
        .unwrap()
        .replace("[network]", "[post_quantum]");
    std::fs::write(config, obsolete).unwrap();
    let output = command(CLI, path)
        .args(["config", "check"])
        .output()
        .unwrap();
    check_rejected(output, "private-value-must-not-appear");

    write_configuration(path, "producer", &"00".repeat(48));
    let output = command(CLI, path)
        .args(["config", "check"])
        .output()
        .unwrap();
    check_rejected(output, "private-value-must-not-appear");
    assert_eq!(std::fs::read(history).unwrap(), original);
}

#[test]
fn config_check_rejects_obsolete_shapes_and_explicit_missing_files_without_secret_output() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let protected_value = "sensitive-key-content";
    std::fs::write(
        path.join("invalid.toml"),
        format!("validator_key = '{protected_value}'\n"),
    )
    .unwrap();
    std::fs::write(
        path.join("old.toml"),
        "data_dir = 'producer'\n[post_quantum]\npeers = []\n",
    )
    .unwrap();
    for candidate in ["invalid.toml", "missing.toml", "old.toml"] {
        let output = command(CLI, path)
            .args(["config", "check", "--config", candidate])
            .output()
            .unwrap();
        check_rejected(output, protected_value);
    }
}

#[cfg(unix)]
#[test]
fn config_check_rejects_a_publicly_readable_producer_seed() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let initialized = init_standalone(path);
    write_configuration(path, "producer", initialized["genesis"].as_str().unwrap());
    let seed = path.join("producer/producer.seed");
    let sensitive = hex::encode(std::fs::read(&seed).unwrap());
    std::fs::set_permissions(seed, std::fs::Permissions::from_mode(0o644)).unwrap();
    let output = command(CLI, path)
        .args(["config", "check"])
        .output()
        .unwrap();
    let error = check_rejected(output, &sensitive);
    assert!(error.contains("invalid permissions or length on local seed"));
}

#[test]
fn offline_companion_commands_preserve_data_lock_and_verify_restored_history() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path();
    let initialized = init_standalone(path);
    let pin = initialized["genesis"].as_str().unwrap();
    write_configuration(path, "producer", pin);
    let run = |args: &[&str]| command(CLI, path).args(args).output().unwrap();

    let lock = std::fs::File::open(path.join("producer/.node.lock")).unwrap();
    lock.try_lock().unwrap();
    for args in [&["inspect"][..], &["backup", "blocked-backup"][..]] {
        let error = check_rejected(run(args), "private-value-must-not-appear");
        assert!(error.contains("data directory is active"));
    }
    assert!(!path.join("blocked-backup").exists());
    drop(lock);

    let original = json(run(&["inspect"]));
    assert_eq!(original["genesis"], pin);
    assert_eq!(original["archiveVerified"], true);
    assert_eq!(json(run(&["backup", "backup"]))["fileInclusive"], true);
    assert!(!path.join("backup/peer.seed").exists());
    assert!(!path.join("backup/producer.seed").exists());
    assert_eq!(
        json(run(&["verify-backup", "backup", "--genesis", pin]))["verified"],
        true
    );
    assert_eq!(
        json(run(&[
            "restore",
            "backup",
            "producer",
            "restored",
            "--standalone"
        ]))["verified"],
        true
    );

    write_configuration(path, "restored", pin);
    let restored = json(run(&["inspect"]));
    assert_eq!(original["tip"], restored["tip"]);
    assert_eq!(original["stateRoot"], restored["stateRoot"]);
    assert_eq!(original["genesis"], restored["genesis"]);
    assert!(path.join("restored/history.log").is_file());
}
