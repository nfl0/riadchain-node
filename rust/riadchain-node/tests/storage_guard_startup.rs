#![cfg(target_os = "linux")]

use std::process::Command;

#[test]
fn appliance_daemon_and_preflight_fail_before_creating_data_or_reading_keys() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("node.toml");
    for storage in [
        "kind = 'zfs'\ndataset = 'riadchain/node'\nguid = '123'",
        "kind = 'ext4'\nuuid = '12345678-1234-1234-1234-123456789abc'",
    ] {
        for existing_directory in [false, true] {
            let data = directory.path().join(if existing_directory {
                "unmounted"
            } else {
                "missing"
            });
            if existing_directory {
                std::fs::create_dir_all(&data).unwrap();
            }
            let contents = format!(
                "data_dir = '{}'\n[storage]\n{storage}\n[network]\ngenesis = '{}'\npeers = []\n[network.rpc]\nlisten = '127.0.0.1:8545'\ntoken_file = 'absent.key'\n",
                data.display(),
                "1".repeat(96)
            );
            std::fs::write(&config, contents).unwrap();
            for (binary, args) in [
                (env!("CARGO_BIN_EXE_riadchaind"), &[][..]),
                (
                    env!("CARGO_BIN_EXE_riadchain-cli"),
                    &["config", "check-storage"][..],
                ),
            ] {
                let output = Command::new(binary)
                    .env_clear()
                    .arg("--config")
                    .arg(&config)
                    .args(args)
                    .output()
                    .unwrap();
                assert!(!output.status.success(), "{output:?}");
                let error = String::from_utf8_lossy(&output.stderr);
                assert!(error.contains("storage"), "{error}");
                assert!(!error.contains("absent.key"), "{error}");
                assert!(!error.contains("absent.json"), "{error}");
                assert!(output.stdout.is_empty());
                assert!(!directory.path().join("absent.json").exists());
                if existing_directory {
                    assert_eq!(std::fs::read_dir(&data).unwrap().count(), 0);
                } else {
                    assert!(!data.exists(), "failed startup created the data directory");
                }
            }
        }
    }
}

#[test]
fn service_preflight_requires_explicit_storage_guard() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("node.toml");
    std::fs::write(
        &config,
        format!(
            "data_dir = 'data'\n[network]\ngenesis = '{}'\npeers = []\n",
            "1".repeat(96)
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_riadchain-cli"))
        .env_clear()
        .args(["--config"])
        .arg(&config)
        .args(["config", "check-storage"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("pinned data filesystem required"));
    assert!(!directory.path().join("data").exists());
}
