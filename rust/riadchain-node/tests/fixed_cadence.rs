#[test]
fn removed_configuration_is_rejected_before_startup() {
    for (name, value) in [
        ("RIADCHAIN_BLOCK_INTERVAL_MS", "10000"),
        ("RIADCHAIN_GOVERNANCE_VOTING_PERIOD_BLOCKS", "100"),
    ] {
        let directory = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_riadchaind"))
            .env_clear()
            .current_dir(directory.path())
            .env(name, value)
            .output()
            .unwrap();
        assert!(!output.status.success());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(name));
        assert!(stderr.contains("unsupported; configure node.toml"));
        assert!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .next()
                .is_none()
        );
    }
}
