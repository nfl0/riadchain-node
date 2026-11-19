use super::*;

fn settings(root: &Path) -> StorageConfig {
    StorageConfig::Mounted {
        mount_root: root.to_owned(),
        identity: "12".repeat(32),
        node_address: Address::parse("0x1111111111111111111111111111111111111111").unwrap(),
        genesis_hash: MountedGenesisHash::parse(&"34".repeat(32)).unwrap(),
    }
}

fn mount(root: &Path) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"filesystems": [{
        "source": "/dev/rbd0", "fstype": "ext4", "target": root,
        "options": "rw,relatime", "fsroot": "/"
    }]}))
    .unwrap()
}

fn probe(_: Probe, root: &Path) -> Result<Vec<u8>> {
    Ok(mount(root))
}

#[test]
fn post_quantum_marker_requires_the_full_native_chain_and_exact_machine() {
    let volume = tempfile::tempdir().unwrap();
    let parent = fs::canonicalize(volume.path()).unwrap();
    let state = parent.join("state");
    let short = "34".repeat(32);
    let full = format!("{short}{}", "56".repeat(16));
    let mut storage = settings(&parent);
    if let StorageConfig::Mounted { genesis_hash, .. } = &mut storage {
        *genesis_hash = MountedGenesisHash::parse(&full).unwrap();
    }
    initialize_with(&state, &storage, probe).unwrap();
    let marker = fs::read_to_string(parent.join(MARKER_NAME)).unwrap();
    assert_eq!(
        serde_json::from_str::<Marker>(&marker)
            .unwrap()
            .genesis_hash
            .as_str(),
        full
    );
    assert!(!state.exists());
    assert!(verify_with(&state, &settings(&parent), probe).is_err());

    let mut different_suffix = storage.clone();
    if let StorageConfig::Mounted { genesis_hash, .. } = &mut different_suffix {
        let other = format!("{short}{}", "57".repeat(16));
        *genesis_hash = MountedGenesisHash::parse(&other).unwrap();
    }
    assert!(verify_with(&state, &different_suffix, probe).is_err());
    let mut different_machine = storage.clone();
    if let StorageConfig::Mounted { node_address, .. } = &mut different_machine {
        *node_address = Address::parse("0x2222222222222222222222222222222222222222").unwrap();
    }
    assert!(verify_with(&state, &different_machine, probe).is_err());
    assert!(MountedGenesisHash::parse(&"00".repeat(48)).is_err());
    assert!(MountedGenesisHash::parse(&"AF".repeat(48)).is_err());
    assert!(MountedGenesisHash::parse(&"34".repeat(33)).is_err());
    assert_eq!(
        fs::read_to_string(parent.join(MARKER_NAME)).unwrap(),
        marker
    );
    assert!(verify_with(&state, &storage, probe).is_ok());
}

#[test]
fn explicit_provisioning_binds_empty_mount_without_creating_state_or_relearning_identity() {
    let volume = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(volume.path()).unwrap();
    let state = root.join("state");
    let storage = settings(&root);
    assert!(verify_with(&state, &storage, probe).is_err());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    let verified = initialize_with(&state, &storage, probe).unwrap();
    assert_eq!(verified.data_dir, state);
    assert!(!state.exists());
    assert_eq!(fs::read_dir(&root).unwrap().count(), 1);
    let marker = fs::read(root.join(MARKER_NAME)).unwrap();
    assert!(initialize_with(&state, &storage, probe).is_err());
    assert_eq!(fs::read(root.join(MARKER_NAME)).unwrap(), marker);
    // Backup restore may atomically install a new `state` child on this mount.
    fs::create_dir(&state).unwrap();
    fs::write(state.join("retained-history"), b"canonical authority").unwrap();
    verify_with(&state, &storage, probe).unwrap();
    assert!(initialize_with(&state, &storage, probe).is_err());
    fs::remove_file(root.join(MARKER_NAME)).unwrap();
    assert!(verify_with(&state, &storage, probe).is_err());
    assert!(initialize_with(&state, &storage, probe).is_err());
    assert_eq!(
        fs::read(state.join("retained-history")).unwrap(),
        b"canonical authority"
    );
    assert!(!root.join(MARKER_NAME).exists());
}

#[test]
fn wrong_node_network_volume_and_unprotected_marker_fail_without_mutation() {
    let volume = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(volume.path()).unwrap();
    let state = root.join("state");
    let storage = settings(&root);
    initialize_with(&state, &storage, probe).unwrap();
    let marker_path = root.join(MARKER_NAME);
    let original = fs::read(&marker_path).unwrap();
    for field in ["identity", "node_address", "genesis_hash"] {
        let mut wrong = serde_json::to_value(&storage).unwrap();
        wrong[field] = match field {
            "node_address" => "0x2222222222222222222222222222222222222222".into(),
            _ => "56".repeat(32).into(),
        };
        let wrong: StorageConfig = serde_json::from_value(wrong).unwrap();
        assert!(verify_with(&state, &wrong, probe).is_err());
        assert_eq!(fs::read(&marker_path).unwrap(), original);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(verify_with(&state, &storage, probe).is_err());
        fs::set_permissions(&marker_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(verify_with(&state, &storage, probe).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(&marker_path, b"invalid-secret-fixture").unwrap();
    let error = verify_with(&state, &storage, probe)
        .unwrap_err()
        .to_string();
    assert!(!error.contains("invalid-secret-fixture"));
    assert_eq!(fs::read(&marker_path).unwrap(), b"invalid-secret-fixture");
    assert!(!state.exists());
}

#[test]
fn absent_readonly_nested_and_ephemeral_mounts_never_initialize() {
    let volume = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(volume.path()).unwrap();
    let storage = settings(&root);
    let valid: serde_json::Value = serde_json::from_slice(&mount(&root)).unwrap();
    let mut readonly = valid.clone();
    readonly["filesystems"][0]["options"] = "ro,relatime".into();
    let mut nested = valid.clone();
    nested["filesystems"]
        .as_array_mut()
        .unwrap()
        .push(valid["filesystems"][0].clone());
    let mut wrong_path = valid.clone();
    wrong_path["filesystems"][0]["target"] =
        root.join("other").to_string_lossy().into_owned().into();
    let mut ephemeral = valid.clone();
    ephemeral["filesystems"][0]["fstype"] = "overlay".into();
    for observation in [
        serde_json::json!({"filesystems": []}),
        readonly,
        nested,
        wrong_path,
        ephemeral,
    ] {
        assert!(
            initialize_with(&root.join("state"), &storage, |_, _| Ok(
                serde_json::to_vec(&observation).unwrap()
            ))
            .is_err()
        );
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
    }
    assert!(initialize_with(&root, &storage, probe).is_err());
    let mut invalid = storage.clone();
    if let StorageConfig::Mounted { mount_root, .. } = &mut invalid {
        *mount_root = "/".into();
    }
    assert!(invalid.validate().is_err());
}

#[cfg(unix)]
#[test]
fn redirected_state_marker_or_parent_cannot_bypass_volume_binding() {
    let volume = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(volume.path()).unwrap();
    let state = root.join("state");
    let storage = settings(&root);
    initialize_with(&state, &storage, probe).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), &state).unwrap();
    assert!(verify_with(&state, &storage, probe).is_err());
    fs::remove_file(&state).unwrap();
    fs::rename(root.join(MARKER_NAME), elsewhere.path().join("marker")).unwrap();
    std::os::unix::fs::symlink(elsewhere.path().join("marker"), root.join(MARKER_NAME)).unwrap();
    assert!(verify_with(&state, &storage, probe).is_err());
    let redirect = elsewhere.path().join("volume");
    std::os::unix::fs::symlink(&root, &redirect).unwrap();
    assert!(verify_with(&redirect.join("state"), &settings(&redirect), probe).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn real_linux_probe_refuses_unmounted_directory_without_writing_identity() {
    let volume = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(volume.path()).unwrap();
    assert!(
        super::super::initialize_mounted_volume(&root.join("state"), &settings(&root)).is_err()
    );
    assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
}
