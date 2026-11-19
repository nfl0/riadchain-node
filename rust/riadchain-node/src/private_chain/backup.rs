//! Offline backup and restore for signed private network history and FILEs.

use super::daemon::reject_pending_proposal;
use super::history::{History, LOG_NAME, OfflineHistory};
use super::inbox::Inbox;
use super::network::{
    CONFIG, NodeConfig, PEER_SEED, PRODUCER_SEED, STANDALONE_PERMISSION, read_seed,
    standalone_permission, write_private,
};
use super::peer::Identity;
use super::{Chain, FileArchive, Hash, digest, hash_serde};
use crate::storage_io::{path_entry_exists, read_regular_file_bounded};
use crate::{NodeError, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const VERSION: u32 = 1;
const MANIFEST: &str = "manifest.json";
const OBJECTS: &str = "objects";
const LOCK: &str = ".node.lock";
const MAX_MANIFEST_BYTES: u64 = 16 * 1024;
const COPY_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Manifest {
    version: u32,
    #[serde(with = "hash_serde")]
    genesis: Hash,
    height: u64,
    #[serde(with = "hash_serde")]
    tip: Hash,
    #[serde(with = "hash_serde")]
    state_root: Hash,
    history_bytes: u64,
    #[serde(with = "hash_serde")]
    history_sha384: Hash,
    active_files: u64,
    #[serde(with = "hash_serde")]
    credentials_identity: Hash,
}

impl Manifest {
    fn matches_chain(&self, chain: &Chain) -> bool {
        self.version == VERSION
            && self.genesis == chain.pin
            && self.height == chain.shell.index
            && self.tip == chain.tip
            && self.state_root == chain.tree.root()
            && self.active_files == chain.files.active_cids().count() as u64
    }

    fn report(&self, operation: &str, standalone_bootstrap: bool) -> Value {
        json!({
            "operation": operation,
            "verified": true,
            "genesis": hex::encode(self.genesis),
            "height": self.height,
            "tip": hex::encode(self.tip),
            "stateRoot": hex::encode(self.state_root),
            "historyBytes": self.history_bytes,
            "historySha384": hex::encode(self.history_sha384),
            "activeFiles": self.active_files,
            "standaloneBootstrap": standalone_bootstrap,
            "fileInclusive": true,
            "backupContainsCredentials": false,
        })
    }
}

pub(super) fn create(source: &Path, destination: &Path) -> Result<Value> {
    let destination = new_destination(destination, &[source])?;
    let (config, history, archive) = NodeConfig::open(source)?;
    reject_pending(source)?;
    let chain = history.chain();
    let credentials_identity = credentials_identity(&config, source, chain)?;
    chain.verify_live_files(&archive)?;

    let stage = staging_directory(&destination)?;
    let (history_bytes, history_sha384) = copy_history(source, stage.path())?;
    copy_objects(chain, &archive, stage.path())?;
    if let Some(permission) = standalone_permission(source, chain)? {
        config.check_standalone(source, chain)?;
        write_private(stage.path(), STANDALONE_PERMISSION, &permission)?;
    }
    let manifest = Manifest {
        version: VERSION,
        genesis: chain.pin,
        height: chain.shell.index,
        tip: chain.tip,
        state_root: chain.tree.root(),
        history_bytes,
        history_sha384,
        active_files: chain.files.active_cids().count() as u64,
        credentials_identity,
    };
    write_private(stage.path(), MANIFEST, &serde_json::to_vec(&manifest)?)?;
    write_private(stage.path(), LOCK, b"")?;
    let (checked, snapshot, permission) = open_verified(stage.path(), manifest.genesis)?;
    if manifest != checked {
        return Err(storage_error("backup manifest changed before publication"));
    }
    drop(snapshot);
    reject_pending(source)?;
    publish_new_directory(stage, &destination)?;
    Ok(manifest.report("create", permission.is_some()))
}

pub(super) fn verify(
    source: &Path,
    expected_pin: Hash,
    confirmed: Option<(u64, Hash)>,
) -> Result<Value> {
    let (manifest, mut snapshot, permission) = open_verified(source, expected_pin)?;
    let mut report = manifest.report("verify", permission.is_some());
    if let Some((height, hash)) = confirmed {
        if !matches_confirmation(&mut snapshot, height, hash)? {
            return Err(storage_error(
                "backup does not contain the independently recorded confirmed block",
            ));
        }
        report["checkedConfirmation"] = json!({"height": height, "hash": hex::encode(hash)});
    }
    Ok(report)
}

pub(super) fn restore(
    backup: &Path,
    credentials: &Path,
    destination: &Path,
    standalone: bool,
) -> Result<Value> {
    restore_checked(backup, credentials, destination, None, standalone)
}

pub(super) fn restore_from_peer(
    backup: &Path,
    credentials: &Path,
    destination: &Path,
    donor_identity: &Path,
    confirmed: (u64, Hash),
) -> Result<Value> {
    restore_checked(
        backup,
        credentials,
        destination,
        Some((donor_identity, confirmed)),
        false,
    )
}

fn restore_checked(
    backup: &Path,
    credentials: &Path,
    destination: &Path,
    peer: Option<(&Path, (u64, Hash))>,
    standalone: bool,
) -> Result<Value> {
    let destination = new_destination(destination, &[backup, credentials])?;
    let config = NodeConfig::load(credentials)?;
    let (manifest, mut snapshot, permission) = open_verified(backup, config.genesis)?;
    // Lock a supplied old node directory as well. A credential-only export has
    // no history of its own, and the operator still has to fence that identity.
    let credentials_contain_history = path_entry_exists(&credentials.join(LOG_NAME))?;
    let _credentials_lock = credentials_contain_history
        .then(|| crate::storage_io::DataDirLock::acquire(credentials))
        .transpose()?;
    reject_pending(credentials)?;
    let restored_identity = credentials_identity(&config, credentials, snapshot.chain())?;
    if let Some((donor_identity, (height, hash))) = peer {
        if !matches_confirmation(&mut snapshot, height, hash)? {
            return Err(storage_error(
                "peer backup does not contain the independently recorded confirmed block",
            ));
        }
        let donor = NodeConfig::load(donor_identity)?;
        donor.check_genesis(snapshot.chain())?;
        let donor_key = config.pinned_peer_key(&donor.account)?;
        let restored_seed = read_seed(credentials, PEER_SEED)?;
        let restored_key = Identity::from_seed(&restored_seed)?;
        if donor.pinned_peer_key(&config.account)? != restored_key.public_key()
            || public_identity_digest(&donor, &snapshot.chain().pin, &donor_key)?
                != manifest.credentials_identity
        {
            return Err(storage_error(
                "donor backup and the pinned peer identities differ",
            ));
        }
    } else if restored_identity != manifest.credentials_identity {
        return Err(storage_error(
            "credentials do not match the original backup node",
        ));
    }

    let stage = staging_directory(&destination)?;
    let (length, checksum) = copy_history(backup, stage.path())?;
    if (length, checksum) != (manifest.history_bytes, manifest.history_sha384) {
        return Err(storage_error("backup history changed during restore"));
    }
    let archive = FileArchive::new(backup.join(OBJECTS));
    copy_objects(snapshot.chain(), &archive, stage.path())?;
    write_private(stage.path(), CONFIG, &serde_json::to_vec(&config)?)?;
    for name in [PRODUCER_SEED, PEER_SEED] {
        write_private(stage.path(), name, &read_seed(credentials, name)?[..])?;
    }
    if standalone {
        if credentials_contain_history
            && standalone_permission(credentials, snapshot.chain())?.is_none()
        {
            return Err(storage_error(
                "the original machine has no standalone permission",
            ));
        }
        let permission =
            permission.ok_or_else(|| storage_error("the backup has no standalone permission"))?;
        config.check_standalone(backup, snapshot.chain())?;
        write_private(stage.path(), STANDALONE_PERMISSION, &permission)?;
    }
    let (staged_config, staged_history, staged_archive) = NodeConfig::open(stage.path())?;
    let staged = staged_history.chain();
    if !manifest.matches_chain(staged)
        || credentials_identity(&staged_config, stage.path(), staged)? != restored_identity
    {
        return Err(storage_error(
            "restored history or credentials differ from backup",
        ));
    }
    staged.verify_live_files(&staged_archive)?;
    drop(staged_history);
    reject_pending(credentials)?;
    publish_new_directory(stage, &destination)?;
    let operation = if peer.is_some() {
        "restore-from-peer"
    } else {
        "restore"
    };
    Ok(manifest.report(operation, standalone))
}

fn matches_confirmation(snapshot: &mut OfflineHistory, height: u64, hash: Hash) -> Result<bool> {
    Ok(height != 0 && snapshot.confirmed_hash(height)? == Some(hash))
}

fn credentials_identity(config: &NodeConfig, directory: &Path, chain: &Chain) -> Result<Hash> {
    config.check_genesis(chain)?;
    config.signer(directory, chain)?;
    config.transports(directory)?;
    let seed = read_seed(directory, PEER_SEED)?;
    let identity = Identity::from_seed(&seed)?;
    public_identity_digest(config, &chain.pin, identity.public_key())
}

fn public_identity_digest(config: &NodeConfig, pin: &Hash, public_key: &[u8]) -> Result<Hash> {
    let public_config = serde_json::to_vec(config)?;
    Ok(digest(
        b"riad-pq/backup/credentials/v1",
        &[pin, &public_config, public_key],
    ))
}

fn open_verified(
    source: &Path,
    expected_pin: Hash,
) -> Result<(Manifest, OfflineHistory, Option<Vec<u8>>)> {
    require_directory(source)?;
    let mut names = fs::read_dir(source)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<io::Result<BTreeSet<_>>>()?;
    names.remove(std::ffi::OsStr::new(STANDALONE_PERMISSION));
    let expected_names = [MANIFEST, LOG_NAME, OBJECTS, LOCK].map(OsString::from);
    if names != BTreeSet::from(expected_names) {
        return Err(storage_error("unexpected entries in the network backup"));
    }
    let manifest: Manifest = serde_json::from_slice(&read_regular_file_bounded(
        &source.join(MANIFEST),
        MAX_MANIFEST_BYTES,
    )?)?;
    if manifest.version != VERSION || manifest.genesis != expected_pin {
        return Err(storage_error(
            "backup format or expected signed genesis mismatch",
        ));
    }
    let snapshot = History::open_read_only(source, expected_pin)?;
    let chain = snapshot.chain();
    let permission = standalone_permission(source, chain)?;
    if !manifest.matches_chain(chain) {
        return Err(storage_error(
            "backup manifest differs from replayed signed history",
        ));
    }
    let (length, checksum) = copy_and_hash(&source.join(LOG_NAME), io::sink())?;
    if (length, checksum) != (manifest.history_bytes, manifest.history_sha384) {
        return Err(storage_error("backup history length or checksum mismatch"));
    }
    let objects = source.join(OBJECTS);
    require_directory(&objects)?;
    let expected = chain
        .files
        .active_cids()
        .map(|(cid, _)| OsString::from(cid))
        .collect::<BTreeSet<_>>();
    let mut count = 0;
    for entry in fs::read_dir(&objects)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() || !expected.contains(&entry.file_name()) {
            return Err(storage_error("unexpected object in the network backup"));
        }
        count += 1;
    }
    if count != expected.len() {
        return Err(storage_error("backup is missing active FILE objects"));
    }
    chain.verify_live_files(&FileArchive::new(objects))?;
    Ok((manifest, snapshot, permission))
}

fn copy_history(source: &Path, destination: &Path) -> Result<(u64, Hash)> {
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination.join(LOG_NAME))?;
    let summary = copy_and_hash(&source.join(LOG_NAME), &mut writer)?;
    writer.sync_all()?;
    Ok(summary)
}

fn copy_and_hash(source: &Path, mut writer: impl Write) -> Result<(u64, Hash)> {
    if !source.symlink_metadata()?.is_file() {
        return Err(storage_error("expected a regular signed history file"));
    }
    let mut file = File::open(source)?;
    let mut checksum = Sha384::new();
    let mut bytes = 0u64;
    let mut buffer = [0u8; COPY_BUFFER_BYTES];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        writer.write_all(&buffer[..count])?;
        checksum.update(&buffer[..count]);
        bytes = bytes
            .checked_add(count as u64)
            .ok_or_else(|| storage_error("backup history length overflow"))?;
    }
    Ok((bytes, checksum.finalize().into()))
}

fn copy_objects(chain: &Chain, source: &FileArchive, destination: &Path) -> Result<()> {
    let directory = destination.join(OBJECTS);
    fs::create_dir(&directory)?;
    let archive = FileArchive::new(directory.clone());
    for (cid, size) in chain.files.active_cids() {
        let file = source
            .open_verified(cid, size)
            .map_err(NodeError::Storage)?;
        archive
            .stage_reader(cid, size, file)
            .map_err(NodeError::Storage)?;
    }
    File::open(directory)?.sync_all()?;
    Ok(())
}

pub(super) fn reject_pending(directory: &Path) -> Result<()> {
    super::history::reject_conflict(directory)?;
    reject_pending_proposal(directory)?;
    if Inbox::new(directory).pending()?.is_some() {
        return Err(storage_error(
            "resolve the queued local operation before backup or restore",
        ));
    }
    Ok(())
}

fn new_destination(destination: &Path, sources: &[&Path]) -> Result<PathBuf> {
    if path_entry_exists(destination)? {
        return Err(storage_error("network backup destination must not exist"));
    }
    let name = destination
        .file_name()
        .ok_or_else(|| storage_error("expected a backup destination directory name"))?;
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let resolved = parent.canonicalize()?.join(name);
    for source in sources {
        if resolved.starts_with(source.canonicalize()?) {
            return Err(storage_error(
                "network backup destination is inside a source directory",
            ));
        }
    }
    Ok(resolved)
}

fn staging_directory(destination: &Path) -> Result<TempDir> {
    let parent = destination
        .parent()
        .ok_or_else(|| storage_error("missing backup destination parent"))?;
    Ok(tempfile::Builder::new()
        .prefix(".riadchain-pq-backup-")
        .tempdir_in(parent)?)
}

#[cfg(any(target_os = "linux", target_vendor = "apple", target_os = "redox"))]
pub(super) fn publish_new_directory(stage: TempDir, destination: &Path) -> Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| storage_error("missing destination directory parent"))?;
    let parent = File::open(parent)?;
    File::open(stage.path())?.sync_all()?;
    rustix::fs::renameat_with(
        &parent,
        stage
            .path()
            .file_name()
            .ok_or_else(|| storage_error("missing staging directory name"))?,
        &parent,
        destination
            .file_name()
            .ok_or_else(|| storage_error("missing destination directory name"))?,
        rustix::fs::RenameFlags::NOREPLACE,
    )
    .map_err(io::Error::from)?;
    let _ = stage.keep();
    parent.sync_all()?;
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple", target_os = "redox")))]
pub(super) fn publish_new_directory(_stage: TempDir, _destination: &Path) -> Result<()> {
    Err(storage_error(
        "atomic no-replace directory publication is unsupported on this platform",
    ))
}

fn require_directory(path: &Path) -> Result<()> {
    if !path.symlink_metadata()?.is_dir() {
        return Err(storage_error("expected a real backup directory"));
    }
    Ok(())
}

fn storage_error(message: &str) -> NodeError {
    NodeError::Storage(message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_chain::inbox::{self, Operation};
    use crate::private_chain::network::{init_pair, prepare_operation};
    use crate::unixfs::describe_bytes;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn pq_backup_replays_exact_file_history_and_restores_only_matching_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        let other = directory.path().join("other");
        let backup = directory.path().join("backup");
        let restored = directory.path().join("restored");
        let restored_peer = directory.path().join("restored-peer");
        init_pair(&source, &other, 30_000).unwrap();
        let payload = b"post-quantum native FILE archive snapshot";
        let object = describe_bytes(payload).unwrap();
        let (config, mut history, archive) = NodeConfig::open(&source).unwrap();
        archive.stage(&object.cid, payload).unwrap();
        let chain = history.chain();
        let signer = config.signer(&source, chain).unwrap();
        let upload = prepare_operation(
            chain,
            &config.account,
            &signer,
            &Operation::Upload {
                cid: object.cid.clone(),
                size: object.size,
            },
        )
        .unwrap();
        let timestamp = chain.shell.timestamp_ms + chain.genesis.params.block_interval_ms;
        let block = chain
            .propose(
                timestamp,
                config.account.clone(),
                vec![upload],
                &archive,
                &signer,
            )
            .unwrap();
        let ordinary_tip = block.id(&chain.genesis, &chain.pin).unwrap();
        assert!(history.commit(&block).unwrap()[0].success);
        assert!(create(&source, &backup).is_err()); // Source lock is still held.
        drop(history);

        let created = create(&source, &backup).unwrap();
        assert_eq!(created["height"], 1);
        assert_eq!(created["activeFiles"], 1);
        assert!(!backup.join(CONFIG).exists());
        assert!(!backup.join(PEER_SEED).exists());
        assert!(!backup.join(PRODUCER_SEED).exists());
        assert!(verify(&backup, [7; 48], None).is_err());
        let confirmed = verify(&backup, config.genesis, Some((1, ordinary_tip))).unwrap();
        assert_eq!(
            confirmed["checkedConfirmation"],
            json!({"height": 1, "hash": hex::encode(ordinary_tip)})
        );
        for anchor in [(1, [9; 48]), (2, ordinary_tip), (0, config.genesis)] {
            let error = verify(&backup, config.genesis, Some(anchor)).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("backup does not contain the independently recorded confirmed block")
            );
        }
        assert!(create(&source, &backup).is_err());
        assert!(restore(&backup, &other, &restored, false).is_err());
        assert!(!restored.exists());
        assert!(restore_from_peer(&backup, &other, &restored_peer, &source, (1, [9; 48])).is_err());
        assert!(
            restore_from_peer(&backup, &other, &restored_peer, &other, (1, ordinary_tip)).is_err()
        );
        assert!(!restored_peer.exists());
        assert_eq!(
            restore_from_peer(&backup, &other, &restored_peer, &source, (1, ordinary_tip)).unwrap()
                ["tip"],
            created["tip"]
        );
        let (restored_config, peer_history, peer_archive) =
            NodeConfig::open(&restored_peer).unwrap();
        assert_ne!(restored_config.account, config.account);
        assert_eq!(peer_history.chain().tip, ordinary_tip);
        peer_history
            .chain()
            .verify_live_files(&peer_archive)
            .unwrap();
        drop(peer_history);

        fs::set_permissions(backup.join(LOG_NAME), fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&backup, fs::Permissions::from_mode(0o500)).unwrap();
        let verified = verify(&backup, config.genesis, None);
        fs::set_permissions(&backup, fs::Permissions::from_mode(0o700)).unwrap();
        let verified = verified.unwrap();
        assert_eq!(verified["tip"], created["tip"]);
        assert!(verified.get("checkedConfirmation").is_none());

        assert_eq!(
            restore(&backup, &source, &restored, false).unwrap()["tip"],
            created["tip"]
        );
        let (config, verified, archive) = NodeConfig::open(&restored).unwrap();
        config.signer(&restored, verified.chain()).unwrap();
        assert_eq!(
            archive.read(&verified.chain().files, &object.cid).unwrap(),
            payload
        );
        assert_eq!(
            fs::read(source.join(LOG_NAME)).unwrap(),
            fs::read(restored.join(LOG_NAME)).unwrap()
        );
        assert!(restore(&backup, &source, &restored, false).is_err());

        fs::write(
            backup.join(OBJECTS).join(&object.cid),
            vec![0u8; payload.len()],
        )
        .unwrap();
        assert!(verify(&backup, config.genesis, None).is_err());
    }

    #[test]
    fn pq_backup_rejects_pending_work_and_never_replaces_destination() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        let other = directory.path().join("other");
        let output = directory.path().join("backup");
        init_pair(&source, &other, 30_000).unwrap();
        let other_account = NodeConfig::load(&other).unwrap().account;
        let archive = FileArchive::new(source.join(OBJECTS));
        inbox::queue(
            &source,
            &["transfer", other_account.as_str(), "10000"],
            &archive,
            1024,
        )
        .unwrap();
        assert!(create(&source, &output).is_err());
        assert!(!output.exists());
        assert!(Inbox::new(&source).pending().unwrap().is_some());

        let staging = staging_directory(&output).unwrap();
        fs::create_dir(&output).unwrap();
        assert!(publish_new_directory(staging, &output).is_err());
        assert!(output.is_dir());
        assert_eq!(fs::read_dir(&output).unwrap().count(), 0);
    }
}
