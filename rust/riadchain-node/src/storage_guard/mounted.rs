//! Provider volumes have no portable guest-visible block UUID. Bind a protected
//! marker to an externally pinned random identity, machine and signed genesis.

use super::*;
use std::io::{Read, Write};

const MARKER_NAME: &str = ".riadchain-volume.json";
const MAX_MARKER_BYTES: u64 = 1024;

#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    version: u32,
    identity: String,
    node_address: Address,
    genesis_hash: MountedGenesisHash,
}

fn expected_marker(storage: &StorageConfig) -> Result<Marker> {
    let StorageConfig::Mounted {
        identity,
        node_address,
        genesis_hash,
        ..
    } = storage
    else {
        return Err(storage_error("init-storage requires kind = mounted"));
    };
    Ok(Marker {
        version: 1,
        identity: identity.clone(),
        node_address: node_address.clone(),
        genesis_hash: genesis_hash.clone(),
    })
}

fn verify_mount(
    data_dir: &Path,
    storage: &StorageConfig,
    query: &mut impl FnMut(Probe, &Path) -> Result<Vec<u8>>,
) -> Result<(PathBuf, PathBuf, Mount)> {
    storage.validate()?;
    let StorageConfig::Mounted { mount_root, .. } = storage else {
        return Err(storage_error("init-storage requires kind = mounted"));
    };
    if data_dir != mount_root.join("state") {
        return Err(storage_error(
            "mounted storage data_dir must be mount_root/state",
        ));
    }
    let root = canonical_directory(mount_root)?;
    if root == Path::new("/") {
        return Err(storage_error(
            "mounted storage cannot use the root filesystem",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if fs::metadata(&root)?.permissions().mode() & 0o022 != 0 {
            return Err(storage_error(
                "mounted volume root must not be writable by other accounts",
            ));
        }
    }
    let output = query(Probe::Mount, &root)?;
    if output.len() as u64 > MAX_TOOL_OUTPUT_BYTES {
        return Err(storage_error("mount probe exceeds the response bound"));
    }
    let table: MountTable = serde_json::from_slice(&output)
        .map_err(|_| storage_error("mount probe returned invalid selected-field JSON"))?;
    let [mount]: [Mount; 1] = table.filesystems.try_into().map_err(|_| {
        storage_error("mount_root must be exactly one mounted volume without descendant mounts")
    })?;
    if mount.target != root
        || mount.source.is_empty()
        || !mount.options.split(',').any(|option| option == "rw")
        || mount.options.split(',').any(|option| option == "ro")
        || matches!(
            mount.fstype.as_str(),
            "overlay"
                | "tmpfs"
                | "ramfs"
                | "proc"
                | "sysfs"
                | "devtmpfs"
                | "devpts"
                | "cgroup"
                | "cgroup2"
                | "squashfs"
                | "nsfs"
                | ""
        )
    {
        return Err(storage_error(
            "mount_root must be an exact writable persistent filesystem mount",
        ));
    }
    let state = root.join("state");
    match fs::symlink_metadata(&state) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {
            if canonical_directory(&state)? != state {
                return Err(storage_error("mounted state directory is redirected"));
            }
        }
        Ok(_) => {
            return Err(storage_error(
                "mounted state must be an ordinary directory without symlinks",
            ));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(storage_error("cannot inspect mounted state directory")),
    }
    if canonical_directory(mount_root)? != root {
        return Err(storage_error(
            "mount_root changed during storage verification",
        ));
    }
    Ok((root, state, mount))
}

fn read_marker(root: &Path) -> Result<Marker> {
    let path = root.join(MARKER_NAME);
    let before = fs::symlink_metadata(&path).map_err(|_| {
        storage_error(
            "mounted volume identity is missing or unreadable; explicit provisioning is required",
        )
    })?;
    if !before.is_file() || before.file_type().is_symlink() || before.len() > MAX_MARKER_BYTES {
        return Err(storage_error(
            "mounted volume identity must be a bounded protected regular file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if before.permissions().mode() & 0o7777 != 0o600
            || before.nlink() != 1
            || before.uid() != fs::metadata(root)?.uid()
        {
            return Err(storage_error(
                "mounted volume identity must have mode 0600 and belong to the volume owner",
            ));
        }
    }
    let file =
        fs::File::open(&path).map_err(|_| storage_error("cannot open mounted volume identity"))?;
    let opened = file.metadata()?;
    let mut bytes = Vec::new();
    file.take(MAX_MARKER_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| storage_error("cannot read mounted volume identity"))?;
    let after = fs::symlink_metadata(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if before.ino() != opened.ino()
            || before.dev() != opened.dev()
            || before.ino() != after.ino()
            || before.dev() != after.dev()
        {
            return Err(storage_error(
                "mounted volume identity changed while reading",
            ));
        }
    }
    if !opened.is_file()
        || !after.is_file()
        || after.file_type().is_symlink()
        || bytes.len() as u64 > MAX_MARKER_BYTES
    {
        return Err(storage_error(
            "mounted volume identity changed or exceeded its bound",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|_| storage_error("mounted volume identity has invalid contents"))
}

pub(super) fn verify_with(
    data_dir: &Path,
    storage: &StorageConfig,
    mut query: impl FnMut(Probe, &Path) -> Result<Vec<u8>>,
) -> Result<StorageVerification> {
    let (root, state, _) = verify_mount(data_dir, storage, &mut query)?;
    if read_marker(&root)? != expected_marker(storage)? {
        return Err(storage_error(
            "mounted volume identity, node address or genesis does not match pinned configuration",
        ));
    }
    Ok(StorageVerification {
        data_dir: state,
        storage: storage.clone(),
    })
}

pub(super) fn initialize_with(
    data_dir: &Path,
    storage: &StorageConfig,
    mut query: impl FnMut(Probe, &Path) -> Result<Vec<u8>>,
) -> Result<StorageVerification> {
    let (root, _, mount) = verify_mount(data_dir, storage, &mut query)?;
    // Lock the existing mount directory itself, without introducing a lock file
    // that could make a fresh volume appear initialized after interruption.
    let directory = fs::File::open(&root)?;
    directory
        .try_lock()
        .map_err(|_| storage_error("volume provisioning is already active"))?;
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        if entry.file_name() == "lost+found"
            && mount.fstype == "ext4"
            && mount.fsroot == Path::new("/")
        {
            let metadata = fs::symlink_metadata(entry.path())?;
            if metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && protected_recovery_directory(&metadata, &root)?
                && fs::read_dir(entry.path())?.next().is_none()
            {
                continue;
            }
        }
        return Err(storage_error(
            "volume provisioning requires an empty volume and never replaces an existing identity or history",
        ));
    }
    let mut marker = tempfile::NamedTempFile::new_in(&root)?;
    serde_json::to_writer(marker.as_file_mut(), &expected_marker(storage)?)
        .map_err(|_| storage_error("cannot encode mounted volume identity"))?;
    marker.as_file_mut().write_all(b"\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // Explicit privileged provisioning may inspect root-owned lost+found;
        // the resulting marker must remain readable by the mounted-root owner.
        let owner = directory.metadata()?;
        let current = marker.as_file().metadata()?;
        if current.uid() != owner.uid() || current.gid() != owner.gid() {
            std::os::unix::fs::chown(marker.path(), Some(owner.uid()), Some(owner.gid()))?;
        }
    }
    marker.as_file().sync_all()?;
    // Recheck mount/state and redirects before installing the identity, while the
    // original volume remains locked. A changed volume must fail, never enroll.
    let (checked, _, _) = verify_mount(data_dir, storage, &mut query)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let before = directory.metadata()?;
        let after = fs::metadata(&checked)?;
        if before.dev() != after.dev() || before.ino() != after.ino() {
            return Err(storage_error("mounted volume changed during provisioning"));
        }
    }
    marker
        .persist_noclobber(root.join(MARKER_NAME))
        .map_err(|_| storage_error("cannot install mounted volume identity without overwrite"))?;
    directory.sync_all()?;
    verify_with(data_dir, storage, query)
}

fn protected_recovery_directory(metadata: &fs::Metadata, root: &Path) -> Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        Ok(metadata.uid() == 0
            && metadata.gid() == 0
            && metadata.permissions().mode() & 0o7777 == 0o700
            && metadata.dev() == fs::metadata(root)?.dev())
    }
    #[cfg(not(unix))]
    {
        let _ = (metadata, root);
        Ok(false)
    }
}

#[cfg(test)]
mod tests;
