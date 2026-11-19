//! Mounted storage identities checked before opening durable node data.

use crate::{Address, NodeError, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_TOOL_OUTPUT_BYTES: u64 = 64 * 1024;

/// Exact digest of a signed classical or post-quantum genesis for a local mount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct MountedGenesisHash(String);

impl MountedGenesisHash {
    /// Parse an exact nonzero 32- or 48-byte lowercase genesis digest.
    pub fn parse(value: &str) -> Result<Self> {
        if !matches!(value.len(), 64 | 96)
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            || value.bytes().all(|byte| byte == b'0')
        {
            return Err(storage_error(
                "mounted storage requires an exact nonzero signed genesis hash",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// Borrow the full native digest, without applying a virtual-machine projection.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for MountedGenesisHash {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Local appliance storage identity, independent of consensus rules.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum StorageConfig {
    /// A dedicated guest-visible ZFS dataset, pinned by name and dataset GUID.
    Zfs {
        /// Dedicated dataset name, such as `riadchain/node`.
        dataset: String,
        /// Nonzero dataset GUID as quoted decimal text (ZFS GUIDs are unsigned 64-bit).
        guid: String,
    },
    /// A dedicated ext4 data filesystem, pinned by its udev filesystem UUID.
    Ext4 {
        /// Canonical lowercase, nonzero filesystem UUID, resolved by udev.
        uuid: String,
    },
    /// A provider-managed persistent mount, explicitly provisioned before startup.
    Mounted {
        /// Exact persistent mount root; node data must be its `state` child.
        mount_root: PathBuf,
        /// Externally generated random 32-byte identity, in lowercase hexadecimal.
        identity: String,
        /// Operational machine identity bound to this volume.
        node_address: Address,
        /// Signed network genesis hash bound to this volume.
        genesis_hash: MountedGenesisHash,
    },
}

impl StorageConfig {
    /// Check the identity syntax without probing or modifying a filesystem.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Zfs { dataset, guid } => {
                if dataset.len() > 255
                    || !dataset.contains('/')
                    || dataset.split('/').any(|part| {
                        part.is_empty()
                            || matches!(part, "." | "..")
                            || !part
                                .starts_with(|character: char| character.is_ascii_alphanumeric())
                            || !part.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric()
                                    || matches!(byte, b'_' | b'-' | b'.' | b':')
                            })
                    })
                {
                    return Err(storage_error(
                        "dataset must name a dedicated ZFS pool/dataset",
                    ));
                }
                if !valid_guid(guid) {
                    return Err(storage_error(
                        "guid must be quoted nonzero unsigned decimal text",
                    ));
                }
            }
            Self::Ext4 { uuid } => {
                if !valid_uuid(uuid) {
                    return Err(storage_error(
                        "uuid must be a canonical lowercase nonzero filesystem UUID",
                    ));
                }
            }
            Self::Mounted {
                mount_root,
                identity,
                node_address,
                ..
            } => {
                if !mount_root.is_absolute()
                    || mount_root == Path::new("/")
                    || mount_root.components().any(|part| {
                        matches!(
                            part,
                            std::path::Component::ParentDir | std::path::Component::CurDir
                        )
                    })
                {
                    return Err(storage_error(
                        "mount_root must be an absolute dedicated mount other than /",
                    ));
                }
                if identity.len() != 64
                    || !identity
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                    || identity.bytes().all(|byte| byte == b'0')
                {
                    return Err(storage_error(
                        "identity must be externally pinned nonzero 32-byte lowercase hexadecimal",
                    ));
                }
                if node_address.is_contract() {
                    return Err(storage_error(
                        "mounted storage requires an account node address",
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Public identity of the successfully verified mounted appliance filesystem.
#[derive(Debug, Serialize)]
pub struct StorageVerification {
    /// Canonical node data directory; mounted provider volumes use `mount_root/state`.
    pub data_dir: PathBuf,
    /// Verified local identity, serialized with its explicit filesystem kind.
    #[serde(flatten)]
    pub storage: StorageConfig,
}

fn storage_error(message: &'static str) -> NodeError {
    NodeError::invalid("storage", message)
}

fn valid_guid(value: &str) -> bool {
    value
        .parse::<u64>()
        .is_ok_and(|guid| guid != 0 && guid.to_string() == value)
}

fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if matches!(index, 8 | 13 | 18 | 23) {
                byte == b'-'
            } else {
                byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
            }
        })
        && value.bytes().any(|byte| byte != b'0' && byte != b'-')
}

/// Verify a configured filesystem mount before any runtime can create node data.
/// This does not mount, format, create, repair or initialize anything.
pub fn verify(data_dir: &Path, storage: &StorageConfig) -> Result<StorageVerification> {
    #[cfg(target_os = "linux")]
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| storage_error("cannot initialize the bounded storage probe"))?;
        verify_with(data_dir, storage, |probe, canonical_dir| {
            runtime.block_on(run_probe(probe, canonical_dir, storage))
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (data_dir, storage);
        Err(storage_error("configured appliance storage requires Linux"))
    }
}

/// Explicitly bind an empty provider volume; never invoked during daemon startup.
/// The externally pinned identity must already be recorded outside this volume.
pub fn initialize_mounted_volume(
    data_dir: &Path,
    storage: &StorageConfig,
) -> Result<StorageVerification> {
    #[cfg(target_os = "linux")]
    {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| storage_error("cannot initialize the bounded storage probe"))?;
        mounted::initialize_with(data_dir, storage, |probe, canonical_dir| {
            runtime.block_on(run_probe(probe, canonical_dir, storage))
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (data_dir, storage);
        Err(storage_error("mounted storage provisioning requires Linux"))
    }
}

mod mounted;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Probe {
    Mount,
    Guid,
    DevicePath,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MountTable {
    filesystems: Vec<Mount>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mount {
    source: String,
    fstype: String,
    target: PathBuf,
    options: String,
    fsroot: PathBuf,
}

pub(crate) fn canonical_directory(data_dir: &Path) -> Result<PathBuf> {
    let absolute = if data_dir.is_absolute() {
        data_dir.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|_| storage_error("cannot resolve data_dir"))?
            .join(data_dir)
    };
    // Refuse symlinks in every path component, not just the last directory.
    // Canonicalization alone would silently accept a redirected data directory.
    let mut walked = PathBuf::new();
    for component in absolute.components() {
        walked.push(component);
        let metadata = fs::symlink_metadata(&walked)
            .map_err(|_| storage_error("data_dir must already exist on its mounted filesystem"))?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(storage_error(
                "data_dir and its parents must be directories without symlinks",
            ));
        }
    }
    fs::canonicalize(&absolute).map_err(|_| storage_error("cannot resolve the mounted data_dir"))
}

fn verify_with(
    data_dir: &Path,
    storage: &StorageConfig,
    mut query: impl FnMut(Probe, &Path) -> Result<Vec<u8>>,
) -> Result<StorageVerification> {
    storage.validate()?;
    if matches!(storage, StorageConfig::Mounted { .. }) {
        return mounted::verify_with(data_dir, storage, query);
    }
    let canonical_dir = canonical_directory(data_dir)?;
    let mount_output = query(Probe::Mount, &canonical_dir)?;
    if mount_output.len() as u64 > MAX_TOOL_OUTPUT_BYTES {
        return Err(storage_error("mount probe exceeds the response bound"));
    }
    let table: MountTable = serde_json::from_slice(&mount_output)
        .map_err(|_| storage_error("mount probe returned invalid selected-field JSON"))?;
    let [mount] = table.filesystems.as_slice() else {
        return Err(storage_error(
            "data_dir must be exactly one mounted dedicated filesystem",
        ));
    };
    if mount.target != canonical_dir {
        return Err(storage_error(
            "mounted filesystem root differs from configured data_dir",
        ));
    }
    if !mount.options.split(',').any(|option| option == "rw")
        || mount.options.split(',').any(|option| option == "ro")
    {
        return Err(storage_error(
            "configured filesystem must be mounted read-write",
        ));
    }
    match storage {
        StorageConfig::Zfs { dataset, guid } => {
            if mount.fstype != "zfs" || &mount.source != dataset {
                return Err(storage_error(
                    "mounted filesystem or dataset differs from configured storage",
                ));
            }
            let guid_output = query(Probe::Guid, &canonical_dir)?;
            if guid_output.len() as u64 > MAX_TOOL_OUTPUT_BYTES {
                return Err(storage_error("dataset probe exceeds the response bound"));
            }
            let actual_guid = std::str::from_utf8(&guid_output)
                .map_err(|_| storage_error("dataset probe returned invalid GUID text"))?
                .trim();
            if !valid_guid(actual_guid) || actual_guid != guid {
                return Err(storage_error(
                    "mounted dataset GUID differs from configured storage",
                ));
            }
        }
        StorageConfig::Ext4 { .. } => {
            // A bind mount of a subdirectory can have the same device/UUID as
            // the intended data disk. Require the filesystem's actual root.
            if mount.fstype != "ext4" || mount.fsroot != Path::new("/") {
                return Err(storage_error(
                    "configured ext4 storage must mount the filesystem root",
                ));
            }
            let device_output = query(Probe::DevicePath, &canonical_dir)?;
            if device_output.len() as u64 > MAX_TOOL_OUTPUT_BYTES {
                return Err(storage_error("device probe exceeds the response bound"));
            }
            let device: PathBuf = serde_json::from_slice(&device_output)
                .map_err(|_| storage_error("device probe returned invalid path"))?;
            if !device.is_absolute() || Path::new(&mount.source) != device {
                return Err(storage_error(
                    "mounted ext4 device differs from configured filesystem UUID",
                ));
            }
        }
        StorageConfig::Mounted { .. } => unreachable!("mounted volumes are checked separately"),
    }
    // Recheck redirects following the subprocess observations. Mount lifecycle is
    // additionally controlled by the appliance service's mount dependencies.
    if canonical_directory(data_dir)? != canonical_dir {
        return Err(storage_error(
            "data_dir changed during storage verification",
        ));
    }
    Ok(StorageVerification {
        data_dir: canonical_dir,
        storage: storage.clone(),
    })
}

#[cfg(target_os = "linux")]
async fn run_probe(probe: Probe, data_dir: &Path, storage: &StorageConfig) -> Result<Vec<u8>> {
    let mut command = match probe {
        Probe::Mount => {
            let mut command = tokio::process::Command::new("/usr/bin/findmnt");
            command
                .args([
                    "--json",
                    "--kernel=mountinfo",
                    "--canonicalize",
                    "--list",
                    "--submounts",
                    "--mountpoint",
                ])
                .arg(data_dir)
                .args(["--output", "SOURCE,FSTYPE,TARGET,OPTIONS,FSROOT"]);
            command
        }
        Probe::Guid => {
            let StorageConfig::Zfs { dataset, .. } = storage else {
                return Err(storage_error("dataset probe requires ZFS storage"));
            };
            let mut command = tokio::process::Command::new("/usr/sbin/zfs");
            command.args(["get", "-H", "-p", "-o", "value", "guid", dataset]);
            command
        }
        Probe::DevicePath => {
            let StorageConfig::Ext4 { uuid } = storage else {
                return Err(storage_error("device probe requires ext4 storage"));
            };
            // stat/realpath are available to the unprivileged service without
            // opening the disk or depending on privileged blkid cache entries.
            let device = resolve_uuid_device(&Path::new("/dev/disk/by-uuid").join(uuid))?;
            return serde_json::to_vec(&device)
                .map_err(|_| storage_error("cannot encode configured ext4 device path"));
        }
    };
    command.env_clear().env("LC_ALL", "C");
    run_bounded_command(command, std::time::Duration::from_secs(5)).await
}

#[cfg(target_os = "linux")]
fn resolve_uuid_device(link: &Path) -> Result<PathBuf> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let device = fs::canonicalize(link).map_err(|_| {
        storage_error("configured filesystem UUID is not available under /dev/disk/by-uuid")
    })?;
    let metadata = fs::metadata(&device)
        .map_err(|_| storage_error("cannot inspect configured ext4 device"))?;
    if !metadata.file_type().is_block_device() {
        return Err(storage_error(
            "configured filesystem UUID must identify a block device",
        ));
    }
    let root =
        fs::metadata("/").map_err(|_| storage_error("cannot inspect the boot filesystem"))?;
    if metadata.rdev() == root.dev() {
        return Err(storage_error(
            "configured storage must be separate from the boot filesystem",
        ));
    }
    Ok(device)
}

#[cfg(target_os = "linux")]
async fn run_bounded_command(
    mut command: tokio::process::Command,
    timeout: std::time::Duration,
) -> Result<Vec<u8>> {
    use std::process::Stdio;
    use tokio::io::AsyncReadExt;

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| storage_error("required storage probe tool cannot be started"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| storage_error("storage probe output is unavailable"))?;
    let result = tokio::time::timeout(timeout, async {
        let mut bytes = Vec::new();
        stdout
            .take(MAX_TOOL_OUTPUT_BYTES + 1)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| storage_error("cannot read storage probe output"))?;
        if bytes.len() as u64 > MAX_TOOL_OUTPUT_BYTES {
            return Err(storage_error("storage probe exceeds the response bound"));
        }
        let status = child
            .wait()
            .await
            .map_err(|_| storage_error("cannot collect storage probe result"))?;
        if !status.success() {
            return Err(storage_error(
                "storage probe failed; confirm storage is mounted and its filesystem tools are available",
            ));
        }
        Ok(bytes)
    })
    .await
    .unwrap_or_else(|_| Err(storage_error("storage probe timed out")));
    if result.is_err() {
        let _ = child.start_kill();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(1), child.wait()).await;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> StorageConfig {
        StorageConfig::Zfs {
            dataset: "riadchain/node".into(),
            guid: "18446744073709551615".into(),
        }
    }

    fn mount(data_dir: &Path, source: &str, fstype: &str, options: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "filesystems": [{ "source": source, "fstype": fstype, "target": data_dir, "options": options, "fsroot": "/" }]
        })).unwrap()
    }

    #[test]
    fn valid_identity_accepts_only_existing_dedicated_mount_and_nonzero_u64_guid() {
        let directory = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(directory.path()).unwrap();
        let mut probes = Vec::new();
        let verified = verify_with(directory.path(), &settings(), |probe, dir| {
            probes.push(probe);
            assert_eq!(dir, canonical);
            Ok(match probe {
                Probe::Mount => mount(dir, "riadchain/node", "zfs", "rw,relatime,xattr"),
                Probe::Guid => b"18446744073709551615\n".to_vec(),
                Probe::DevicePath => panic!("ZFS does not inspect ext4 UUID links"),
            })
        })
        .unwrap();
        assert_eq!(probes, [Probe::Mount, Probe::Guid]);
        assert_eq!(verified.data_dir, canonical);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
        for guid in ["", "0", "01", "+1", "-1", "18446744073709551616", "1\n2"] {
            let config = StorageConfig::Zfs {
                dataset: "riadchain/node".into(),
                guid: guid.into(),
            };
            assert!(config.validate().is_err(), "accepted {guid:?}");
        }
    }

    #[test]
    fn absent_wrong_readonly_ambiguous_and_malformed_mounts_do_not_query_guid_or_mutate() {
        let directory = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(directory.path()).unwrap();
        let valid_mount = serde_json::from_slice::<serde_json::Value>(&mount(
            &canonical,
            "riadchain/node",
            "zfs",
            "rw",
        ))
        .unwrap()["filesystems"][0]
            .clone();
        let nested_mount = serde_json::from_slice::<serde_json::Value>(&mount(
            &canonical.join("canonical"),
            "/dev/boot-disk",
            "ext4",
            "rw",
        ))
        .unwrap()["filesystems"][0]
            .clone();
        let cases = [
            br#"{"filesystems":[]}"#.to_vec(),
            mount(&canonical, "riadchain/node", "ext4", "rw"),
            mount(&canonical, "riadchain/other", "zfs", "rw"),
            mount(&canonical.join("child"), "riadchain/node", "zfs", "rw"),
            mount(&canonical, "riadchain/node", "zfs", "ro"),
            mount(&canonical, "riadchain/node", "zfs", "rw,ro"),
            serde_json::to_vec(
                &serde_json::json!({"filesystems":[valid_mount.clone(),valid_mount]}),
            )
            .unwrap(),
            serde_json::to_vec(&serde_json::json!({"filesystems":[
                serde_json::from_slice::<serde_json::Value>(
                    &mount(&canonical, "riadchain/node", "zfs", "rw")
                ).unwrap()["filesystems"][0], nested_mount
            ]}))
            .unwrap(),
            br#"{"filesystems":[{"source":"riadchain/node","fstype":"zfs"}]}"#.to_vec(),
            b"not JSON and secret-value".to_vec(),
            vec![b' '; MAX_TOOL_OUTPUT_BYTES as usize + 1],
        ];
        for observation in cases {
            let result = verify_with(directory.path(), &settings(), |probe, _| {
                assert_eq!(probe, Probe::Mount);
                Ok(observation.clone())
            });
            let error = result.unwrap_err().to_string();
            assert!(!error.contains("secret-value"));
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
        }
    }

    #[test]
    fn wrong_or_malformed_guid_fails_without_mutation() {
        let directory = tempfile::tempdir().unwrap();
        for guid in [
            b"123\n".as_slice(),
            b"0",
            b"18446744073709551615\nother",
            b"\xff",
        ] {
            assert!(
                verify_with(directory.path(), &settings(), |probe, dir| {
                    Ok(match probe {
                        Probe::Mount => mount(dir, "riadchain/node", "zfs", "rw"),
                        Probe::Guid => guid.to_vec(),
                        Probe::DevicePath => panic!("ZFS does not inspect ext4 UUID links"),
                    })
                })
                .is_err()
            );
            assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
        }
    }

    fn ext4_settings() -> StorageConfig {
        StorageConfig::Ext4 {
            uuid: "12345678-1234-1234-abcd-123456789abc".into(),
        }
    }

    #[test]
    fn ext4_accepts_only_the_pinned_device_at_its_writable_filesystem_root() {
        let directory = tempfile::tempdir().unwrap();
        let canonical = fs::canonicalize(directory.path()).unwrap();
        let mut probes = Vec::new();
        let verified = verify_with(directory.path(), &ext4_settings(), |probe, dir| {
            probes.push(probe);
            Ok(match probe {
                Probe::Mount => mount(dir, "/dev/sdb1", "ext4", "rw,relatime"),
                Probe::DevicePath => serde_json::to_vec(&Path::new("/dev/sdb1")).unwrap(),
                Probe::Guid => panic!("ext4 does not query ZFS"),
            })
        })
        .unwrap();
        assert_eq!(probes, [Probe::Mount, Probe::DevicePath]);
        assert_eq!(verified.data_dir, canonical);
        assert_eq!(verified.storage, ext4_settings());

        let mut bind = serde_json::from_slice::<serde_json::Value>(&mount(
            &canonical,
            "/dev/sdb1",
            "ext4",
            "rw",
        ))
        .unwrap();
        bind["filesystems"][0]["fsroot"] = "/other-data".into();
        let mut nested = serde_json::from_slice::<serde_json::Value>(&mount(
            &canonical,
            "/dev/sdb1",
            "ext4",
            "rw",
        ))
        .unwrap();
        nested["filesystems"].as_array_mut().unwrap().push(
            serde_json::from_slice::<serde_json::Value>(&mount(
                &canonical.join("nested"),
                "/dev/sdc1",
                "ext4",
                "rw",
            ))
            .unwrap()["filesystems"][0]
                .clone(),
        );
        for (observation, device) in [
            (
                mount(&canonical, "/dev/sdc1", "ext4", "rw"),
                b"\"/dev/sdb1\"".to_vec(),
            ),
            (mount(&canonical, "/dev/sdb1", "xfs", "rw"), Vec::new()),
            (
                mount(&canonical.join("child"), "/dev/sdb1", "ext4", "rw"),
                Vec::new(),
            ),
            (mount(&canonical, "/dev/sdb1", "ext4", "ro"), Vec::new()),
            (serde_json::to_vec(&bind).unwrap(), Vec::new()),
            (serde_json::to_vec(&nested).unwrap(), Vec::new()),
            (
                mount(&canonical, "/dev/sdb1", "ext4", "rw"),
                b"\"relative-device\"".to_vec(),
            ),
            (
                mount(&canonical, "/dev/sdb1", "ext4", "rw"),
                b"not JSON".to_vec(),
            ),
            (
                mount(&canonical, "/dev/sdb1", "ext4", "rw"),
                vec![b' '; MAX_TOOL_OUTPUT_BYTES as usize + 1],
            ),
        ] {
            assert!(
                verify_with(directory.path(), &ext4_settings(), |probe, _| {
                    Ok(match probe {
                        Probe::Mount => observation.clone(),
                        Probe::DevicePath => device.clone(),
                        Probe::Guid => panic!("ext4 does not query ZFS"),
                    })
                })
                .is_err()
            );
        }
        assert!(
            verify_with(directory.path(), &ext4_settings(), |probe, dir| {
                match probe {
                    Probe::Mount => Ok(mount(dir, "/dev/sdb1", "ext4", "rw")),
                    Probe::DevicePath => Err(storage_error("configured UUID is absent")),
                    Probe::Guid => panic!("ext4 does not query ZFS"),
                }
            })
            .is_err()
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn ext4_uuid_syntax_is_canonical_nonzero_and_rejected_before_probes() {
        let directory = tempfile::tempdir().unwrap();
        for uuid in [
            "",
            "00000000-0000-0000-0000-000000000000",
            "12345678-1234-1234-ABCD-123456789abc",
            "12345678-1234-1234-abcd-123456789abg",
            "1234567812341234abcd123456789abc",
            "../sdb1",
            "12345678-1234-1234-abcd-123456789abc\n",
        ] {
            let storage = StorageConfig::Ext4 { uuid: uuid.into() };
            assert!(
                verify_with(directory.path(), &storage, |_, _| {
                    panic!("invalid UUID must fail before probing")
                })
                .is_err(),
                "accepted {uuid:?}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn ext4_uuid_links_must_exist_and_target_block_devices() {
        let directory = tempfile::tempdir().unwrap();
        let device = directory.path().join("not-a-device");
        fs::write(&device, "fixture").unwrap();
        let link = directory.path().join("uuid");
        std::os::unix::fs::symlink(&device, &link).unwrap();
        assert!(
            resolve_uuid_device(&link)
                .unwrap_err()
                .to_string()
                .contains("block device")
        );
        fs::remove_file(&device).unwrap();
        assert!(resolve_uuid_device(&link).is_err());
    }

    #[test]
    fn missing_directory_and_failed_probe_do_not_initialize_any_data() {
        let directory = tempfile::tempdir().unwrap();
        let missing = directory.path().join("missing");
        assert!(
            verify_with(&missing, &settings(), |_, _| panic!(
                "must not probe absent directory"
            ))
            .is_err()
        );
        assert!(!missing.exists());
        assert!(
            verify_with(directory.path(), &settings(), |_, _| Err(storage_error(
                "fixture command failed"
            )))
            .is_err()
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn redirected_directory_or_parent_symlink_fails_before_probing() {
        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().join("real");
        fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, directory.path().join("redirect")).unwrap();
        fs::create_dir(real.join("child")).unwrap();
        for path in [
            directory.path().join("redirect"),
            directory.path().join("redirect/child"),
        ] {
            assert!(
                verify_with(&path, &settings(), |_, _| panic!("must not probe symlink")).is_err()
            );
        }
        assert_eq!(fs::read_dir(real.join("child")).unwrap().count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn subprocess_output_and_duration_are_bounded_and_errors_do_not_echo_output() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut oversized = tokio::process::Command::new("/bin/cat");
            oversized.arg("/dev/zero");
            let error = run_bounded_command(oversized, std::time::Duration::from_secs(2))
                .await
                .unwrap_err();
            assert!(error.to_string().contains("response bound"));
            let mut slow = tokio::process::Command::new("/bin/sleep");
            slow.arg("30");
            let started = std::time::Instant::now();
            let error = run_bounded_command(slow, std::time::Duration::from_millis(50))
                .await
                .unwrap_err();
            assert!(error.to_string().contains("timed out"));
            assert!(started.elapsed() < std::time::Duration::from_secs(2));
            let mut failed = tokio::process::Command::new("/bin/false");
            failed.arg("secret-value");
            let error = run_bounded_command(failed, std::time::Duration::from_secs(2))
                .await
                .unwrap_err();
            assert!(!error.to_string().contains("secret-value"));
        });
    }
}
