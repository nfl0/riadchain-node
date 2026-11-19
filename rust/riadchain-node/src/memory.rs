//! Preventive native memory-headroom checks, separate from consensus limits.
//!
//! Linux checks host available RAM and exposed cgroup-v2 ancestors. A reserve
//! gives the runtime room to drain; it cannot prevent every allocation/OOM race.

use crate::{NodeError, Result};

pub(crate) const MEMORY_RESERVE_BYTES: u64 = 128 * 1024 * 1024;

/// Refuse new work when Linux RAM headroom reaches the shutdown reserve.
/// Other native platforms currently have no equivalent guard.
pub(crate) fn check_headroom() -> Result<()> {
    check_buffer_headroom(0)
}

/// Preflight a known-size temporary buffer without consuming the drain reserve.
/// This probes available memory; it does not reserve physical pages or guarantee
/// that another process cannot consume headroom before allocation completes.
pub(crate) fn check_buffer_headroom(bytes: usize) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        linux::check_for_buffer(std::path::Path::new("/proc"), bytes as u64)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = bytes;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::fs;
    use std::io::{self, Read};
    use std::path::{Component, Path, PathBuf};

    const MAX_COUNTER_BYTES: u64 = 64 * 1024;
    const MAX_MOUNTINFO_BYTES: u64 = 1024 * 1024;
    const MAX_ANCESTORS: usize = 128;

    fn probe_error(source: &str, reason: impl std::fmt::Display) -> NodeError {
        NodeError::Io(io::Error::other(format!(
            "memory headroom probe failed ({source}): {reason}"
        )))
    }

    fn read_optional(path: &Path, limit: u64) -> Result<Option<String>> {
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(probe_error(&path.display().to_string(), error)),
        };
        let mut value = String::new();
        file.take(limit + 1)
            .read_to_string(&mut value)
            .map_err(|error| probe_error(&path.display().to_string(), error))?;
        if value.len() as u64 > limit {
            return Err(probe_error(
                &path.display().to_string(),
                "counter exceeds read bound",
            ));
        }
        Ok(Some(value))
    }

    fn read_required(path: &Path, limit: u64) -> Result<String> {
        read_optional(path, limit)?
            .ok_or_else(|| probe_error(&path.display().to_string(), "required counter is missing"))
    }

    fn integer(value: &str, source: &str) -> Result<u64> {
        let value = value.trim();
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(probe_error(source, "invalid unsigned counter"));
        }
        value
            .parse()
            .map_err(|_| probe_error(source, "counter overflow"))
    }

    fn available_ram(meminfo: &str) -> Result<u64> {
        let mut matches = meminfo
            .lines()
            .filter_map(|line| line.strip_prefix("MemAvailable:"));
        let value = matches
            .next()
            .ok_or_else(|| probe_error("MemAvailable", "required counter is missing"))?;
        if matches.next().is_some() {
            return Err(probe_error("MemAvailable", "duplicate counter"));
        }
        let mut fields = value.split_whitespace();
        let kibibytes = integer(fields.next().unwrap_or(""), "MemAvailable")?;
        if fields.next() != Some("kB") || fields.next().is_some() {
            return Err(probe_error("MemAvailable", "invalid counter unit"));
        }
        kibibytes
            .checked_mul(1024)
            .ok_or_else(|| probe_error("MemAvailable", "counter overflow"))
    }

    fn stat_counter(stat: &str, name: &str) -> Result<u64> {
        let mut value = None;
        for line in stat.lines() {
            let mut fields = line.split_whitespace();
            if fields.next() != Some(name) {
                continue;
            }
            let counter = integer(fields.next().unwrap_or(""), name)?;
            if fields.next().is_some() || value.replace(counter).is_some() {
                return Err(probe_error(name, "malformed or duplicate counter"));
            }
        }
        value.ok_or_else(|| probe_error(name, "required counter is missing"))
    }

    fn cgroup_available(limit: u64, current: u64, stat: &str) -> Result<u64> {
        // Dirty/writeback pages cannot be assumed immediately reclaimable.
        let reclaimable = stat_counter(stat, "inactive_file")?
            .saturating_sub(stat_counter(stat, "file_dirty")?)
            .saturating_sub(stat_counter(stat, "file_writeback")?)
            .min(current);
        Ok(limit.saturating_sub(current.saturating_sub(reclaimable)))
    }

    fn unescape_mount_path(value: &str) -> Result<PathBuf> {
        let mut decoded = Vec::with_capacity(value.len());
        let mut bytes = value.bytes();
        while let Some(byte) = bytes.next() {
            if byte != b'\\' {
                decoded.push(byte);
                continue;
            }
            let escaped = match (bytes.next(), bytes.next(), bytes.next()) {
                (Some(b'0'), Some(b'4'), Some(b'0')) => b' ',
                (Some(b'0'), Some(b'1'), Some(b'1')) => b'\t',
                (Some(b'0'), Some(b'1'), Some(b'2')) => b'\n',
                (Some(b'1'), Some(b'3'), Some(b'4')) => b'\\',
                _ => return Err(probe_error("cgroup mountinfo", "invalid path escape")),
            };
            decoded.push(escaped);
        }
        use std::os::unix::ffi::OsStringExt;
        let path = PathBuf::from(std::ffi::OsString::from_vec(decoded));
        if !path.is_absolute()
            || path
                .components()
                .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
        {
            return Err(probe_error(
                "cgroup mountinfo",
                "mount root is outside the visible namespace or has an invalid path",
            ));
        }
        Ok(path)
    }

    fn cgroup_mount(mountinfo: &str, membership: &Path) -> Result<(PathBuf, PathBuf)> {
        let mut selected = None;
        let mut selected_depth = 0;
        let mut unresolved_mount = None;
        for line in mountinfo.lines() {
            let Some((mount, filesystem)) = line.split_once(" - ") else {
                continue;
            };
            if filesystem.split_whitespace().next() != Some("cgroup2") {
                continue;
            }
            let mut fields = mount.split_whitespace().skip(3);
            let root = match unescape_mount_path(
                fields
                    .next()
                    .ok_or_else(|| probe_error("cgroup mountinfo", "missing mount root"))?,
            ) {
                Ok(root) => root,
                Err(error) => {
                    // A pre-namespace mount may show /.. while another mount
                    // exposes the same hierarchy from the current namespace.
                    unresolved_mount = Some(error);
                    continue;
                }
            };
            let mountpoint = unescape_mount_path(
                fields
                    .next()
                    .ok_or_else(|| probe_error("cgroup mountinfo", "missing mountpoint"))?,
            )?;
            if let Ok(relative) = membership.strip_prefix(&root) {
                let depth = root.components().count();
                if selected.is_none() || depth < selected_depth {
                    selected_depth = depth;
                    selected = Some((mountpoint.join(relative), mountpoint));
                }
            }
        }
        selected.ok_or_else(|| unresolved_mount.unwrap_or_else(|| probe_error("cgroup mountinfo", "no accessible cgroup-v2 mount matches process membership; use a unified hierarchy mounted in this namespace")))
    }

    #[cfg(test)]
    fn check(proc_dir: &Path) -> Result<()> {
        check_for_buffer(proc_dir, 0)
    }

    pub(super) fn check_for_buffer(proc_dir: &Path, buffer_bytes: u64) -> Result<()> {
        let mut available = available_ram(&read_required(
            &proc_dir.join("meminfo"),
            MAX_COUNTER_BYTES,
        )?)?;
        let mut source = "host MemAvailable".to_owned();
        let membership = read_required(&proc_dir.join("self/cgroup"), MAX_COUNTER_BYTES)?;
        if membership.lines().any(|line| {
            line.split(':')
                .nth(1)
                .is_some_and(|controllers| controllers.split(',').any(|name| name == "memory"))
        }) {
            return Err(probe_error(
                "cgroup membership",
                "Linux memory guard requires the memory controller on cgroup v2",
            ));
        }
        let mut unified = membership
            .lines()
            .filter_map(|line| line.strip_prefix("0::"));
        if let Some(path) = unified.next() {
            if unified.next().is_some() {
                return Err(probe_error(
                    "cgroup membership",
                    "duplicate unified hierarchy",
                ));
            }
            let path = Path::new(path);
            if !path.is_absolute()
                || path
                    .components()
                    .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
            {
                return Err(probe_error("cgroup membership", "invalid path"));
            }
            let mountinfo = read_required(&proc_dir.join("self/mountinfo"), MAX_MOUNTINFO_BYTES)?;
            let (mut directory, mountpoint) = cgroup_mount(&mountinfo, path)?;
            if !fs::metadata(&directory)
                .map_err(|error| probe_error("cgroup membership", error))?
                .is_dir()
            {
                return Err(probe_error("cgroup membership", "directory is missing"));
            }
            let mut reached_root = false;
            for _ in 0..MAX_ANCESTORS {
                if let Some(limit) =
                    read_optional(&directory.join("memory.max"), MAX_COUNTER_BYTES)?
                {
                    if limit.trim() != "max" {
                        let limit = integer(&limit, "memory.max")?;
                        let current = integer(
                            &read_required(&directory.join("memory.current"), MAX_COUNTER_BYTES)?,
                            "memory.current",
                        )?;
                        let stat =
                            read_required(&directory.join("memory.stat"), MAX_COUNTER_BYTES)?;
                        let headroom = cgroup_available(limit, current, &stat)?;
                        if headroom < available {
                            available = headroom;
                            source = format!("cgroup {} memory.max", directory.display());
                        }
                    }
                } else if directory
                    .join("memory.current")
                    .try_exists()
                    .map_err(|error| probe_error("memory.current", error))?
                {
                    return Err(probe_error("memory.max", "required counter is missing"));
                }
                if directory == mountpoint {
                    reached_root = true;
                    break;
                }
                if !directory.pop() || !directory.starts_with(&mountpoint) {
                    return Err(probe_error("cgroup hierarchy", "path escaped mountpoint"));
                }
            }
            if !reached_root {
                return Err(probe_error(
                    "cgroup hierarchy",
                    "ancestor depth exceeds safety bound",
                ));
            }
        } else if !membership.trim().is_empty() {
            return Err(probe_error(
                "cgroup membership",
                "Linux memory guard requires a cgroup-v2 unified hierarchy",
            ));
        }
        if available <= MEMORY_RESERVE_BYTES {
            return Err(NodeError::ResourceExhausted(format!(
                "available RAM {available} bytes is at or below the {MEMORY_RESERVE_BYTES} byte shutdown reserve ({source}); free RAM or increase the machine/service memory allocation before restarting"
            )));
        }
        if buffer_bytes >= available - MEMORY_RESERVE_BYTES {
            return Err(NodeError::ResourceExhausted(format!(
                "temporary buffer needs {buffer_bytes} bytes but available RAM is {available} bytes ({source}); the {MEMORY_RESERVE_BYTES} byte drain reserve must remain available; use a streaming operation or increase available RAM"
            )));
        }
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const MIB: u64 = 1024 * 1024;

        struct Fixture {
            _directory: tempfile::TempDir,
            proc_dir: PathBuf,
            cgroup: PathBuf,
        }

        impl Fixture {
            fn new(root: &str, membership: &str) -> Self {
                let directory = tempfile::tempdir().unwrap();
                let proc_dir = directory.path().join("proc");
                let cgroup = directory.path().join("cgroup mount");
                fs::create_dir_all(proc_dir.join("self")).unwrap();
                fs::create_dir(&cgroup).unwrap();
                fs::write(
                    proc_dir.join("meminfo"),
                    "MemTotal: 1048576 kB\nMemAvailable: 524288 kB\nSwapFree: 99999999 kB\n",
                )
                .unwrap();
                fs::write(proc_dir.join("self/cgroup"), format!("0::{membership}\n")).unwrap();
                let mountpoint = cgroup.display().to_string().replace(' ', "\\040");
                fs::write(
                    proc_dir.join("self/mountinfo"),
                    format!("10 9 0:30 {root} {mountpoint} rw - cgroup2 cgroup rw\n"),
                )
                .unwrap();
                Self {
                    _directory: directory,
                    proc_dir,
                    cgroup,
                }
            }

            fn limit(
                &self,
                relative: &str,
                limit: &str,
                current: u64,
                inactive: u64,
                dirty: u64,
                writeback: u64,
            ) {
                let path = self.cgroup.join(relative);
                fs::create_dir_all(&path).unwrap();
                fs::write(path.join("memory.max"), limit).unwrap();
                fs::write(path.join("memory.current"), current.to_string()).unwrap();
                fs::write(
                    path.join("memory.stat"),
                    format!(
                        "file_writeback {writeback}\nfile_dirty {dirty}\ninactive_file {inactive}\n"
                    ),
                )
                .unwrap();
            }
        }

        #[test]
        fn host_reserve_ignores_swap_and_reports_operator_action() {
            let fixture = Fixture::new("/", "/");
            fs::write(
                fixture.proc_dir.join("meminfo"),
                "MemAvailable: 131072 kB\nSwapFree: 99999999 kB\n",
            )
            .unwrap();
            let error = check(&fixture.proc_dir).unwrap_err();
            assert!(matches!(error, NodeError::ResourceExhausted(_)));
            let message = error.to_string();
            assert!(message.contains("134217728"));
            assert!(message.contains("host MemAvailable"));
            assert!(message.contains("increase the machine/service memory allocation"));
        }

        #[test]
        fn temporary_buffer_preserves_reserve_without_refusing_smaller_work() {
            let fixture = Fixture::new("/", "/slice/node");
            fixture.limit("slice/node", &(512 * MIB).to_string(), 200 * MIB, 0, 0, 0);
            check(&fixture.proc_dir).unwrap();
            check_for_buffer(&fixture.proc_dir, 183 * MIB).unwrap();
            let error = check_for_buffer(&fixture.proc_dir, 184 * MIB).unwrap_err();
            assert!(matches!(error, NodeError::ResourceExhausted(_)));
            assert!(error.to_string().contains("temporary buffer needs"));
            assert!(error.to_string().contains("use a streaming operation"));
            check(&fixture.proc_dir).unwrap();
        }

        #[test]
        fn ancestor_limit_applies_beneath_an_unlimited_leaf() {
            let fixture = Fixture::new("/", "/slice/node");
            fixture.limit("slice/node", "max", 100 * MIB, 0, 0, 0);
            fixture.limit("slice", &(512 * MIB).to_string(), 400 * MIB, 0, 0, 0);
            let error = check(&fixture.proc_dir).unwrap_err();
            assert!(matches!(error, NodeError::ResourceExhausted(_)));
            assert!(error.to_string().contains("slice memory.max"));
        }

        #[test]
        fn clean_file_cache_is_reclaimable_but_dirty_cache_is_not() {
            let fixture = Fixture::new("/", "/node");
            fixture.limit("node", &(512 * MIB).to_string(), 500 * MIB, 256 * MIB, 0, 0);
            assert!(check(&fixture.proc_dir).is_ok());
            fixture.limit(
                "node",
                &(512 * MIB).to_string(),
                500 * MIB,
                256 * MIB,
                200 * MIB,
                56 * MIB,
            );
            assert!(matches!(
                check(&fixture.proc_dir),
                Err(NodeError::ResourceExhausted(_))
            ));
            assert_eq!(
                cgroup_available(
                    512 * MIB,
                    600 * MIB,
                    "inactive_file 200000000\nfile_dirty 0\nfile_writeback 0\n"
                )
                .unwrap(),
                (512 * MIB).saturating_sub(600 * MIB - 200000000)
            );
        }

        #[test]
        fn mount_root_and_namespace_root_resolve_without_host_path_assumptions() {
            let fixture = Fixture::new("/slice", "/slice/node");
            fixture.limit("node", &(256 * MIB).to_string(), 200 * MIB, 0, 0, 0);
            assert!(matches!(
                check(&fixture.proc_dir),
                Err(NodeError::ResourceExhausted(_))
            ));
            let fixture = Fixture::new("/", "/");
            fixture.limit("", &(256 * MIB).to_string(), 200 * MIB, 0, 0, 0);
            assert!(matches!(
                check(&fixture.proc_dir),
                Err(NodeError::ResourceExhausted(_))
            ));
        }

        #[test]
        fn malformed_or_missing_counters_cannot_silently_disable_protection() {
            let fixture = Fixture::new("/", "/node");
            fixture.limit("node", "invalid", 0, 0, 0, 0);
            assert!(matches!(check(&fixture.proc_dir), Err(NodeError::Io(_))));
            fixture.limit("node", &(256 * MIB).to_string(), 0, 0, 0, 0);
            fs::write(fixture.cgroup.join("node/memory.stat"), "inactive_file 0\n").unwrap();
            assert!(matches!(check(&fixture.proc_dir), Err(NodeError::Io(_))));
            fixture.limit("node", &(256 * MIB).to_string(), 0, 0, 0, 0);
            fs::remove_file(fixture.cgroup.join("node/memory.current")).unwrap();
            assert!(matches!(check(&fixture.proc_dir), Err(NodeError::Io(_))));
            fs::write(fixture.proc_dir.join("meminfo"), "MemFree: 999999 kB\n").unwrap();
            assert!(matches!(check(&fixture.proc_dir), Err(NodeError::Io(_))));
        }

        #[test]
        fn namespace_mismatch_and_oversized_proc_inputs_are_explicit_errors() {
            let fixture = Fixture::new("/..", "/");
            assert!(matches!(check(&fixture.proc_dir), Err(NodeError::Io(_))));
            fixture.limit("", &(256 * MIB).to_string(), 200 * MIB, 0, 0, 0);
            let mountpoint = fixture.cgroup.display().to_string().replace(' ', "\\040");
            let mountinfo = fixture.proc_dir.join("self/mountinfo");
            let existing = fs::read_to_string(&mountinfo).unwrap();
            fs::write(
                mountinfo,
                format!("{existing}11 9 0:30 / {mountpoint} rw - cgroup2 cgroup rw\n"),
            )
            .unwrap();
            assert!(matches!(
                check(&fixture.proc_dir),
                Err(NodeError::ResourceExhausted(_))
            ));
            let fixture = Fixture::new("/", "/");
            fs::write(
                fixture.proc_dir.join("self/cgroup"),
                "0::/\n5:memory:/node\n",
            )
            .unwrap();
            assert!(matches!(check(&fixture.proc_dir), Err(NodeError::Io(_))));
            let fixture = Fixture::new("/", "/");
            fs::write(
                fixture.proc_dir.join("meminfo"),
                vec![b' '; MAX_COUNTER_BYTES as usize + 1],
            )
            .unwrap();
            assert!(matches!(check(&fixture.proc_dir), Err(NodeError::Io(_))));
        }
    }
}
