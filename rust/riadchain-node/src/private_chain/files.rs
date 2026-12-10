//! Consensus FILE reference lifecycle independent of archive storage.

use crate::protocol::HARD_MAX_FILE_BYTES;
use crate::unixfs::validate_cid;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::ops::Bound::{Excluded, Unbounded};

type Result<T> = std::result::Result<T, String>;

#[derive(Clone, Debug, Default)]
pub(super) struct FileLedger {
    uploads: BTreeMap<[u8; 32], UploadReference>,
    // Derived from the successful upload references. A zero count records a CID
    // that was retired, separately from a CID that has never been confirmed.
    retention: BTreeMap<String, Retention>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub(super) struct UploadReference {
    pub(super) owner: [u8; 32],
    pub(super) cid: String,
    pub(super) size: u64,
    pub(super) retired: bool,
}

#[derive(Clone, Copy, Debug)]
struct Retention {
    size: u64,
    active: u64,
}

impl FileLedger {
    /// Rebuild the derived CID retention counts from committed upload records.
    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn restore_reference(
        &mut self,
        id: [u8; 32],
        reference: UploadReference,
    ) -> Result<()> {
        validate_object(&reference.cid, reference.size)?;
        let retention = self
            .retention
            .entry(reference.cid.clone())
            .or_insert(Retention {
                active: 0,
                size: reference.size,
            });
        if !reference.retired {
            if retention.active > 0 && retention.size != reference.size {
                return Err("FILE size conflicts with an active upload".into());
            }
            retention.size = reference.size;
            retention.active = retention
                .active
                .checked_add(1)
                .ok_or("FILE reference count overflow")?;
        }
        if self.uploads.insert(id, reference).is_some() {
            return Err("repeated FILE upload reference in checkpoint".into());
        }
        Ok(())
    }

    pub(super) fn upload(
        &mut self,
        id: &[u8; 32],
        owner: &[u8; 32],
        cid: &str,
        size: u64,
    ) -> Result<()> {
        validate_object(cid, size)?;
        if self.uploads.contains_key(id) {
            return Err("FILE upload reference already exists".into());
        }
        let active = match self.retention.get(cid) {
            Some(retention) if retention.active > 0 => {
                if retention.size != size {
                    return Err("FILE size conflicts with an active upload".into());
                }
                retention
                    .active
                    .checked_add(1)
                    .ok_or("FILE reference count overflow")?
            }
            _ => 1,
        };

        self.uploads.insert(
            *id,
            UploadReference {
                owner: *owner,
                cid: cid.to_owned(),
                size,
                retired: false,
            },
        );
        self.retention
            .insert(cid.to_owned(), Retention { size, active });
        Ok(())
    }

    pub(super) fn retire(&mut self, id: &[u8; 32], owner: &[u8; 32]) -> Result<()> {
        self.check_retirement(id, owner)?;
        let reference = self.uploads.get_mut(id).ok_or("unknown FILE upload")?;
        let retention = self
            .retention
            .get_mut(&reference.cid)
            .ok_or("missing FILE retention entry")?;
        retention.active = retention
            .active
            .checked_sub(1)
            .ok_or("inconsistent FILE reference count")?;
        reference.retired = true;
        Ok(())
    }

    pub(super) fn check_retirement(&self, id: &[u8; 32], owner: &[u8; 32]) -> Result<()> {
        let reference = self.uploads.get(id).ok_or("unknown FILE upload")?;
        if &reference.owner != owner {
            return Err("only the FILE upload owner can retire it".into());
        }
        if reference.retired {
            return Err("FILE upload is already retired".into());
        }
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn active_size(&self, cid: &str) -> Option<u64> {
        self.retention
            .get(cid)
            .filter(|retention| retention.active > 0)
            .map(|retention| retention.size)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn active_cids(&self) -> impl Iterator<Item = (&str, u64)> + '_ {
        self.retention
            .iter()
            .filter(|(_, retention)| retention.active > 0)
            .map(|(cid, retention)| (cid.as_str(), retention.size))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn uploads_after(
        &self,
        after: Option<[u8; 32]>,
    ) -> impl Iterator<Item = (&[u8; 32], &UploadReference)> {
        self.uploads
            .range((after.map_or(Unbounded, Excluded), Unbounded))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn retired_cids(&self) -> impl Iterator<Item = &str> {
        self.retention
            .iter()
            .filter(|(_, entry)| entry.active == 0)
            .map(|(cid, _)| cid.as_str())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn is_retired(&self, cid: &str) -> bool {
        self.retention
            .get(cid)
            .is_some_and(|entry| entry.active == 0)
    }

    pub(super) fn records(&self) -> impl Iterator<Item = (Vec<u8>, Vec<u8>)> + '_ {
        self.uploads.iter().map(|(id, reference)| {
            let mut key = b"file/upload/".to_vec();
            key.extend_from_slice(id);
            let mut value = Vec::new();
            value.push(u8::from(reference.retired));
            value.extend_from_slice(&reference.size.to_be_bytes());
            value.extend_from_slice(&reference.owner);
            value.extend_from_slice(reference.cid.as_bytes());
            (key, value)
        })
    }
}

pub(super) fn validate_object(cid: &str, size: u64) -> Result<()> {
    validate_cid(cid).map_err(|error| error.to_string())?;
    if size > HARD_MAX_FILE_BYTES {
        return Err("FILE exceeds its hard byte limit".into());
    }
    Ok(())
}
