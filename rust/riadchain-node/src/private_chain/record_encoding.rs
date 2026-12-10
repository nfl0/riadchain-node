//! Canonical, resource-bounded encoding of signed chain records.

use super::{NodeError, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::io::{self, Write};

const MAX_DEPTH: usize = 128;

pub(super) fn encode_record(value: &impl Serialize, limit: usize) -> Result<Vec<u8>> {
    let mut writer = BoundedBuffer {
        bytes: Vec::new(),
        limit,
    };
    ciborium::into_writer(value, &mut writer).map_err(|error| match error {
        ciborium::ser::Error::Io(error) if error.kind() == io::ErrorKind::OutOfMemory => {
            NodeError::ResourceExhausted(error.to_string())
        }
        error => NodeError::Encoding(error.to_string()),
    })?;
    Ok(writer.bytes)
}

pub(super) fn decode_record<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    limit: usize,
) -> Result<T> {
    if bytes.is_empty() || bytes.len() > limit {
        return Err(NodeError::Encoding(
            "signed record is outside its byte limit".into(),
        ));
    }
    #[cfg(not(target_arch = "wasm32"))]
    crate::memory::check_buffer_headroom(bytes.len())?;
    let mut input = bytes;
    let record = ciborium::de::from_reader_with_recursion_limit(&mut input, MAX_DEPTH)
        .map_err(|error| NodeError::Encoding(error.to_string()))?;
    if !input.is_empty() || encode_record(&record, limit)? != bytes {
        return Err(NodeError::Encoding(
            "noncanonical signed record encoding".into(),
        ));
    }
    Ok(record)
}

struct BoundedBuffer {
    bytes: Vec<u8>,
    limit: usize,
}

impl Write for BoundedBuffer {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.len() > self.limit - self.bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "signed record exceeds byte limit",
            ));
        }
        let required = self.bytes.len() + input.len();
        if required > self.bytes.capacity() {
            let capacity = required
                .max(self.bytes.capacity().saturating_mul(2))
                .min(self.limit);
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::OutOfMemory,
                        "unable to reserve signed record buffer",
                    )
                })?;
        }
        self.bytes.extend_from_slice(input);
        Ok(input.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
