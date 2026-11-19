//! UnixFS CID helpers for Riadchain FILE payload validation.
//!
//! Riadchain's consensus-critical UnixFS profile uses:
//! CIDv1, sha2-256 multihash, raw leaves, fixed 1 MiB chunks, balanced
//! roots with the importer's default 174-child fanout.

use crate::error::{NodeError, Result};
use crate::wire::{put_bytes, put_raw_varint, put_uint64};
use sha2::{Digest, Sha256};
use std::io::Read;
#[cfg(not(target_arch = "wasm32"))]
use std::io::Write;
use std::path::Path;

/// Fixed file chunk size used by the Riadchain UnixFS profile.
pub const FILE_CHUNK_SIZE: usize = 1024 * 1024;

const CODEC_RAW: u64 = 0x55;
const CODEC_DAG_PB: u64 = 0x70;
const MULTIHASH_SHA2_256: u64 = 0x12;
const SHA2_256_LEN: u64 = 32;
const MAX_CHILDREN_PER_NODE: usize = 174;

#[derive(Clone, Debug)]
struct LayoutNode {
    cid: Vec<u8>,
    file_size: u64,
    dag_size: u64,
    child_count: u64,
    kind: &'static str,
}

/// Canonical file description.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnixFsDescription {
    /// Root CID.
    pub cid: String,
    /// File byte size.
    pub size: u64,
    /// Number of UnixFS data blocks.
    pub blocks: u64,
    /// Exported UnixFS type.
    pub kind: &'static str,
}

/// Describe bytes without storing them.
pub fn describe_bytes(bytes: &[u8]) -> Result<UnixFsDescription> {
    describe_layout(bytes.chunks(FILE_CHUNK_SIZE).map(raw_layout_node).collect())
}

/// Describe a stream without retaining the complete file in memory.
pub fn describe_reader(mut reader: impl Read) -> Result<UnixFsDescription> {
    let mut chunk = vec![0u8; FILE_CHUNK_SIZE];
    let mut nodes = Vec::new();

    loop {
        let mut filled = 0usize;
        while filled < chunk.len() {
            let read = reader.read(&mut chunk[filled..])?;
            if read == 0 {
                break;
            }
            filled = filled.saturating_add(read);
        }
        if filled == 0 {
            break;
        }
        nodes.push(raw_layout_node(&chunk[..filled]));
        if filled < chunk.len() {
            break;
        }
    }

    describe_layout(nodes)
}

/// Describe a file from disk using bounded memory.
pub fn describe_file(path: impl AsRef<Path>) -> Result<UnixFsDescription> {
    describe_reader(std::fs::File::open(path)?)
}

/// Writer that computes the canonical UnixFS description while forwarding bytes.
///
/// This uses the same fixed-size raw leaves and balanced parent construction as
/// [`describe_reader`], but avoids rereading a completed upload spool solely to
/// calculate its CID.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct UnixFsWriter<W> {
    inner: W,
    chunk: Vec<u8>,
    nodes: Vec<LayoutNode>,
}

#[cfg(not(target_arch = "wasm32"))]
impl<W: Write> UnixFsWriter<W> {
    /// Wrap a content writer with incremental canonical UnixFS calculation.
    pub(crate) fn new(inner: W) -> Self {
        Self {
            inner,
            chunk: Vec::with_capacity(FILE_CHUNK_SIZE),
            nodes: Vec::new(),
        }
    }

    /// Finish the stream and return both the writer and canonical description.
    pub(crate) fn finish(mut self) -> Result<(W, UnixFsDescription)> {
        self.inner.flush()?;
        if !self.chunk.is_empty() {
            self.nodes.push(raw_layout_node(&self.chunk));
        }
        Ok((self.inner, describe_layout(self.nodes)?))
    }

    fn observe(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let available = FILE_CHUNK_SIZE.saturating_sub(self.chunk.len());
            let take = available.min(bytes.len());
            self.chunk.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.chunk.len() == FILE_CHUNK_SIZE {
                self.nodes.push(raw_layout_node(&self.chunk));
                self.chunk.clear();
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<W: Write> Write for UnixFsWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.inner.write(bytes)?;
        self.observe(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Validate the one canonical CID profile accepted by FILE transactions.
///
/// Riadchain FILE roots are CIDv1, lower-case unpadded base32, use either the
/// raw or dag-pb codec, and contain an exact 32-byte sha2-256 multihash.
pub fn validate_cid(cid: &str) -> Result<()> {
    if !riadchain_core::charlie::canonical_file_cid_valid(cid) {
        return Err(NodeError::invalid(
            "cid",
            "expected canonical CIDv1 base32 sha2-256 raw or dag-pb string",
        ));
    }
    Ok(())
}

fn raw_layout_node(bytes: &[u8]) -> LayoutNode {
    LayoutNode {
        cid: cid_bytes_v1(CODEC_RAW, bytes),
        file_size: bytes.len() as u64,
        dag_size: bytes.len() as u64,
        child_count: 1,
        kind: "raw",
    }
}

fn describe_layout(mut nodes: Vec<LayoutNode>) -> Result<UnixFsDescription> {
    if nodes.is_empty() {
        nodes.push(raw_layout_node(&[]));
    }
    while nodes.len() > 1 {
        nodes = nodes
            .chunks(MAX_CHILDREN_PER_NODE)
            .map(parent_layout_node)
            .collect::<Result<Vec<_>>>()?;
    }
    let root = nodes
        .pop()
        .ok_or_else(|| NodeError::Encoding("UnixFS layout produced no root".to_owned()))?;
    Ok(UnixFsDescription {
        cid: base32_lower(&root.cid),
        size: root.file_size,
        blocks: root.child_count,
        kind: root.kind,
    })
}

fn parent_layout_node(children: &[LayoutNode]) -> Result<LayoutNode> {
    let file_size = children.iter().try_fold(0_u64, |total, child| {
        total
            .checked_add(child.file_size)
            .ok_or_else(|| NodeError::Encoding("file size overflow".to_owned()))
    })?;
    let descendant_size = children.iter().try_fold(0_u64, |total, child| {
        total
            .checked_add(child.dag_size)
            .ok_or_else(|| NodeError::Encoding("UnixFS DAG size overflow".to_owned()))
    })?;
    let links = children
        .iter()
        .map(|child| child.cid.clone())
        .collect::<Vec<_>>();
    let file_sizes = children
        .iter()
        .map(|child| child.file_size)
        .collect::<Vec<_>>();
    let dag_sizes = children
        .iter()
        .map(|child| child.dag_size)
        .collect::<Vec<_>>();
    let data = unixfs_file_data(file_size, &file_sizes);
    let block = dag_pb_node(&data, &links, &dag_sizes)?;
    let dag_size = descendant_size
        .checked_add(block.len() as u64)
        .ok_or_else(|| NodeError::Encoding("UnixFS DAG size overflow".to_owned()))?;
    Ok(LayoutNode {
        cid: cid_bytes_v1(CODEC_DAG_PB, &block),
        file_size,
        dag_size,
        child_count: children.len() as u64,
        kind: "file",
    })
}

fn cid_bytes_v1(codec: u64, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 34);
    put_raw_varint(&mut out, 1);
    put_raw_varint(&mut out, codec);
    put_raw_varint(&mut out, MULTIHASH_SHA2_256);
    put_raw_varint(&mut out, SHA2_256_LEN);
    out.extend_from_slice(&Sha256::digest(content));
    out
}

fn unixfs_file_data(file_size: u64, block_sizes: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    put_uint64(&mut out, 1, 2);
    put_uint64(&mut out, 3, file_size);
    for size in block_sizes {
        put_uint64(&mut out, 4, *size);
    }
    out
}

fn dag_pb_node(data: &[u8], links: &[Vec<u8>], dag_sizes: &[u64]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for (cid, size) in links.iter().zip(dag_sizes.iter()) {
        put_bytes(&mut out, 2, &dag_pb_link(cid, *size));
    }
    put_bytes(&mut out, 1, data);
    Ok(out)
}

fn dag_pb_link(cid: &[u8], tsize: u64) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes(&mut out, 1, cid);
    put_bytes(&mut out, 2, b"");
    put_uint64(&mut out, 3, tsize);
    out
}

fn base32_lower(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::from("b");
    let mut buffer = 0u16;
    let mut bits = 0u8;
    for byte in bytes {
        buffer = (buffer << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            let shift = bits - 5;
            let index = ((buffer >> shift) & 0b11111) as usize;
            out.push(ALPHABET[index] as char);
            bits -= 5;
            buffer &= (1 << bits) - 1;
        }
    }
    if bits > 0 {
        let index = ((buffer << (5 - bits)) & 0b11111) as usize;
        out.push(ALPHABET[index] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{FILE_CHUNK_SIZE, UnixFsWriter, describe_bytes, describe_reader, validate_cid};
    use std::io::{Cursor, Read, Write};

    #[test]
    fn streaming_description_matches_byte_description_at_chunk_boundaries() {
        for size in [
            0,
            1,
            FILE_CHUNK_SIZE - 1,
            FILE_CHUNK_SIZE,
            FILE_CHUNK_SIZE + 1,
            FILE_CHUNK_SIZE * 2,
            FILE_CHUNK_SIZE * 2 + 17,
        ] {
            let bytes = (0..size)
                .map(|index| (index.wrapping_mul(31) & 0xff) as u8)
                .collect::<Vec<_>>();
            assert_eq!(
                describe_reader(Cursor::new(&bytes)).unwrap(),
                describe_bytes(&bytes).unwrap()
            );
        }
    }

    #[test]
    fn describing_writer_matches_canonical_layout_across_arbitrary_writes() {
        for size in [
            0,
            1,
            FILE_CHUNK_SIZE - 1,
            FILE_CHUNK_SIZE,
            FILE_CHUNK_SIZE + 1,
            FILE_CHUNK_SIZE * 2 + 17,
        ] {
            let bytes = (0..size)
                .map(|index| (index.wrapping_mul(37) & 0xff) as u8)
                .collect::<Vec<_>>();
            let mut writer = UnixFsWriter::new(Vec::new());
            for chunk in bytes.chunks(17_003) {
                writer.write_all(chunk).unwrap();
            }
            let (written, description) = writer.finish().unwrap();

            assert_eq!(written, bytes);
            assert_eq!(description, describe_bytes(&bytes).unwrap());
        }
    }

    #[test]
    fn balanced_layout_matches_canonical_importer_above_single_parent_fanout() {
        let size = FILE_CHUNK_SIZE * 175;
        let description = describe_reader(std::io::repeat(0).take(size as u64)).unwrap();
        let mut writer = UnixFsWriter::new(std::io::sink());
        std::io::copy(&mut std::io::repeat(0).take(size as u64), &mut writer).unwrap();
        let (_, streamed_description) = writer.finish().unwrap();

        assert_eq!(description.size, size as u64);
        assert_eq!(description.blocks, 2);
        assert_eq!(description.kind, "file");
        assert_eq!(
            description.cid,
            "bafybeiao7cvcysbrpzqeapfsl57objgfoug63mnx65ei62c3f2ozomrw6y"
        );
        assert_eq!(streamed_description, description);
    }

    #[test]
    fn cid_validation_accepts_only_the_canonical_unixfs_profile() {
        let raw = describe_bytes(b"canonical").unwrap().cid;
        let dag = describe_reader(std::io::repeat(0).take((FILE_CHUNK_SIZE + 1) as u64))
            .unwrap()
            .cid;
        assert!(validate_cid(&raw).is_ok());
        assert!(validate_cid(&dag).is_ok());

        for invalid in [
            "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvykv",
            "Bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
            "QmYwAPJzv5CZsnAzt8auVZRnGiQUc9bc2vD5R8K5qV6f4k",
            "baaaa",
        ] {
            assert!(validate_cid(invalid).is_err(), "accepted {invalid}");
        }
    }
}
