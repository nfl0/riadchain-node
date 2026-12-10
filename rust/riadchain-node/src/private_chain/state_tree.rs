//! In-memory authenticated state for the private network.
//!
//! Keys follow the bits of their SHA-384 path, most significant bit first.
//! Branches commit the first bit at which their children diverge. This skips
//! unary paths, so the tree has at most one branch per additional record.
//! Clones share their nodes and updates copy only the affected path.

use std::sync::Arc;

use sha2::{Digest as _, Sha384};

/// SHA-384 state-tree digest.
pub type Digest = [u8; 48];

const PATH_DOMAIN: &[u8] = b"riadchain/pq-state/v1/path\0";
const LEAF_DOMAIN: &[u8] = b"riadchain/pq-state/v1/leaf\0";
const BRANCH_DOMAIN: &[u8] = b"riadchain/pq-state/v1/branch\0";
const EMPTY_DOMAIN: &[u8] = b"riadchain/pq-state/v1/empty\0";

#[derive(Debug, Eq, PartialEq, thiserror::Error)]
/// A state set that cannot be committed unambiguously.
pub enum StateTreeError {
    /// A complete rebuild contains a repeated namespace and key.
    #[cfg(any(not(target_arch = "wasm32"), test))]
    #[error("duplicate state record")]
    DuplicateRecord,
    /// Two different namespace/key pairs have the same SHA-384 path.
    #[error("distinct state keys share a hashed path")]
    PathCollision,
}

#[derive(Clone, Default)]
/// A snapshot of the compressed sparse Merkle tree.
pub struct StateTree {
    root: Option<Arc<Node>>,
}

struct Node {
    // A representative descendant path. It lets updates compare the skipped
    // prefix before following a branch, without walking down to a leaf.
    path: Digest,
    digest: Digest,
    kind: NodeKind,
}

enum NodeKind {
    Leaf { namespace: Vec<u8>, key: Vec<u8> },
    Branch { bit: u16, children: [Arc<Node>; 2] },
}

impl StateTree {
    /// Create an empty tree.
    pub fn new() -> Self {
        Self::default()
    }

    /// Return the current commitment.
    pub fn root(&self) -> Digest {
        self.root
            .as_ref()
            .map_or_else(empty_root, |root| root.digest)
    }

    /// Set a canonically encoded value, or remove it with `None`.
    /// An empty byte string is a value. Removing an absent key is a no-op.
    pub fn update(
        &mut self,
        namespace: &[u8],
        key: &[u8],
        value: Option<&[u8]>,
    ) -> Result<(), StateTreeError> {
        let path = record_path(namespace, key);
        self.root = match (&self.root, value) {
            (None, None) => None,
            (None, Some(value)) => Some(Node::leaf(path, namespace, key, value)),
            (Some(root), Some(value)) => {
                let leaf = Node::leaf(path, namespace, key, value);
                Some(Node::insert(root, leaf)?)
            }
            (Some(root), None) => Node::remove(root, &path, namespace, key)?,
        };
        Ok(())
    }
}

impl Node {
    fn leaf(path: Digest, namespace: &[u8], key: &[u8], value: &[u8]) -> Arc<Self> {
        Arc::new(Self {
            path,
            digest: leaf_digest(&path, value),
            kind: NodeKind::Leaf {
                namespace: namespace.to_vec(),
                key: key.to_vec(),
            },
        })
    }

    fn branch(bit: u16, children: [Arc<Self>; 2]) -> Arc<Self> {
        Arc::new(Self {
            path: children[0].path,
            digest: branch_digest(bit, &children[0].digest, &children[1].digest),
            kind: NodeKind::Branch { bit, children },
        })
    }

    fn split(bit: u16, old: &Arc<Self>, leaf: Arc<Self>) -> Arc<Self> {
        let children = if bit_at(&leaf.path, bit) == 0 {
            [leaf, Arc::clone(old)]
        } else {
            [Arc::clone(old), leaf]
        };
        Self::branch(bit, children)
    }

    fn insert(node: &Arc<Self>, leaf: Arc<Self>) -> Result<Arc<Self>, StateTreeError> {
        let difference = first_difference(&node.path, &leaf.path);
        match &node.kind {
            NodeKind::Leaf { namespace, key } => {
                if let Some(bit) = difference {
                    return Ok(Self::split(bit, node, leaf));
                }
                match &leaf.kind {
                    NodeKind::Leaf {
                        namespace: new_namespace,
                        key: new_key,
                    } if namespace == new_namespace && key == new_key => Ok(leaf),
                    _ => Err(StateTreeError::PathCollision),
                }
            }
            NodeKind::Branch { bit, children } => {
                if let Some(difference) = difference.filter(|difference| difference < bit) {
                    return Ok(Self::split(difference, node, leaf));
                }
                let side = bit_at(&leaf.path, *bit);
                let mut updated = children.clone();
                updated[side] = Self::insert(&children[side], leaf)?;
                Ok(Self::branch(*bit, updated))
            }
        }
    }

    fn remove(
        node: &Arc<Self>,
        path: &Digest,
        namespace: &[u8],
        key: &[u8],
    ) -> Result<Option<Arc<Self>>, StateTreeError> {
        let difference = first_difference(&node.path, path);
        match &node.kind {
            NodeKind::Leaf {
                namespace: old_namespace,
                key: old_key,
            } => {
                if difference.is_some() {
                    return Ok(Some(Arc::clone(node)));
                }
                if old_namespace.as_slice() == namespace && old_key.as_slice() == key {
                    return Ok(None);
                }
                Err(StateTreeError::PathCollision)
            }
            NodeKind::Branch { bit, children } => {
                if difference.is_some_and(|difference| difference < *bit) {
                    return Ok(Some(Arc::clone(node)));
                }
                let side = bit_at(path, *bit);
                let Some(child) = Self::remove(&children[side], path, namespace, key)? else {
                    return Ok(Some(Arc::clone(&children[1 - side])));
                };
                if Arc::ptr_eq(&child, &children[side]) {
                    return Ok(Some(Arc::clone(node)));
                }
                let mut updated = children.clone();
                updated[side] = child;
                Ok(Some(Self::branch(*bit, updated)))
            }
        }
    }
}

/// Recompute the root from a complete set of canonical records in any order.
/// This bulk implementation does not use the incremental tree's update path.
#[cfg(any(not(target_arch = "wasm32"), test))]
pub fn rebuild_root<'a>(
    records: impl IntoIterator<Item = (&'a [u8], &'a [u8], &'a [u8])>,
) -> Result<Digest, StateTreeError> {
    let mut leaves: Vec<_> = records
        .into_iter()
        .map(|(namespace, key, value)| {
            let path = record_path(namespace, key);
            (path, leaf_digest(&path, value), namespace, key)
        })
        .collect();
    leaves.sort_unstable_by_key(|leaf| leaf.0);
    for pair in leaves.windows(2) {
        if pair[0].0 == pair[1].0 {
            return Err(if pair[0].2 == pair[1].2 && pair[0].3 == pair[1].3 {
                StateTreeError::DuplicateRecord
            } else {
                StateTreeError::PathCollision
            });
        }
    }
    Ok(rebuild_sorted(&leaves))
}

#[cfg(any(not(target_arch = "wasm32"), test))]
fn rebuild_sorted(leaves: &[(Digest, Digest, &[u8], &[u8])]) -> Digest {
    match leaves {
        [] => empty_root(),
        [(_, digest, _, _)] => *digest,
        [first, .., last] => {
            let bit = first_difference(&first.0, &last.0).expect("unique sorted paths");
            let split = leaves.partition_point(|leaf| bit_at(&leaf.0, bit) == 0);
            let left = rebuild_sorted(&leaves[..split]);
            let right = rebuild_sorted(&leaves[split..]);
            branch_digest(bit, &left, &right)
        }
    }
}

fn record_path(namespace: &[u8], key: &[u8]) -> Digest {
    let mut hasher = Sha384::new();
    hasher.update(PATH_DOMAIN);
    update_bytes(&mut hasher, namespace);
    update_bytes(&mut hasher, key);
    hasher.finalize().into()
}

fn leaf_digest(path: &Digest, value: &[u8]) -> Digest {
    let mut hasher = Sha384::new();
    hasher.update(LEAF_DOMAIN);
    hasher.update(path);
    update_bytes(&mut hasher, value);
    hasher.finalize().into()
}

fn branch_digest(bit: u16, left: &Digest, right: &Digest) -> Digest {
    let mut hasher = Sha384::new();
    hasher.update(BRANCH_DOMAIN);
    hasher.update(bit.to_be_bytes());
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn empty_root() -> Digest {
    Sha384::digest(EMPTY_DOMAIN).into()
}

fn update_bytes(hasher: &mut Sha384, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_be_bytes());
    hasher.update(bytes);
}

fn first_difference(left: &Digest, right: &Digest) -> Option<u16> {
    left.iter()
        .zip(right)
        .enumerate()
        .find_map(|(byte, (left, right))| {
            let difference = left ^ right;
            (difference != 0).then(|| byte as u16 * 8 + difference.leading_zeros() as u16)
        })
}

fn bit_at(path: &Digest, bit: u16) -> usize {
    ((path[usize::from(bit / 8)] >> (7 - bit % 8)) & 1).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_root_matches_independent_rebuild_after_each_update() {
        let keys: Vec<_> = (0u32..64).map(u32::to_be_bytes).collect();
        let mut records = std::collections::BTreeMap::new();
        let mut tree = StateTree::new();
        let expected_root = |records: &std::collections::BTreeMap<[u8; 4], [u8; 4]>| {
            rebuild_root(
                records
                    .iter()
                    .map(|(key, value)| (b"utxo".as_slice(), key.as_slice(), value.as_slice())),
            )
            .unwrap()
        };

        for index in (0..64).map(|index| (index * 13) % 64) {
            let key = keys[index];
            records.insert(key, key);
            tree.update(b"utxo", &key, Some(&key)).unwrap();
            assert_eq!(tree.root(), expected_root(&records));
        }

        let snapshot = tree.clone();
        let snapshot_root = expected_root(&records);
        for key in &keys {
            let replacement = *b"next";
            records.insert(*key, replacement);
            tree.update(b"utxo", key, Some(&replacement)).unwrap();
            assert_eq!(tree.root(), expected_root(&records));
        }

        for key in keys.iter().rev() {
            records.remove(key);
            tree.update(b"utxo", key, None).unwrap();
            assert_eq!(tree.root(), expected_root(&records));
        }

        assert_eq!(snapshot.root(), snapshot_root);
        assert_eq!(tree.root(), StateTree::new().root());
    }

    #[test]
    fn encodings_bind_record_boundaries_and_empty_values() {
        let mut tree = StateTree::new();
        tree.update(b"ab", b"c", Some(b"")).unwrap();
        let first = tree.root();
        tree.update(b"a", b"bc", None).unwrap();
        assert_eq!(tree.root(), first);
        tree.update(b"a", b"bc", Some(b"")).unwrap();
        assert_ne!(tree.root(), first);
        let mut reverse = StateTree::new();
        reverse.update(b"a", b"bc", Some(b"")).unwrap();
        reverse.update(b"ab", b"c", Some(b"")).unwrap();
        assert_eq!(reverse.root(), tree.root());
        assert_ne!(first, StateTree::new().root());
        assert_eq!(
            rebuild_root([
                (b"ab".as_slice(), b"c".as_slice(), b"".as_slice()),
                (b"ab".as_slice(), b"c".as_slice(), b"changed".as_slice()),
            ]),
            Err(StateTreeError::DuplicateRecord)
        );
    }

    #[test]
    fn split_can_reach_the_last_bit() {
        let left = [0; 48];
        let mut right = left;
        right[47] = 1;
        assert_eq!(first_difference(&left, &right), Some(383));
        assert_eq!(bit_at(&left, 383), 0);
        assert_eq!(bit_at(&right, 383), 1);
    }
}
