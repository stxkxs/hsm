//! # Merkle Tree Implementation
//!
//! A Merkle tree (hash tree) for efficient verification of audit log integrity.
//! Provides logarithmic-time proofs of event inclusion without requiring the
//! entire event log.
//!
//! ## What is a Merkle Tree?
//!
//! A Merkle tree is a binary tree where:
//! - **Leaves** contain hashes of audit events
//! - **Internal nodes** contain hashes of their children
//! - **Root** is a single hash representing the entire tree
//!
//! ## Tree Construction Algorithm
//!
//! The tree is built bottom-up from the leaf hashes:
//!
//! ```text
//! Given leaf hashes: [H1, H2, H3, H4, H5]
//!
//! Level 0 (leaves):     H1    H2    H3    H4    H5
//!                        |     |     |     |     |
//! Level 1:            H(1,2)  H(3,4)  H(5,5)*
//!                        |       |       |
//! Level 2:           H(H12,H34)  H55*
//!                          |       |
//! Level 3 (root):      H(H1234,H55)
//!
//! * Odd node is paired with itself
//! ```
//!
//! ### Construction Steps:
//!
//! 1. **Initialize**: Create leaf nodes from event hashes
//! 2. **Pair nodes**: Group adjacent nodes in pairs
//! 3. **Combine**: Hash each pair: `SHA256(left_hash || right_hash)`
//! 4. **Handle odd nodes**: Duplicate the last node if odd count
//! 5. **Repeat**: Continue until only one node remains (the root)
//!
//! ### Time Complexity:
//!
//! - **Build**: O(n) - process each node once
//! - **Update**: O(1) on average - only nodes that are now complete are added
//! - **Root**: O(log n) - combine the nodes on the right edge
//! - **Generate Proof**: O(log² n) at most - traverse height of tree
//! - **Verify Proof**: O(log n) - rehash path to root
//!
//! ## Merkle Proof
//!
//! A Merkle proof proves an event is in the tree without revealing all events.
//!
//! ```text
//! To prove H3 is in the tree:
//!
//!          Root
//!         /    \
//!      H(1,2)  H(3,4)  ← Need H(1,2)
//!       / \     / \
//!      H1  H2  H3* H4  ← Need H4
//!              ^
//!           Proving this
//!
//! Proof = [H4, H(1,2)]
//! Verification: Hash(Hash(H3, H4), H(1,2)) == Root ✓
//! ```
//!
//! ## Usage Example
//!
//! ```rust
//! use hsm_audit::MerkleTree;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Create tree from event hashes
//! let hashes = vec![
//!     "hash1".to_string(),
//!     "hash2".to_string(),
//!     "hash3".to_string(),
//!     "hash4".to_string(),
//! ];
//!
//! let tree = MerkleTree::from_hashes(hashes.clone());
//!
//! // Get the root hash (fingerprint of all events)
//! let root = tree.get_root()?;
//! println!("Merkle root: {}", root);
//!
//! // Verify an event is in the tree
//! assert!(tree.verify_inclusion("hash2"));
//!
//! // Generate a proof that hash2 is in the tree
//! let proof = tree.generate_proof("hash2")?;
//!
//! // Verify the proof (can be done by third party)
//! assert!(tree.verify_proof(&proof)?);
//! # Ok(())
//! # }
//! ```
//!
//! ## Incremental Updates
//!
//! ```rust
//! use hsm_audit::MerkleTree;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut tree = MerkleTree::new();
//!
//! // Add events one at a time
//! tree.update("event_hash_1");
//! tree.update("event_hash_2");
//! tree.update("event_hash_3");
//!
//! // Root changes with each update
//! let root = tree.get_root()?;
//! println!("Current root: {}", root);
//! # Ok(())
//! # }
//! ```
//!
//! ## Proof Verification Workflow
//!
//! ```rust
//! # use hsm_audit::{MerkleTree, MerkleProof};
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let tree = MerkleTree::from_hashes(vec!["h1".into(), "h2".into(), "h3".into()]);
//! // Auditor generates proof for a specific event
//! let event_hash = "h2";
//! let proof = tree.generate_proof(event_hash)?;
//! let root = tree.get_root()?;
//!
//! // Third party can verify the proof with just:
//! // 1. The event hash
//! // 2. The proof
//! // 3. The trusted root hash
//! assert!(proof.verify(&root));
//! println!("Event verified in log without seeing all events!");
//! # Ok(())
//! # }
//! ```
//!
//! ## Advantages Over Hash Chain
//!
//! | Feature | Hash Chain | Merkle Tree |
//! |---------|-----------|-------------|
//! | Append | O(1) | O(1) |
//! | Verify All | O(n) | O(n) |
//! | Prove Inclusion | O(n) | O(log n) |
//! | Verify Inclusion | O(n) | O(log n) |
//! | Space | O(n) | O(n) |
//!
//! **Use Cases:**
//! - **Hash Chain**: Sequential verification, tamper detection, audit trail
//! - **Merkle Tree**: Efficient proofs, batch verification, certificate transparency
//!
//! ## Security Considerations
//!
//! - Uses SHA-256 for collision resistance
//! - Duplicate nodes for odd counts (standard practice)
//! - Proofs are public - don't reveal sensitive event data
//! - Root hash serves as commitment to entire log
//!
//! ## Performance Notes
//!
//! - Proofs are compact: ~log₂(n) hashes
//! - Example: 1 million events → proof has ~20 hashes
//! - The oldest leaves can be dropped from memory with
//!   [`MerkleTree::forget_oldest`]; the root still covers them

use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum MerkleError {
    #[error("Tree is empty")]
    EmptyTree,

    #[error("Hash not found in tree")]
    HashNotFound,

    #[error("Invalid proof")]
    InvalidProof,

    #[error("{peaks} Merkle nodes cannot stand for {leaves} leaves")]
    InvalidPeaks { leaves: u64, peaks: usize },
}

/// RFC 6962 domain-separation prefix for leaf nodes.
const LEAF_PREFIX: u8 = 0x00;
/// RFC 6962 domain-separation prefix for internal nodes.
const NODE_PREFIX: u8 = 0x01;

/// Hash a raw leaf value using RFC 6962 domain separation.
///
/// `leaf_digest = SHA256(0x00 || leaf_value_bytes)`
///
/// The `0x00` prefix ensures a leaf hash can never collide with an internal
/// node hash (which is prefixed with `0x01`). Without this separation an
/// attacker could present an internal-node hash as if it were a leaf, forging
/// a second pre-image inclusion proof for an event that was never logged.
fn hash_leaf(leaf_value: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update([LEAF_PREFIX]);
    hasher.update(leaf_value.as_bytes());
    hex::encode(hasher.finalize())
}

/// Combine two child node hashes using RFC 6962 domain separation.
///
/// `node = SHA256(0x01 || left_digest_bytes || right_digest_bytes)`
///
/// The child digests are interpreted as raw bytes (decoded from hex) so that
/// the construction matches the canonical RFC 6962 binary layout. If a child
/// digest is not valid hex (should never happen for internally produced
/// hashes), its UTF-8 bytes are used as a fallback so verification of
/// externally supplied proofs remains deterministic.
fn hash_node(left: &str, right: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update([NODE_PREFIX]);
    match (hex::decode(left), hex::decode(right)) {
        (Ok(l), Ok(r)) => {
            hasher.update(&l);
            hasher.update(&r);
        }
        _ => {
            hasher.update(left.as_bytes());
            hasher.update(right.as_bytes());
        }
    }
    hex::encode(hasher.finalize())
}

/// One level of the tree: the nodes all of whose leaves are there, except the
/// oldest ones if they were dropped from memory.
#[derive(Debug, Default)]
struct Level {
    /// Position in the level of the first node held in memory
    first: usize,
    /// Node hashes as hex strings
    nodes: VecDeque<String>,
}

/// Merkle tree for efficient verification of audit log integrity.
///
/// Provides O(log n) proof generation and verification for event inclusion,
/// making it efficient to prove an event is in the audit log without
/// revealing all events.
///
/// # Structure
///
/// - `len`: Number of leaves the root covers
/// - `levels`: Complete nodes of each level, starting with the leaves
/// - `leaves`: Ordered list of leaf hashes (audit event hashes)
/// - `leaf_indices`: HashMap for O(1) hash lookup
///
/// # Examples
///
/// ```rust
/// use hsm_audit::MerkleTree;
///
/// let hashes = vec!["h1".to_string(), "h2".to_string(), "h3".to_string()];
/// let tree = MerkleTree::from_hashes(hashes);
///
/// assert_eq!(tree.len(), 3);
/// assert!(!tree.is_empty());
/// ```
pub struct MerkleTree {
    /// Number of leaves the root covers, including those dropped from memory
    len: usize,
    /// Complete nodes of each level, starting with the leaves
    levels: Vec<Level>,
    /// Leaf hashes held in memory, in insertion order
    leaves: VecDeque<String>,
    /// Index mapping for O(1) hash lookup
    leaf_indices: HashMap<String, usize>,
}

impl MerkleTree {
    /// Create a new empty Merkle tree
    pub fn new() -> Self {
        Self {
            len: 0,
            levels: Vec::new(),
            leaves: VecDeque::new(),
            leaf_indices: HashMap::new(),
        }
    }

    /// Create a Merkle tree from a list of hashes
    pub fn from_hashes(hashes: Vec<String>) -> Self {
        let mut tree = Self::new();
        for hash in &hashes {
            tree.update(hash);
        }
        tree
    }

    /// Create a Merkle tree that goes on after `leaves` leaves it does not hold.
    ///
    /// `peaks` are the nodes that stand for those leaves, as returned by
    /// [`peaks`](Self::peaks) when they were all the tree had.
    ///
    /// # Errors
    ///
    /// Returns `MerkleError::InvalidPeaks` if the number of nodes does not fit
    /// the number of leaves.
    pub fn resume(leaves: u64, peaks: &[String]) -> Result<Self, MerkleError> {
        let invalid = || MerkleError::InvalidPeaks {
            leaves,
            peaks: peaks.len(),
        };
        let len = usize::try_from(leaves).map_err(|_| invalid())?;
        if peaks.len() != len.count_ones() as usize {
            return Err(invalid());
        }

        let mut smallest_first = peaks.iter().rev();
        let levels = (0..usize::BITS - len.leading_zeros())
            .map(|height| {
                let complete = len >> height;
                let peak = (complete % 2 == 1).then(|| smallest_first.next()).flatten();
                Level {
                    first: complete - usize::from(peak.is_some()),
                    nodes: peak.into_iter().cloned().collect(),
                }
            })
            .collect();

        Ok(Self {
            len,
            levels,
            ..Self::new()
        })
    }

    /// The nodes that stand for all leaves of the tree, largest subtree first.
    ///
    /// There is one for each power of two that the number of leaves is made of:
    /// 13 leaves have one node over 8 leaves, one over 4 and one leaf.
    pub fn peaks(&self) -> Vec<String> {
        self.levels
            .iter()
            .enumerate()
            .rev()
            .filter(|(height, _)| (self.len >> height) % 2 == 1)
            .filter_map(|(_, level)| level.nodes.back().cloned())
            .collect()
    }

    /// Add a new hash to the tree.
    ///
    /// Every second node of a level completes a node of the level above, so
    /// this adds two nodes on average.
    pub fn update(&mut self, hash: &str) {
        self.leaf_indices.insert(hash.to_string(), self.len);
        self.leaves.push_back(hash.to_string());
        self.len += 1;

        let mut node = hash_leaf(hash);
        for height in 0.. {
            if height == self.levels.len() {
                self.levels.push(Level::default());
            }
            let nodes = &mut self.levels[height].nodes;
            nodes.push_back(node);
            if (self.len >> height) % 2 == 1 {
                break;
            }
            node = hash_node(&nodes[nodes.len() - 2], &nodes[nodes.len() - 1]);
        }
    }

    /// Drop the oldest leaves from memory until `keep` are left.
    ///
    /// The root does not change: it still covers the dropped leaves. They can
    /// no longer be looked up or proven.
    pub fn forget_oldest(&mut self, keep: usize) {
        while self.leaves.len() > keep {
            let index = self.len - self.leaves.len();
            if let Some(leaf) = self.leaves.pop_front() {
                if self.leaf_indices.get(&leaf) == Some(&index) {
                    self.leaf_indices.remove(&leaf);
                }
            }
        }

        let first_kept = self.len - self.leaves.len();
        for (height, level) in self.levels.iter_mut().enumerate() {
            // The proof of a kept leaf can need the node to the left of its own.
            let first_needed = (first_kept >> height) & !1;
            while level.first < first_needed && level.nodes.pop_front().is_some() {
                level.first += 1;
            }
        }
    }

    /// Number of levels between the leaves and the root
    fn height(&self) -> usize {
        self.len.next_power_of_two().trailing_zeros() as usize
    }

    /// Number of nodes on a level, including a last one that still lacks leaves
    fn width(&self, height: usize) -> usize {
        self.len.div_ceil(1 << height)
    }

    /// Hash of one node, or `None` if it is not held in memory.
    ///
    /// Complete nodes are stored. A last node that still lacks leaves is
    /// computed from its children; without a right one, the left is paired with
    /// itself.
    ///
    /// # Example Tree Construction
    ///
    /// ```text
    /// Leaves: [A, B, C, D, E]
    ///
    /// Level 1: [H(A,B), H(C,D), H(E,E)]
    /// Level 2: [H(H(A,B),H(C,D)), H(H(E,E),H(E,E))]
    /// Level 3: [H(all)]  ← Root
    /// ```
    fn node(&self, height: usize, index: usize) -> Option<String> {
        let level = self.levels.get(height);
        let stored = level.and_then(|l| l.nodes.get(index.checked_sub(l.first)?));
        if let Some(hash) = stored {
            return Some(hash.clone());
        }

        let below = height.checked_sub(1)?;
        let left = self.node(below, 2 * index)?;
        let right = if 2 * index + 1 < self.width(below) {
            self.node(below, 2 * index + 1)?
        } else {
            left.clone()
        };
        Some(hash_node(&left, &right))
    }

    /// Get the root hash of the tree
    pub fn get_root(&self) -> Result<String, MerkleError> {
        self.node(self.height(), 0).ok_or(MerkleError::EmptyTree)
    }

    /// Verify that a hash is included in the tree
    pub fn verify_inclusion(&self, hash: &str) -> bool {
        self.leaf_indices.contains_key(hash)
    }

    /// Generates a Merkle proof for a given hash.
    ///
    /// A Merkle proof is a list of sibling hashes along the path from the
    /// leaf to the root. Anyone with this proof and the root hash can verify
    /// that the event is in the tree without seeing all events.
    ///
    /// # Arguments
    ///
    /// * `hash` - The leaf hash to generate a proof for
    ///
    /// # Returns
    ///
    /// A `MerkleProof` containing the sibling hashes needed for verification
    ///
    /// # Errors
    ///
    /// Returns `MerkleError::HashNotFound` if the hash is not in the tree
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use hsm_audit::MerkleTree;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let tree = MerkleTree::from_hashes(vec![
    ///     "h1".to_string(),
    ///     "h2".to_string(),
    ///     "h3".to_string(),
    ///     "h4".to_string(),
    /// ]);
    ///
    /// let proof = tree.generate_proof("h2")?;
    /// println!("Proof has {} sibling hashes", proof.elements.len());
    ///
    /// // Verify the proof
    /// let root = tree.get_root()?;
    /// assert!(proof.verify(&root));
    /// # Ok(())
    /// # }
    /// ```
    pub fn generate_proof(&self, hash: &str) -> Result<MerkleProof, MerkleError> {
        let mut index = *self
            .leaf_indices
            .get(hash)
            .ok_or(MerkleError::HashNotFound)?;

        // Build proof by traversing from leaf to root. The proof operates on
        // domain-separated leaf digests (SHA256(0x00 || leaf_value)), so the
        // sibling hashes recorded here are leaf/internal-node *digests*, never
        // raw leaf values. This prevents an internal-node hash from being
        // replayed as a leaf during verification.
        let mut elements = Vec::new();
        for height in 0..self.height() {
            // A last node without a right sibling is paired with itself.
            let sibling = if index ^ 1 < self.width(height) {
                index ^ 1
            } else {
                index
            };
            elements.push(ProofElement {
                hash: self
                    .node(height, sibling)
                    .ok_or(MerkleError::HashNotFound)?,
                is_left: index % 2 == 1,
            });
            index /= 2;
        }

        Ok(MerkleProof {
            leaf_hash: hash.to_string(),
            elements,
        })
    }

    /// Verify a Merkle proof against the current root
    pub fn verify_proof(&self, proof: &MerkleProof) -> Result<bool, MerkleError> {
        let root = self.get_root()?;
        Ok(proof.verify(&root))
    }

    /// Get the number of leaves the root covers
    pub fn len(&self) -> usize {
        self.len
    }

    /// Check if the tree is empty
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Get all leaf hashes held in memory
    pub fn get_leaves(&self) -> Vec<String> {
        self.leaves.iter().cloned().collect()
    }
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

/// Element in a Merkle proof path.
///
/// Each element represents a sibling hash needed to compute
/// the parent hash along the path from leaf to root.
#[derive(Debug, Clone)]
pub struct ProofElement {
    /// Sibling hash as hex string
    pub hash: String,
    /// Position: true if sibling is on the left, false if on the right
    pub is_left: bool,
}

/// Merkle proof for inclusion verification.
///
/// Contains the minimal set of hashes needed to verify that a specific
/// event is included in the tree without requiring all events.
///
/// # Structure
///
/// - `leaf_hash`: The event hash being proven
/// - `elements`: Sibling hashes from leaf to root
///
/// # Proof Size
///
/// Proof size is O(log n) where n is the number of leaves:
/// - 10 events → ~4 hashes
/// - 100 events → ~7 hashes
/// - 1,000 events → ~10 hashes
/// - 1,000,000 events → ~20 hashes
#[derive(Debug, Clone)]
pub struct MerkleProof {
    /// The leaf hash being proven
    pub leaf_hash: String,
    /// Sibling hashes along the path to root
    pub elements: Vec<ProofElement>,
}

impl MerkleProof {
    /// Verifies the proof against a given root hash.
    ///
    /// Recomputes the path from leaf to root using the sibling hashes
    /// and checks if the final computed hash matches the expected root.
    ///
    /// # Arguments
    ///
    /// * `root_hash` - The expected Merkle root to verify against
    ///
    /// # Returns
    ///
    /// `true` if the proof is valid and the leaf is in the tree,
    /// `false` otherwise
    ///
    /// # Algorithm
    ///
    /// ```text
    /// Start with leaf_hash
    /// For each sibling in proof:
    ///     If sibling is left:
    ///         hash = SHA256(sibling || hash)
    ///     Else:
    ///         hash = SHA256(hash || sibling)
    /// Return hash == root_hash
    /// ```
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use hsm_audit::MerkleTree;
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let tree = MerkleTree::from_hashes(vec![
    ///     "event1".to_string(),
    ///     "event2".to_string(),
    ///     "event3".to_string(),
    /// ]);
    ///
    /// let root = tree.get_root()?;
    /// let proof = tree.generate_proof("event2")?;
    ///
    /// // Third party can verify with just root and proof
    /// assert!(proof.verify(&root));
    ///
    /// // Wrong root fails verification
    /// assert!(!proof.verify("invalid_root"));
    /// # Ok(())
    /// # }
    /// ```
    pub fn verify(&self, root_hash: &str) -> bool {
        // Start from the domain-separated leaf digest (0x00 prefix). Sibling
        // elements are combined with the internal-node hash (0x01 prefix).
        // Because the prefixes differ, a proof whose recorded `leaf_hash` is
        // actually an internal-node digest cannot be coerced into matching the
        // root: it will be re-hashed as a leaf (0x00) and diverge.
        let mut current = hash_leaf(&self.leaf_hash);

        for element in &self.elements {
            current = if element.is_left {
                hash_node(&element.hash, &current)
            } else {
                hash_node(&current, &element.hash)
            };
        }

        current == root_hash
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash_string(s: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(s.as_bytes());
        hex::encode(hasher.finalize())
    }

    /// The definition of the tree, spelled out: every level, up to the root.
    fn level_by_level(leaves: &[String]) -> Vec<Vec<String>> {
        let mut levels = vec![leaves
            .iter()
            .map(|leaf| hash_leaf(leaf))
            .collect::<Vec<_>>()];
        while levels[levels.len() - 1].len() > 1 {
            let above = levels[levels.len() - 1]
                .chunks(2)
                .map(|pair| hash_node(&pair[0], pair.last().unwrap()))
                .collect();
            levels.push(above);
        }
        levels
    }

    fn assert_matches_definition(tree: &MerkleTree, leaves: &[String], first_held: usize) {
        let mut levels = level_by_level(leaves);
        let root = levels.pop().unwrap().remove(0);
        assert_eq!(tree.len(), leaves.len());
        assert_eq!(tree.get_leaves(), leaves[first_held..]);
        assert_eq!(tree.get_root().unwrap(), root);

        for (leaf_index, leaf) in leaves.iter().enumerate() {
            assert_eq!(tree.verify_inclusion(leaf), leaf_index >= first_held);
            let Ok(proof) = tree.generate_proof(leaf) else {
                assert!(leaf_index < first_held);
                continue;
            };
            assert!(leaf_index >= first_held);
            assert!(proof.verify(&root));
            assert_eq!(proof.elements.len(), levels.len());
            for (height, element) in proof.elements.iter().enumerate() {
                let index = leaf_index >> height;
                let level = &levels[height];
                assert_eq!(element.is_left, index % 2 == 1);
                assert_eq!(&element.hash, level.get(index ^ 1).unwrap_or(&level[index]));
            }
        }
    }

    fn some_leaves(count: usize) -> Vec<String> {
        (0..count)
            .map(|i| hash_string(&format!("data{i}")))
            .collect()
    }

    #[test]
    fn test_updates_match_definition() {
        let leaves = some_leaves(70);
        let mut tree = MerkleTree::new();
        for count in 1..=leaves.len() {
            tree.update(&leaves[count - 1]);
            assert_matches_definition(&tree, &leaves[..count], 0);
        }
    }

    #[test]
    fn test_forgotten_leaves_still_count() {
        let leaves = some_leaves(70);
        for keep in [0, 1, 2, 3, 7, 16, 33] {
            let mut tree = MerkleTree::new();
            for count in 1..=leaves.len() {
                tree.update(&leaves[count - 1]);
                tree.forget_oldest(keep);
                assert_matches_definition(&tree, &leaves[..count], count.saturating_sub(keep));
            }
            // The leaves and at most two nodes to spare on each level.
            let held: usize = tree.levels.iter().map(|level| level.nodes.len()).sum();
            assert!(held <= 2 * keep + 2 * tree.levels.len(), "{held} nodes");
        }
    }

    #[test]
    fn test_forgetting_a_leaf_keeps_a_later_one_with_the_same_hash() {
        let mut tree = MerkleTree::from_hashes(vec!["a".into(), "b".into(), "a".into()]);
        tree.forget_oldest(2);
        assert!(tree.verify_inclusion("a"));
        tree.forget_oldest(0);
        assert!(!tree.verify_inclusion("a"));
    }

    #[test]
    fn test_resume_from_peaks() {
        let leaves = some_leaves(70);
        for start in 0..=leaves.len() {
            let peaks = MerkleTree::from_hashes(leaves[..start].to_vec()).peaks();
            let mut tree = MerkleTree::resume(start as u64, &peaks).unwrap();
            assert_eq!(tree.peaks(), peaks);
            if start > 0 {
                assert_matches_definition(&tree, &leaves[..start], start);
            }
            for count in start + 1..=leaves.len() {
                tree.update(&leaves[count - 1]);
                assert_matches_definition(&tree, &leaves[..count], start);
            }
        }
    }

    #[test]
    fn test_resume_needs_one_peak_per_power_of_two() {
        let peaks = MerkleTree::from_hashes(some_leaves(13)).peaks();
        assert_eq!(peaks.len(), 3);
        assert!(MerkleTree::resume(13, &peaks[1..]).is_err());
        assert!(MerkleTree::resume(12, &peaks).is_err());
    }

    #[test]
    fn test_empty_tree() {
        let tree = MerkleTree::new();
        assert!(tree.is_empty());
        assert!(tree.get_root().is_err());
    }

    #[test]
    fn test_single_leaf() {
        let mut tree = MerkleTree::new();
        let hash = hash_string("data1");

        tree.update(&hash);

        assert_eq!(tree.len(), 1);
        // With RFC 6962 domain separation the single-leaf root is the leaf
        // digest SHA256(0x00 || leaf_value), not the raw leaf value itself.
        assert_eq!(tree.get_root().unwrap(), hash_leaf(&hash));
        assert!(tree.verify_inclusion(&hash));
    }

    #[test]
    fn test_multiple_leaves() {
        let mut tree = MerkleTree::new();
        let hashes: Vec<String> = (1..=4)
            .map(|i| hash_string(&format!("data{}", i)))
            .collect();

        for hash in &hashes {
            tree.update(hash);
        }

        assert_eq!(tree.len(), 4);
        let root = tree.get_root().unwrap();
        assert!(!root.is_empty());

        // All hashes should be verifiable
        for hash in &hashes {
            assert!(tree.verify_inclusion(hash));
        }
    }

    #[test]
    fn test_odd_number_of_leaves() {
        let mut tree = MerkleTree::new();
        let hashes: Vec<String> = (1..=5)
            .map(|i| hash_string(&format!("data{}", i)))
            .collect();

        for hash in &hashes {
            tree.update(hash);
        }

        assert_eq!(tree.len(), 5);
        assert!(tree.get_root().is_ok());
    }

    #[test]
    fn test_merkle_proof_generation() {
        let mut tree = MerkleTree::new();
        let hashes: Vec<String> = (1..=4)
            .map(|i| hash_string(&format!("data{}", i)))
            .collect();

        for hash in &hashes {
            tree.update(hash);
        }

        for hash in &hashes {
            let proof = tree.generate_proof(hash).unwrap();
            assert_eq!(proof.leaf_hash, *hash);
            assert!(!proof.elements.is_empty());
        }
    }

    #[test]
    fn test_merkle_proof_verification() {
        let mut tree = MerkleTree::new();
        let hashes: Vec<String> = (1..=8)
            .map(|i| hash_string(&format!("data{}", i)))
            .collect();

        for hash in &hashes {
            tree.update(hash);
        }

        let root = tree.get_root().unwrap();

        for hash in &hashes {
            let proof = tree.generate_proof(hash).unwrap();
            assert!(proof.verify(&root));
            assert!(tree.verify_proof(&proof).unwrap());
        }
    }

    #[test]
    fn test_invalid_proof() {
        let mut tree = MerkleTree::new();
        let hashes: Vec<String> = (1..=4)
            .map(|i| hash_string(&format!("data{}", i)))
            .collect();

        for hash in &hashes {
            tree.update(hash);
        }

        let proof = tree.generate_proof(&hashes[0]).unwrap();

        // Verify against wrong root should fail
        let wrong_root = hash_string("wrong");
        assert!(!proof.verify(&wrong_root));
    }

    #[test]
    fn test_second_preimage_internal_node_as_leaf_rejected() {
        // Build a 4-leaf tree.
        let leaves: Vec<String> = (1..=4)
            .map(|i| hash_string(&format!("data{}", i)))
            .collect();
        let tree = MerkleTree::from_hashes(leaves.clone());
        let root = tree.get_root().unwrap();

        // Compute the internal node digest covering leaves 0 and 1. Pre-domain
        // separation, an attacker could present this internal-node hash as a
        // single "leaf" and use the right subtree's internal node as the only
        // proof element to reconstruct the root, forging inclusion of an event
        // that was never logged. Reproduce that forgery attempt here.
        let l0 = hash_leaf(&leaves[0]);
        let l1 = hash_leaf(&leaves[1]);
        let l2 = hash_leaf(&leaves[2]);
        let l3 = hash_leaf(&leaves[3]);
        let left_internal = hash_node(&l0, &l1); // node over leaves 0,1
        let right_internal = hash_node(&l2, &l3); // node over leaves 2,3

        // Sanity: the honest root is hash_node(left_internal, right_internal).
        assert_eq!(root, hash_node(&left_internal, &right_internal));

        // Forged proof: claim `left_internal` is itself a leaf, with
        // `right_internal` as the sibling. Under domain separation, verify()
        // re-hashes the claimed leaf as SHA256(0x00 || left_internal), which
        // differs from `left_internal`, so the recomputed root will not match.
        let forged = MerkleProof {
            leaf_hash: left_internal.clone(),
            elements: vec![ProofElement {
                hash: right_internal.clone(),
                is_left: false,
            }],
        };
        assert!(
            !forged.verify(&root),
            "internal node hash must not be accepted as a leaf"
        );

        // The same forgery framed as a left sibling must also be rejected.
        let forged_left = MerkleProof {
            leaf_hash: right_internal,
            elements: vec![ProofElement {
                hash: left_internal,
                is_left: true,
            }],
        };
        assert!(!forged_left.verify(&root));

        // Meanwhile, a genuine proof for a real leaf still verifies.
        let honest = tree.generate_proof(&leaves[2]).unwrap();
        assert!(honest.verify(&root));
    }

    #[test]
    fn test_inclusion_after_update() {
        let mut tree = MerkleTree::new();
        let hash1 = hash_string("data1");
        let hash2 = hash_string("data2");

        tree.update(&hash1);
        assert!(tree.verify_inclusion(&hash1));
        assert!(!tree.verify_inclusion(&hash2));

        tree.update(&hash2);
        assert!(tree.verify_inclusion(&hash1));
        assert!(tree.verify_inclusion(&hash2));
    }

    #[test]
    fn test_from_hashes() {
        let hashes: Vec<String> = (1..=5)
            .map(|i| hash_string(&format!("data{}", i)))
            .collect();

        let tree = MerkleTree::from_hashes(hashes.clone());

        assert_eq!(tree.len(), 5);
        for hash in &hashes {
            assert!(tree.verify_inclusion(hash));
        }
    }

    #[test]
    fn test_root_changes_on_update() {
        let mut tree = MerkleTree::new();
        let hash1 = hash_string("data1");
        let hash2 = hash_string("data2");

        tree.update(&hash1);
        let root1 = tree.get_root().unwrap();

        tree.update(&hash2);
        let root2 = tree.get_root().unwrap();

        assert_ne!(root1, root2);
    }

    #[test]
    fn test_large_tree() {
        let mut tree = MerkleTree::new();
        let hashes: Vec<String> = (1..=1000)
            .map(|i| hash_string(&format!("data{}", i)))
            .collect();

        for hash in &hashes {
            tree.update(hash);
        }

        assert_eq!(tree.len(), 1000);

        // Verify some random proofs
        for i in [0, 100, 500, 999] {
            let proof = tree.generate_proof(&hashes[i]).unwrap();
            assert!(tree.verify_proof(&proof).unwrap());
        }
    }
}
