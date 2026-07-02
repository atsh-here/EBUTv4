//! Server‑side logic for the ACT protocol.
//!
//! This module provides:
//! - Nullifier set management using Redis for atomic operations.
//! - Idempotency caching to handle retried requests safely.
//! - Nonce verification with support for both standard (direct) and high‑privacy
//!   (Merkle‑inclusion) modes.
//!
//! The server is designed to be integrated into an HTTP API (e.g., using Axum).
//! All database operations are atomic to prevent race conditions and double‑spending.

extern crate alloc;
use alloc::vec::Vec;

#[cfg(feature = "server")]
use redis::{AsyncCommands, Client};
#[cfg(feature = "server")]
use crate::error::{ActError, Result};
#[cfg(feature = "server")]
use crate::types::{CompressedG1, Scalar};
#[cfg(feature = "server")]
use sha2::{Digest, Sha256};
#[cfg(feature = "server")]
use std::sync::Arc;
#[cfg(feature = "server")]
use std::sync::atomic::{AtomicU8, Ordering};
#[cfg(feature = "server")]
use std::time::{SystemTime, UNIX_EPOCH};
#[cfg(feature = "server")]
use tokio::sync::RwLock;
#[cfg(feature = "server")]
use rand::RngCore;


#[cfg(feature = "server")]
fn now_unix() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| ActError::ProtocolError("system clock before Unix epoch".into()))
}

#[cfg(feature = "server")]
fn merkle_leaf_hash(leaf: &[u8; 16]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"EBUT:NonceMerkle:Leaf:V2");
    h.update(leaf);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_slice());
    out
}

#[cfg(feature = "server")]
fn merkle_padding_leaf_hash(index: usize) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"EBUT:NonceMerkle:PaddingLeaf:V2");
    h.update((index as u64).to_le_bytes());
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_slice());
    out
}

#[cfg(feature = "server")]
fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"EBUT:NonceMerkle:Node:V2");
    h.update(left);
    h.update(right);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_slice());
    out
}

// ============================================================================
// Server Configuration
// ============================================================================

#[cfg(feature = "server")]
#[derive(Clone)]
pub struct ServerConfig {
    /// Redis connection URL.
    pub redis_url: String,
    /// Current epoch (set by the server, typically updated via cron).
    pub current_epoch: u32,
    /// Grace period in seconds after epoch rollover during which the previous
    /// epoch's spend nullifiers are still accepted.
    ///
    /// # Security note – burst capacity
    ///
    /// During the grace window a subscriber holds both a valid epoch-T token
    /// **and** a fresh epoch-T+1 token, so they can submit up to `2 × c_max`
    /// spend operations in this interval.  Deployments that require strict
    /// per-epoch rate limiting **must** set this field to `0`.  Alternatively,
    /// implement cumulative epoch tracking (summing spend nullifiers across both
    /// epochs per subscription key) before accepting any grace-period spend.
    pub epoch_grace_period_secs: u64,
    /// TTL for idempotency cache entries (seconds).
    pub idempotency_ttl_secs: u64,
    /// TTL for nonce cache entries (standard mode) (seconds).
    pub nonce_ttl_secs: u64,
    /// Number of nonces to publish in each high‑privacy batch.
    pub high_privacy_batch_size: usize,
    /// False‑positive rate for the high‑privacy Bloom filter.
    pub bloom_filter_fp_rate: f64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            redis_url: "redis://127.0.0.1:6379".to_string(),
            current_epoch: 0,
            epoch_grace_period_secs: 300, // 5 minutes
            idempotency_ttl_secs: 60,
            nonce_ttl_secs: 60,
            high_privacy_batch_size: 10000,
            bloom_filter_fp_rate: 0.001,
        }
    }
}

// ============================================================================
// Nullifier Manager
// ============================================================================

#[cfg(feature = "server")]
#[derive(Clone)]
pub struct NullifierManager {
    client: Client,
    config: ServerConfig,
}

#[cfg(feature = "server")]
pub enum FinalizeOutcome {
    /// This request won the atomic finalization race and its response was stored.
    Committed(Vec<u8>),
    /// The same canonical request digest was already finalized; return the stored response.
    Replayed(Vec<u8>),
    /// The nullifier or nonce was already consumed by a different canonical request.
    Conflict,
}

#[cfg(feature = "server")]
impl NullifierManager {
    pub fn new(client: Client, config: ServerConfig) -> Self {
        Self { client, config }
    }

    fn ttl_secs(&self) -> Result<u64> {
        self.config.epoch_grace_period_secs
            .checked_add(86400)
            .ok_or_else(|| ActError::ProtocolError("TTL overflow".into()))
    }

    fn spend_epoch_key(&self, t_issue: u32) -> Result<u32> {
        if t_issue == self.config.current_epoch {
            Ok(self.config.current_epoch)
        } else if self.config.current_epoch > 0 && t_issue == self.config.current_epoch - 1 {
            Ok(self.config.current_epoch - 1)
        } else {
            Err(ActError::VerificationFailed("Epoch mismatch".into()))
        }
    }

    /// Atomic refresh finalization implementing the EBUT formal state model:
    /// `(nullifier, digest) -> response`.
    ///
    /// Invalid proofs are verified before this function is called.  This Lua
    /// transition is still necessary for crash-safe idempotency: if the process
    /// dies after accepting a nullifier, the stored response is available for an
    /// exact retry; a different digest for the same nullifier is rejected.
    pub async fn finalize_refresh_response(
        &self,
        n_t: &CompressedG1,
        digest: &[u8; 32],
        response_bytes: &[u8],
    ) -> Result<FinalizeOutcome> {
        let mut conn = self.client.get_async_connection().await?;
        let key = format!("act:epoch:{}:nt:{}", self.config.current_epoch, hex::encode(n_t.0));
        let ttl = self.ttl_secs()?;
        let script = redis::Script::new(r#"
            local key = KEYS[1]
            local ttl = tonumber(ARGV[1])
            local digest = ARGV[2]
            local response = ARGV[3]
            local old_digest = redis.call('HGET', key, 'digest')
            if old_digest then
                if old_digest == digest then
                    return {1, redis.call('HGET', key, 'response')}
                else
                    return {0, ''}
                end
            end
            redis.call('HSET', key, 'digest', digest, 'response', response)
            redis.call('EXPIRE', key, ttl)
            return {2, response}
        "#);
        let (code, body): (i64, Vec<u8>) = script
            .key(&key)
            .arg(ttl)
            .arg(digest.as_slice())
            .arg(response_bytes)
            .invoke_async(&mut conn)
            .await?;
        Ok(match code {
            2 => FinalizeOutcome::Committed(body),
            1 => FinalizeOutcome::Replayed(body),
            _ => FinalizeOutcome::Conflict,
        })
    }

    /// Atomic exact/hidden spend finalization.  The spend nullifier and the
    /// anti-replay nonce are committed in one Redis transition, so there is no
    /// split-cache window where a nonce is consumed but the spend response is
    /// missing, or vice versa.
    pub async fn finalize_spend_response(
        &self,
        k_cur: Scalar,
        t_issue: u32,
        nonce: &[u8; 16],
        digest: &[u8; 32],
        response_bytes: &[u8],
    ) -> Result<FinalizeOutcome> {
        if nonce == &[0u8; 16] {
            return Err(ActError::VerificationFailed("zero spend nonce is invalid".into()));
        }
        let epoch_key = self.spend_epoch_key(t_issue)?;
        let mut conn = self.client.get_async_connection().await?;
        let spend_key = format!("act:spend:{}:nf:{}", epoch_key, hex::encode(k_cur.to_bytes()));
        let nonce_key = format!("act:nonce:{}", hex::encode(nonce));
        let ttl = self.ttl_secs()?;
        let script = redis::Script::new(r#"
            local spend_key = KEYS[1]
            local nonce_key = KEYS[2]
            local ttl = tonumber(ARGV[1])
            local digest = ARGV[2]
            local response = ARGV[3]
            local old_digest = redis.call('HGET', spend_key, 'digest')
            if old_digest then
                if old_digest == digest then
                    return {1, redis.call('HGET', spend_key, 'response')}
                else
                    return {0, ''}
                end
            end
            if redis.call('EXISTS', nonce_key) == 1 then
                return {0, ''}
            end
            redis.call('HSET', spend_key, 'digest', digest, 'response', response)
            redis.call('EXPIRE', spend_key, ttl)
            redis.call('SETEX', nonce_key, ttl, '1')
            return {2, response}
        "#);
        let (code, body): (i64, Vec<u8>) = script
            .key(&spend_key)
            .key(&nonce_key)
            .arg(ttl)
            .arg(digest.as_slice())
            .arg(response_bytes)
            .invoke_async(&mut conn)
            .await?;
        Ok(match code {
            2 => FinalizeOutcome::Committed(body),
            1 => FinalizeOutcome::Replayed(body),
            _ => FinalizeOutcome::Conflict,
        })
    }

    /// Legacy helper retained for tests. Production handlers should use
    /// [`finalize_refresh_response`] so response replay and nullifier insertion
    /// are atomic.
    pub async fn check_epoch_nullifier(&self, n_t: &CompressedG1) -> Result<bool> {
        let mut conn = self.client.get_async_connection().await?;
        let key = format!("act:epoch:{}:nullifiers", self.config.current_epoch);
        let added: u64 = conn.sadd(&key, n_t.0.as_slice()).await?;
        let ttl = self.config.epoch_grace_period_secs + 86400;
        let _: () = conn.expire(&key, ttl.try_into().map_err(|_| ActError::ProtocolError("TTL overflow".into()))?).await?;
        Ok(added == 1)
    }

    pub async fn check_spend_nullifier(&self, k_cur: Scalar, t_issue: u32) -> Result<bool> {
        let epoch_key = if t_issue == self.config.current_epoch {
            self.config.current_epoch
        } else if self.config.current_epoch > 0 && t_issue == self.config.current_epoch - 1 {
            self.config.current_epoch - 1
        } else {
            return Err(ActError::VerificationFailed("Epoch mismatch".into()));
        };
        let mut conn = self.client.get_async_connection().await?;
        let key = format!("act:spend:{}:nullifiers", epoch_key);
        let added: u64 = conn.sadd(&key, k_cur.to_bytes().as_slice()).await?;
        let ttl = self.config.epoch_grace_period_secs + 86400;
        let _: () = conn.expire(&key, ttl.try_into().map_err(|_| ActError::ProtocolError("TTL overflow".into()))?).await?;
        Ok(added == 1)
    }
}

// ============================================================================
// Idempotency Cache
// ============================================================================

#[cfg(feature = "server")]
#[derive(Clone)]
pub struct IdempotencyCache {
    client: Client,
    ttl_secs: u64,
}

#[cfg(feature = "server")]
impl IdempotencyCache {
    pub fn new(client: Client, ttl_secs: u64) -> Self {
        Self { client, ttl_secs }
    }

    pub fn compute_key(proof_bytes: &[u8], nonce: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"EBUT:Server:Idempotency:WithNonce:V2");
        hasher.update((proof_bytes.len() as u64).to_le_bytes());
        hasher.update(proof_bytes);
        hasher.update(nonce);
        let digest = hasher.finalize();
        format!("act:idem:{}", hex::encode(digest))
    }

    pub fn compute_key_no_nonce(proof_bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"EBUT:Server:Idempotency:NoNonce:V2");
        hasher.update((proof_bytes.len() as u64).to_le_bytes());
        hasher.update(proof_bytes);
        let digest = hasher.finalize();
        format!("act:idem:{}", hex::encode(digest))
    }

    pub fn compute_key_from_digest(domain: &[u8], digest: &[u8; 32]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"EBUT:Server:Idempotency:Digest:V2");
        hasher.update((domain.len() as u64).to_le_bytes());
        hasher.update(domain);
        hasher.update(digest);
        let d = hasher.finalize();
        format!("act:idem:{}", hex::encode(d))
    }

    pub async fn store(&self, key: &str, value: &[u8]) -> Result<()> {
        let mut conn = self.client.get_async_connection().await?;
        let ttl: u64 = self.ttl_secs;
        let _: () = conn.set_ex(key, value, ttl).await?;
        Ok(())
    }

    pub async fn get(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let mut conn = self.client.get_async_connection().await?;
        let res: Option<Vec<u8>> = conn.get(key).await?;
        Ok(res)
    }
}

// ============================================================================
// Merkle Tree for High‑Privacy Nonces
// ============================================================================

#[cfg(feature = "server")]
#[derive(Clone, Debug)]
pub struct MerkleProof {
    pub leaf: [u8; 16],
    pub siblings: Vec<[u8; 32]>,
    pub index: usize,
}

#[cfg(feature = "server")]
impl MerkleProof {
    pub fn verify(&self, root: &[u8; 32]) -> bool {
        let mut current = merkle_leaf_hash(&self.leaf);
        let mut idx = self.index;
        for sibling in &self.siblings {
            current = if idx % 2 == 0 {
                merkle_node_hash(&current, sibling)
            } else {
                merkle_node_hash(sibling, &current)
            };
            idx /= 2;
        }
        current == *root
    }
}

#[cfg(feature = "server")]
pub struct MerkleTree {
    leaves: Vec<[u8; 16]>,
    root: [u8; 32],
}

#[cfg(feature = "server")]
impl MerkleTree {
    pub fn build(nonces: Vec<[u8; 16]>) -> Self {
        let original_len = nonces.len();
        let next_pow2 = original_len.next_power_of_two().max(1);

        let mut hashes: Vec<[u8; 32]> = Vec::with_capacity(next_pow2);
        for leaf in &nonces {
            hashes.push(merkle_leaf_hash(leaf));
        }
        for i in original_len..next_pow2 {
            hashes.push(merkle_padding_leaf_hash(i));
        }

        let mut level_size = next_pow2;
        while level_size > 1 {
            for i in 0..(level_size / 2) {
                hashes[i] = merkle_node_hash(&hashes[2 * i], &hashes[2 * i + 1]);
            }
            level_size /= 2;
        }

        let root = hashes[0];
        Self { leaves: nonces, root }
    }

    pub fn root(&self) -> [u8; 32] {
        self.root
    }

    pub fn prove(&self, index: usize) -> Option<MerkleProof> {
        if index >= self.leaves.len() {
            return None;
        }
        let padded_len = self.leaves.len().next_power_of_two().max(1);
        let mut level: Vec<[u8; 32]> = Vec::with_capacity(padded_len);
        for leaf in &self.leaves {
            level.push(merkle_leaf_hash(leaf));
        }
        for i in self.leaves.len()..padded_len {
            level.push(merkle_padding_leaf_hash(i));
        }

        let mut siblings = Vec::new();
        let mut idx = index;
        while level.len() > 1 {
            let sibling_idx = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
            siblings.push(level[sibling_idx]);

            let mut next_level = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks_exact(2) {
                next_level.push(merkle_node_hash(&pair[0], &pair[1]));
            }
            idx /= 2;
            level = next_level;
        }

        Some(MerkleProof {
            leaf: self.leaves[index],
            siblings,
            index,
        })
    }
}

// ============================================================================
// Bloom Filter for High‑Privacy Nonce Reuse Detection
// ============================================================================

/// A lock-free Bloom filter backed by an array of `AtomicU8`.
///
/// Each bit is set using `fetch_or` with `Relaxed` ordering.  Because the
/// filter is used only as a *fast-path pre-check* in front of an authoritative
/// Redis SADD, the tiny TOCTOU window between `contains` and `insert` in
/// concurrent code is acceptable: false negatives are impossible (bits are
/// never cleared), and a false positive at most causes the client to be asked
/// to retry with a fresh nonce, which is explicitly permitted by the spec.
#[cfg(feature = "server")]
pub struct BloomFilter {
    bits: Vec<AtomicU8>,
    num_hashes: usize,
}

#[cfg(feature = "server")]
impl BloomFilter {
    pub fn new(capacity: usize, fp_rate: f64) -> Self {
        let m = (-(capacity as f64) * fp_rate.ln() / (2.0f64.ln().powi(2))).ceil() as usize;
        let k = ((m as f64 / capacity as f64) * 2.0f64.ln()).ceil() as usize;
        let byte_count = (m + 7) / 8;
        let mut bits = Vec::with_capacity(byte_count);
        for _ in 0..byte_count {
            bits.push(AtomicU8::new(0));
        }
        Self {
            bits,
            num_hashes: k.max(1),
        }
    }

    fn hash(&self, data: &[u8], seed: u64) -> usize {
        // Do not use `DefaultHasher` here: its output is not specified as a
        // stable cryptographic PRF and adversarially chosen nonces should not be
        // able to steer Bloom-filter positions cheaply.  This filter is still a
        // performance hint only; Redis remains authoritative.
        let mut h = Sha256::new();
        h.update(b"EBUT:NonceBloom:V2");
        h.update(seed.to_le_bytes());
        h.update(data);
        let d = h.finalize();
        let mut first8 = [0u8; 8];
        first8.copy_from_slice(&d[..8]);
        (u64::from_le_bytes(first8) as usize) % (self.bits.len() * 8)
    }

    /// Insert `item` into the filter.  Takes `&self` (not `&mut self`) so
    /// concurrent inserts are possible without holding any lock.
    pub fn insert(&self, item: &[u8]) {
        for i in 0..self.num_hashes {
            let bit = self.hash(item, i as u64);
            let byte = bit / 8;
            let mask = 1u8 << (bit % 8);
            self.bits[byte].fetch_or(mask, Ordering::Relaxed);
        }
    }

    pub fn contains(&self, item: &[u8]) -> bool {
        for i in 0..self.num_hashes {
            let bit = self.hash(item, i as u64);
            let byte = bit / 8;
            let mask = 1u8 << (bit % 8);
            if self.bits[byte].load(Ordering::Relaxed) & mask == 0 {
                return false;
            }
        }
        true
    }
}

// ============================================================================
// Nonce Manager
// ============================================================================

#[cfg(feature = "server")]
#[derive(Clone)]
pub struct NonceManager {
    client: Client,
    ttl_secs: u64,
    inner: Arc<RwLock<NonceManagerInner>>,
    /// The Bloom filter lives outside the `RwLock` so that concurrent
    /// `insert` calls (which only need `&self`) do not block one another.
    bloom_filter: Arc<BloomFilter>,
}

#[cfg(feature = "server")]
struct NonceManagerInner {
    current_root: Option<[u8; 32]>,
    current_tree: Option<MerkleTree>,
}

#[cfg(feature = "server")]
impl NonceManager {
    pub fn new(client: Client, ttl_secs: u64, config: &ServerConfig) -> Self {
        Self {
            client,
            ttl_secs,
            inner: Arc::new(RwLock::new(NonceManagerInner {
                current_root: None,
                current_tree: None,
            })),
            bloom_filter: Arc::new(BloomFilter::new(
                config.high_privacy_batch_size,
                config.bloom_filter_fp_rate,
            )),
        }
    }

    pub async fn generate_nonce(&self) -> Result<[u8; 16]> {
        // Generate only. Do not pre-store it in Redis: verify_and_consume uses
        // SETEX-if-absent semantics, so pre-storing here would make the freshly
        // generated nonce look already spent.
        let mut rng = rand::thread_rng();
        loop {
            let mut nonce = [0u8; 16];
            rng.fill_bytes(&mut nonce);
            if nonce != [0u8; 16] { return Ok(nonce); }
        }
    }

    pub async fn verify_and_consume(&self, nonce: &[u8; 16]) -> Result<bool> {
        if nonce == &[0u8; 16] {
            return Ok(false);
        }
        let mut conn = self.client.get_async_connection().await?;
        let key = format!("act:nonce:{}", hex::encode(nonce));
        let script = redis::Script::new(
            r#"
            local key = KEYS[1]
            local ttl = ARGV[1]
            local exists = redis.call('EXISTS', key)
            if exists == 1 then
                return 0
            end
            redis.call('SETEX', key, ttl, '1')
            return 1
            "#,
        );
        let result: u32 = script
            .key(&key)
            .arg(self.ttl_secs)
            .invoke_async(&mut conn)
            .await?;
        Ok(result == 1)
    }

    pub async fn publish_high_privacy_batch(&self, count: usize) -> Result<([u8; 32], usize)> {
        let mut rng = rand::thread_rng();
        let mut nonces = Vec::with_capacity(count);
        for _ in 0..count {
            loop {
                let mut nonce = [0u8; 16];
                rng.fill_bytes(&mut nonce);
                if nonce != [0u8; 16] {
                    nonces.push(nonce);
                    break;
                }
            }
        }
        let tree = MerkleTree::build(nonces);
        let root = tree.root();

        let mut inner = self.inner.write().await;
        inner.current_root = Some(root);
        inner.current_tree = Some(tree);

        Ok((root, count))
    }

    pub async fn get_current_root(&self) -> Option<[u8; 32]> {
        self.inner.read().await.current_root
    }

    /// Verify that a high-privacy nonce belongs to the currently published
    /// server Merkle root. This does not consume the nonce.  Spend handlers use
    /// this first, then consume the nonce atomically together with the spend
    /// nullifier in `NullifierManager::finalize_spend_response`.
    pub async fn verify_merkle_nonce_membership_only(
        &self,
        nonce: &[u8; 16],
        merkle_proof: &MerkleProof,
        expected_root: &[u8; 32],
    ) -> Result<bool> {
        if nonce == &[0u8; 16] {
            return Ok(false);
        }
        let inner = self.inner.read().await;
        if inner.current_root != Some(*expected_root) {
            return Ok(false);
        }
        if !merkle_proof.verify(expected_root) {
            return Ok(false);
        }
        if &merkle_proof.leaf != nonce {
            return Ok(false);
        }
        Ok(true)
    }

    /// Compatibility helper that verifies membership and consumes the nonce in
    /// Redis. New spend handlers should prefer atomic spend finalization so the
    /// nonce and spend nullifier are committed together.
    pub async fn verify_merkle_nonce(
        &self,
        nonce: &[u8; 16],
        merkle_proof: &MerkleProof,
        expected_root: &[u8; 32],
    ) -> Result<bool> {
        if !self.verify_merkle_nonce_membership_only(nonce, merkle_proof, expected_root).await? {
            return Ok(false);
        }
        if self.bloom_filter.contains(nonce) {
            return Ok(false);
        }
        let mut conn = self.client.get_async_connection().await?;
        let key = format!("act:noncehp:{}:{}", hex::encode(expected_root), hex::encode(nonce));
        let script = redis::Script::new(r#"
            local key = KEYS[1]
            local ttl = ARGV[1]
            if redis.call('EXISTS', key) == 1 then return 0 end
            redis.call('SETEX', key, ttl, '1')
            return 1
        "#);
        let result: u32 = script.key(&key).arg(self.ttl_secs).invoke_async(&mut conn).await?;
        if result == 1 { self.bloom_filter.insert(nonce); }
        Ok(result == 1)
    }

    pub async fn verify_merkle_nonce_bytes(
        &self,
        nonce: &[u8; 16],
        proof_bytes: &[u8],
        root: &[u8; 32],
    ) -> Result<bool> {
        let _ = (nonce, proof_bytes, root);
        Err(ActError::ProtocolError("Binary Merkle proof decoding not available".into()))
    }
}

// ============================================================================
// Server API Handlers
// ============================================================================

#[cfg(feature = "server")]
pub mod handlers {
    use super::*;
    use crate::epoch_refresh::{RefreshProof, RefreshResponse, verify_refresh};
    use crate::master_mint::{MasterMintRequest, MasterMintServer};
    use blstrs::G1Projective;
    use crate::spend::{HiddenSpendProof, SpendProof, SpendResponse, verify_hidden_spend, verify_spend};
    use crate::setup::{Generators, ServerKeys};
    use crate::types::{CompressedG1, Scalar};
    use crate::hash::compute_h_ctx;
    use blstrs::G1Affine;
    use rand::thread_rng;
    use bincode;

    pub struct AppState {
        pub generators: Generators,
        pub keys: ServerKeys,
        pub h_ctx: Scalar,
        pub nullifier_mgr: NullifierManager,
        pub idempotency_cache: IdempotencyCache,
        pub nonce_mgr: NonceManager,
        pub config: ServerConfig,
    }

    impl AppState {
        pub fn new(redis_client: Client, config: ServerConfig, keys: ServerKeys) -> Self {
            let generators = Generators::new();
            let h_ctx = compute_h_ctx(
                "act-service",
                &keys.pk_master,
                &keys.pk_daily,
                &generators,
            );
            Self {
                generators,
                keys,
                h_ctx,
                nullifier_mgr: NullifierManager::new(redis_client.clone(), config.clone()),
                idempotency_cache: IdempotencyCache::new(redis_client.clone(), config.idempotency_ttl_secs),
                nonce_mgr: NonceManager::new(redis_client, config.nonce_ttl_secs, &config),
                config,
            }
        }
    }

    pub async fn handle_master_mint(
        state: &AppState,
        request: MasterMintRequest,
        // Ownership public key loaded from the server's subscription registry.
        // Do not pass `request.x_public_key` here unless it has already been
        // authenticated against that registry.
        registered_x_public_key: G1Projective,
        c_max: u32,
        e_max: u64,
    ) -> Result<(CompressedG1, Scalar, Scalar)> {
        let mut rng = thread_rng();
        let (a_sub, e_sub, s_prime) = MasterMintServer::issue_bound_to_registered_key(
            &mut rng,
            &request,
            registered_x_public_key,
            c_max,
            e_max,
            &state.generators,
            &state.keys,
            state.h_ctx,
        )?;
        Ok((CompressedG1::from_affine(G1Affine::from(a_sub)), e_sub, s_prime))
    }

    pub async fn handle_refresh(
        state: &AppState,
        proof: RefreshProof,
    ) -> Result<RefreshResponse> {
        // 1. Capture request time and canonical digest.  Do not return from the
        // optional fast idempotency cache before re-checking the authoritative
        // nullifier state: a cache replay can otherwise outlive the formal epoch
        // acceptance window.  The Redis finalizer below is the only replay path.
        let now = now_unix()?;
        let digest = proof.statement_digest(state.config.current_epoch, now);

        // 2. Verify the proof before mutating nullifier state.  Burning the
        //    nullifier before proof verification lets an attacker lock an honest
        //    user out by submitting the user's NT with garbage ZK data.
        let n_t_compressed = CompressedG1::from_affine(G1Affine::from(proof.n_t));
        let generators = state.generators.clone();
        let pk_master = state.keys.pk_master;
        let keys = state.keys.clone();
        let h_ctx = state.h_ctx;
        let current_epoch = state.config.current_epoch;
        let response = tokio::task::spawn_blocking(move || {
            let mut rng = rand::thread_rng();
            verify_refresh(&proof, current_epoch, now, &generators, &pk_master, &keys, h_ctx, &mut rng)
        })
        .await
        .map_err(|e| ActError::ProtocolError(format!("Blocking task panicked: {e}")))?
        ?;

        // 3. Atomically finalize `(NT, digest) -> response`.  If a racing
        //    duplicate finalized first, return its stored response instead of
        //    the freshly generated one.  If the same NT is paired with a
        //    different digest, reject.
        let response_bytes = bincode::serialize(&response)
            .map_err(|_| ActError::ProtocolError("Failed to serialize refresh response".into()))?;
        let finalized = state.nullifier_mgr
            .finalize_refresh_response(&n_t_compressed, &digest, &response_bytes)
            .await?;
        let final_bytes = match finalized {
            FinalizeOutcome::Committed(bytes) | FinalizeOutcome::Replayed(bytes) => bytes,
            FinalizeOutcome::Conflict => {
                return Err(ActError::VerificationFailed("Epoch nullifier already used by a different request".into()));
            }
        };
        let final_response: RefreshResponse = bincode::deserialize(&final_bytes)
            .map_err(|_| ActError::ProtocolError("Failed to deserialize finalized refresh response".into()))?;

        Ok(final_response)
    }

    pub async fn handle_spend(
        state: &AppState,
        proof: SpendProof,
        nonce: &[u8; 16],
        merkle_proof: Option<MerkleProof>,
        merkle_root: Option<[u8; 32]>,
    ) -> Result<SpendResponse> {
        // 1. Capture request time and canonical digest.  Authoritative replay
        //    comes only from the atomic spend finalizer below, not from the
        //    optional fast idempotency cache.
        let now = now_unix()?;
        let digest = proof.statement_digest(nonce, now, state.config.current_epoch);

        // 2. Explicitly reject k_cur == 0
        if proof.k_cur.is_zero() {
            return Err(ActError::VerificationFailed("k_cur is zero".into()));
        }

        // 3. Verify the proof before consuming nonce/nullifier state.  Otherwise
        //    an invalid proof can burn a nonce or spend nullifier and cause a
        //    denial of service against honest retries.
        let nonce_copy = *nonce;
        let spend_nullifier = proof.k_cur;
        let spend_epoch = proof.t_issue;
        let generators = state.generators.clone();
        let pk_daily = state.keys.pk_daily;
        let keys = state.keys.clone();
        let h_ctx = state.h_ctx;
        let current_epoch = state.config.current_epoch;
        let response = tokio::task::spawn_blocking(move || {
            let mut rng = rand::thread_rng();
            verify_spend(&proof, current_epoch, now, &nonce_copy, &generators, &pk_daily, &keys, h_ctx, &mut rng)
        })
        .await
        .map_err(|e| ActError::ProtocolError(format!("Blocking task panicked: {e}")))?
        ?;

        // 4. For high-privacy mode, verify Merkle membership against the
        //    current server-published root.  Do not consume the nonce here; the
        //    finalizer below consumes nonce and spend nullifier atomically.
        if let (Some(mproof), Some(root)) = (merkle_proof, merkle_root) {
            if !state.nonce_mgr.verify_merkle_nonce_membership_only(nonce, &mproof, &root).await? {
                return Err(ActError::VerificationFailed("Invalid high-privacy nonce proof".into()));
            }
        }

        // 5. Atomically commit spend nullifier, nonce, digest, and response.
        let response_bytes = bincode::serialize(&response)
            .map_err(|_| ActError::ProtocolError("Failed to serialize spend response".into()))?;
        let finalized = state.nullifier_mgr
            .finalize_spend_response(spend_nullifier, spend_epoch, nonce, &digest, &response_bytes)
            .await?;
        let final_bytes = match finalized {
            FinalizeOutcome::Committed(bytes) | FinalizeOutcome::Replayed(bytes) => bytes,
            FinalizeOutcome::Conflict => {
                return Err(ActError::VerificationFailed("Spend nullifier or nonce already used by a different request".into()));
            }
        };
        let final_response: SpendResponse = bincode::deserialize(&final_bytes)
            .map_err(|_| ActError::ProtocolError("Failed to deserialize finalized spend response".into()))?;

        Ok(final_response)
    }

    pub async fn handle_hidden_spend(
        state: &AppState,
        proof: HiddenSpendProof,
        nonce: &[u8; 16],
        merkle_proof: Option<MerkleProof>,
        merkle_root: Option<[u8; 32]>,
    ) -> Result<SpendResponse> {
        // 1. Capture request time and canonical hidden-spend digest.  As above,
        //    do not replay from the optional fast cache before authoritative
        //    state validation.
        let now = now_unix()?;
        let digest = proof.statement_digest(nonce, now, state.config.current_epoch);

        if proof.k_cur.is_zero() {
            return Err(ActError::VerificationFailed("k_cur is zero".into()));
        }

        // 2. Verify proof before consuming nonce/nullifier state.
        let nonce_copy = *nonce;
        let spend_nullifier = proof.k_cur;
        let spend_epoch = proof.t_issue;
        let generators = state.generators.clone();
        let pk_daily = state.keys.pk_daily;
        let keys = state.keys.clone();
        let h_ctx = state.h_ctx;
        let current_epoch = state.config.current_epoch;
        let response = tokio::task::spawn_blocking(move || {
            let mut rng = rand::thread_rng();
            verify_hidden_spend(&proof, current_epoch, now, &nonce_copy, &generators, &pk_daily, &keys, h_ctx, &mut rng)
        })
        .await
        .map_err(|e| ActError::ProtocolError(format!("Blocking task panicked: {e}")))?
        ?;

        // 3. Verify high-privacy Merkle membership when used.  Consumption is
        //    deferred to the atomic finalizer below.
        if let (Some(mproof), Some(root)) = (merkle_proof, merkle_root) {
            if !state.nonce_mgr.verify_merkle_nonce_membership_only(nonce, &mproof, &root).await? {
                return Err(ActError::VerificationFailed("Invalid high-privacy nonce proof".into()));
            }
        }

        // 4. Atomically commit spend nullifier, nonce, digest, and response.
        let response_bytes = bincode::serialize(&response)
            .map_err(|_| ActError::ProtocolError("Failed to serialize hidden spend response".into()))?;
        let finalized = state.nullifier_mgr
            .finalize_spend_response(spend_nullifier, spend_epoch, nonce, &digest, &response_bytes)
            .await?;
        let final_bytes = match finalized {
            FinalizeOutcome::Committed(bytes) | FinalizeOutcome::Replayed(bytes) => bytes,
            FinalizeOutcome::Conflict => {
                return Err(ActError::VerificationFailed("Spend nullifier or nonce already used by a different hidden request".into()));
            }
        };
        let final_response: SpendResponse = bincode::deserialize(&final_bytes)
            .map_err(|_| ActError::ProtocolError("Failed to deserialize finalized hidden spend response".into()))?;
        Ok(final_response)
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(all(test, feature = "server"))]
mod tests {
    use super::*;
    use redis::Client;

    #[tokio::test]
    async fn merkle_tree_proof_verification() {
        let nonces: Vec<[u8; 16]> = (0..10)
            .map(|i| {
                let mut n = [0u8; 16];
                n[0..8].copy_from_slice(&(i as u64).to_le_bytes());
                n
            })
            .collect();
        let tree = MerkleTree::build(nonces.clone());
        let root = tree.root();
        let proof = tree.prove(3).unwrap();
        assert!(proof.verify(&root));
        assert_eq!(proof.leaf, nonces[3]);

        let mut bad_proof = proof.clone();
        bad_proof.leaf[0] ^= 1;
        assert!(!bad_proof.verify(&root));
    }

    #[tokio::test]
    async fn bloom_filter_basics() {
        let mut bf = BloomFilter::new(1000, 0.01);
        let item1 = b"test1";
        let item2 = b"test2";
        assert!(!bf.contains(item1));
        bf.insert(item1);
        assert!(bf.contains(item1));
        assert!(!bf.contains(item2));
    }

    #[tokio::test]
    async fn high_privacy_nonce_flow() {
        let config = ServerConfig::default();
        let client = Client::open("redis://127.0.0.1:6379").unwrap();
        let mgr = NonceManager::new(client, 60, &config);
        let (root, count) = mgr.publish_high_privacy_batch(100).await.unwrap();
        assert_eq!(count, 100);

        let inner = mgr.inner.read().await;
        let tree = inner.current_tree.as_ref().unwrap();
        let nonce = tree.leaves[42];
        let proof = tree.prove(42).unwrap();
        drop(inner);

        assert!(mgr.verify_merkle_nonce(&nonce, &proof, &root).await.unwrap());
        assert!(!mgr.verify_merkle_nonce(&nonce, &proof, &root).await.unwrap());
    }
}
