//! Upload-level composition for EBUT spend + Option 1 file binding.
//!
//! This module intentionally uses only the current file-binding design:
//! cache-free Ristretto/Elligator encoding, a fresh per-file base `B_f`, a
//! public file key `X_f = x B_f`, hidden selector metadata, sampled encrypted
//! block verification, and a cross-curve same-`x` bridge.  The legacy
//! compressed-Ristretto reversible/Option-A path has been removed from the
//! public upload verifier.

use blstrs::{G1Projective, G2Projective};
use group::Curve as _;
use curve25519_dalek_ng::ristretto::RistrettoPoint;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};

use crate::error::{ActError, Result};
use crate::option1_file_binding::{
    derive_option1_file_base, verify_option1_file_proof_with_confidence,
    Option1FileCommitment, Option1FileProof,
};
use crate::same_x_bridge::{SameXProof, SameXStatement};
use crate::revocation::{RevocationContext, verify_spend_not_revoked};
use crate::v3_zkp::gap::ServerPublicKey as RevocationServerPublicKey;
use crate::v3_zkp::prover::TimedProof as RevocationProof;
use crate::setup::{Generators, ServerKeys};
use crate::spend::{SpendProof, SpendResponse, verify_spend};
use crate::types::Scalar;

struct HmacSha512 {
    inner: Sha512,
    outer: Sha512,
}

impl HmacSha512 {
    fn new(key: &[u8]) -> Self {
        const BLOCK_LEN: usize = 128;
        let mut key_block = [0u8; BLOCK_LEN];
        if key.len() > BLOCK_LEN {
            key_block[..64].copy_from_slice(&Sha512::digest(key));
        } else {
            key_block[..key.len()].copy_from_slice(key);
        }
        let mut ipad = [0x36u8; BLOCK_LEN];
        let mut opad = [0x5cu8; BLOCK_LEN];
        for i in 0..BLOCK_LEN {
            ipad[i] ^= key_block[i];
            opad[i] ^= key_block[i];
        }
        let mut inner = Sha512::new();
        inner.update(ipad);
        let mut outer = Sha512::new();
        outer.update(opad);
        Self { inner, outer }
    }

    fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    fn finalize_32(mut self) -> [u8; 32] {
        let inner_digest = self.inner.finalize();
        self.outer.update(inner_digest);
        self.outer.finalize()[..32].try_into().expect("hmac-sha512 length")
    }
}

/// Default audit confidence for upload spot-checks.
/// The verifier enforces this count; clients cannot choose a cheaper proof.
pub const DEFAULT_FILE_AUDIT_CONFIDENCE: f64 = 0.90;

/// Derive the audit challenge nonce a production verifier should require after
/// it has received and committed to the file manifest/root.  The server secret
/// prevents the uploader from grinding commitments against known challenge
/// indices; the manifest/root binding prevents challenge reuse across files.
///
/// The recommended two-message upload flow is:
/// 1. client sends EBUT spend proof + file commitment/manifest,
/// 2. server computes this nonce and returns it,
/// 3. client returns the sampled Option 1 proof for exactly that nonce,
/// 4. verifier calls `verify_upload_spend_with_server_challenge*`.
pub fn derive_upload_file_challenge_nonce(
    server_audit_secret: &[u8; 32],
    h_ctx: Scalar,
    current_epoch: u32,
    now_unix: u64,
    revocation_list_version: u64,
    spend_proof: &SpendProof,
    commitment: &Option1FileCommitment,
) -> [u8; 32] {
    let mut mac = HmacSha512::new(server_audit_secret);
    mac.update(b"EBUT:UPLOAD:OPTION1:SERVER-AUDIT-CHALLENGE:V2");
    mac.update(&h_ctx.to_bytes());
    mac.update(&current_epoch.to_le_bytes());
    mac.update(&now_unix.to_le_bytes());
    mac.update(&revocation_list_version.to_le_bytes());
    let spend_bytes = spend_proof.canonical_bytes();
    mac.update(&(spend_bytes.len() as u64).to_le_bytes());
    mac.update(&spend_bytes);
    mac.update(&commitment.file_id);
    mac.update(&commitment.root_hash);
    mac.update(&commitment.num_blocks.to_le_bytes());
    mac.update(&commitment.file_size.to_le_bytes());
    mac.update(commitment.file_base.compress().as_bytes());
    mac.update(commitment.file_public_key.compress().as_bytes());
    mac.update(commitment.commitment_base.compress().as_bytes());
    mac.update(&commitment.server_nonce);
    mac.update(&commitment.file_salt);
    mac.finalize_32()
}

/// Derive the public EBUT/application context used as the `app_id` input for
/// Option 1 file-base derivation.  The actual file base is still derived by
/// `derive_option1_file_base`, but this digest binds that derivation to the
/// EBUT spend epoch, wall-clock validation time, expiry, and revocation-list
/// version.
fn write_g1_to_hash(h: &mut Sha512, p: G1Projective) {
    h.update(p.to_affine().to_compressed().as_ref());
}

/// Derive a public, unlinkability-safe digest of the spend statement for upload
/// file-base derivation.  This deliberately uses Pedersen commitments/proof
/// nullifiers, not the raw hidden `Emax` value.
pub fn derive_upload_option1_app_context(
    h_ctx: Scalar,
    current_epoch: u32,
    now_unix: u64,
    spend_proof: &SpendProof,
    revocation_list_version: u64,
) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(b"EBUT:UPLOAD:OPTION1:APP-CONTEXT:V2");
    h.update(h_ctx.to_bytes());
    h.update(current_epoch.to_le_bytes());
    h.update(now_unix.to_le_bytes());
    h.update(revocation_list_version.to_le_bytes());
    h.update(spend_proof.k_cur.to_bytes());
    h.update(spend_proof.t_issue.to_le_bytes());
    h.update(spend_proof.s.to_le_bytes());
    write_g1_to_hash(&mut h, spend_proof.c_delta);
    write_g1_to_hash(&mut h, spend_proof.x_bls_commitment);
    h.finalize()[..32].try_into().expect("sha512 length")
}

/// Derive the fresh unlinkable file base `B_f` expected by the upload verifier.
///
/// This is the only accepted file-key base for uploads:
///
/// ```text
/// B_f = H_G("EBUT:OPTION1:FILE-BASE", app_context, policy_id,
///           server_nonce, file_salt, file_id)
/// X_f = x B_f
/// ```
///
/// The server nonce and file salt are carried in `Option1FileCommitment`.  The
/// verifier recomputes this value, so clients cannot choose a free generator or
/// silently fall back to the removed fixed-base legacy design.
pub fn derive_upload_option1_file_base(
    h_ctx: Scalar,
    current_epoch: u32,
    now_unix: u64,
    spend_proof: &SpendProof,
    commitment: &Option1FileCommitment,
    revocation_list_version: u64,
) -> RistrettoPoint {
    let app_context = derive_upload_option1_app_context(
        h_ctx,
        current_epoch,
        now_unix,
        spend_proof,
        revocation_list_version,
    );
    derive_option1_file_base(
        &app_context,
        b"EBUT:UPLOAD:OPTION1:FILE-POLICY:V1",
        &commitment.server_nonce,
        &commitment.file_salt,
        &commitment.file_id,
    )
}

/// Derive the exact context bytes that must be used by both the Option 1 file
/// proof and the cross-curve same-`x` bridge.
///
/// This prevents proof splicing: the same-x proof, the file audit proof, and the
/// stored file commitment are bound to the same EBUT epoch/time/expiry,
/// revocation list version, file root, and Option 1 public keys.
pub fn derive_upload_option1_proof_context(
    h_ctx: Scalar,
    current_epoch: u32,
    now_unix: u64,
    spend_proof: &SpendProof,
    commitment: &Option1FileCommitment,
    revocation_list_version: u64,
) -> Vec<u8> {
    let mut h = Sha512::new();
    h.update(b"EBUT:UPLOAD:OPTION1:PROOF-CONTEXT:V2");
    h.update(h_ctx.to_bytes());
    h.update(current_epoch.to_le_bytes());
    h.update(now_unix.to_le_bytes());
    h.update(revocation_list_version.to_le_bytes());
    h.update(spend_proof.k_cur.to_bytes());
    h.update(spend_proof.t_issue.to_le_bytes());
    h.update(spend_proof.s.to_le_bytes());
    write_g1_to_hash(&mut h, spend_proof.c_delta);
    write_g1_to_hash(&mut h, spend_proof.x_bls_commitment);
    h.update(commitment.file_id);
    h.update(commitment.root_hash);
    h.update(commitment.num_blocks.to_le_bytes());
    h.update(commitment.file_size.to_le_bytes());
    h.update((commitment.point_payload_size as u64).to_le_bytes());
    h.update((commitment.points_per_block as u64).to_le_bytes());
    h.update(commitment.encoding_version.to_le_bytes());
    h.update(commitment.file_base.compress().as_bytes());
    h.update(commitment.file_public_key.compress().as_bytes());
    h.update(commitment.commitment_base.compress().as_bytes());
    h.update(commitment.server_nonce);
    h.update(commitment.file_salt);
    let digest = h.finalize();
    let mut out = Vec::with_capacity(64 + digest.len());
    out.extend_from_slice(b"EBUT:UPLOAD:OPTION1:PROOF-CONTEXT:V2");
    out.extend_from_slice(&digest);
    out
}

/// Public tag used by the Ristretto Option 1 file-binding proof.
///
/// `binding_generator` is `B_f`, and `encryption_public_key` is the official
/// file public key `X_f = x B_f`.  `binding_tag` is retained as a compatibility
/// name for higher-level callers, but it must equal `encryption_public_key`.
#[derive(Clone, Debug)]
pub struct FileBindingTag {
    /// Fresh per-file/session base `B_f`.
    pub binding_generator: RistrettoPoint,
    /// Compatibility alias for `X_f`; must equal `encryption_public_key`.
    pub binding_tag: RistrettoPoint,
    /// Official file encryption public key `X_f = x B_f`.
    pub encryption_public_key: RistrettoPoint,
}

/// Full upload proof object using the current Option 1 file-binding path.
#[derive(Clone, Debug)]
pub struct UploadSpendProof {
    /// EBUT spend/refund proof.
    pub spend_proof: SpendProof,
    /// Client spend nonce already bound into the EBUT spend proof.
    pub nonce: [u8; 16],
    /// Option 1 encrypted-file commitment.
    pub file_commitment: Option1FileCommitment,
    /// Server-provided unpredictable challenge nonce, issued only after the
    /// verifier has seen/bound the file commitment/root. This prevents the
    /// uploader from choosing indices that avoid corrupted blocks.
    pub file_challenge_nonce: [u8; 32],
    /// Option 1 hidden-plaintext sampled file proof.
    pub file_proof: Option1FileProof,
    /// Public `B_f`/`X_f` tag for the file key.
    pub file_binding: FileBindingTag,
    /// Same-`x` statement tying EBUT's hidden BLS `x` commitment to `X_f=xB_f`.
    pub same_x_statement: SameXStatement,
    /// Cross-curve same-`x` proof.
    pub same_x_proof: SameXProof,
    /// Context bytes bound into the same-x and Option 1 file proofs.  The
    /// verifier recomputes the exact expected bytes and rejects mismatches.
    pub same_x_context: Vec<u8>,
}

#[allow(clippy::too_many_arguments)]
fn verify_upload_spend_inner<R: RngCore + CryptoRng>(
    proof: &UploadSpendProof,
    current_epoch: u32,
    now_unix: u64,
    revocation_list_version: u64,
    expected_file_challenge_nonce: Option<[u8; 32]>,
    generators: &Generators,
    pk_daily: &G2Projective,
    keys: &ServerKeys,
    h_ctx: Scalar,
    rng: &mut R,
) -> Result<SpendResponse> {
    // 1. EBUT spend/rate-limit/balance proof.
    let response = verify_spend(
        &proof.spend_proof,
        current_epoch,
        now_unix,
        &proof.nonce,
        generators,
        pk_daily,
        keys,
        h_ctx,
        rng,
    )?;

    // 2. Recompute and enforce the fresh Option 1 file base.
    let expected_base = derive_upload_option1_file_base(
        h_ctx,
        current_epoch,
        now_unix,
        &proof.spend_proof,
        &proof.file_commitment,
        revocation_list_version,
    );
    if proof.file_commitment.file_base != expected_base
        || proof.file_binding.binding_generator != proof.file_commitment.file_base
        || proof.file_binding.encryption_public_key != proof.file_commitment.file_public_key
        || proof.file_binding.binding_tag != proof.file_commitment.file_public_key
    {
        return Err(ActError::VerificationFailed("Option 1 file key is not bound to EBUT/file context".into()));
    }

    // 3. Recompute proof context and reject caller-supplied context drift.
    let expected_context = derive_upload_option1_proof_context(
        h_ctx,
        current_epoch,
        now_unix,
        &proof.spend_proof,
        &proof.file_commitment,
        revocation_list_version,
    );
    if proof.same_x_context != expected_context {
        return Err(ActError::VerificationFailed("upload proof context mismatch".into()));
    }

    // 4. The same-x BLS commitment must be the one proven inside the EBUT spend proof.
    if proof.same_x_statement.bls_x_base != generators.h[1]
        || proof.same_x_statement.bls_blind_base != generators.h[0]
        || proof.same_x_statement.bls_x_commitment != proof.spend_proof.x_bls_commitment
    {
        return Err(ActError::VerificationFailed("same-x BLS statement does not match EBUT spend proof".into()));
    }

    // 5. The same-x proof must link EBUT's hidden x to the fresh file/session
    //    base B_f, not to a fixed global Ristretto base.
    if proof.same_x_statement.ristretto_x_base != proof.file_commitment.file_base
        || proof.same_x_statement.ristretto_x_commitment != proof.file_commitment.file_public_key
        || proof.same_x_statement.ristretto_x_commitment != proof.file_binding.encryption_public_key
    {
        return Err(ActError::VerificationFailed("same-x statement does not match fresh Option 1 file key".into()));
    }

    // 6. Production upload verification must be tied to a server challenge issued
    //    after the commitment/root was fixed.  A missing expected challenge is
    //    allowed only through legacy compatibility wrappers; new callers should
    //    use the *_with_server_challenge variants below.
    if proof.file_challenge_nonce == [0u8; 32] {
        return Err(ActError::VerificationFailed("zero file challenge nonce is invalid".into()));
    }
    if let Some(expected) = expected_file_challenge_nonce {
        if proof.file_challenge_nonce != expected {
            return Err(ActError::VerificationFailed("file audit challenge nonce was not server-issued for this commitment".into()));
        }
    }

    // 7. Hidden-plaintext Option 1 file proof. This verifies sampled blocks via
    //    K_i = M_i+s_iH and C2_i-K_i = r_iX-s_iH without revealing M_i.
    if !verify_option1_file_proof_with_confidence(
        &proof.file_proof,
        &proof.file_commitment,
        &proof.file_challenge_nonce,
        &expected_context,
        DEFAULT_FILE_AUDIT_CONFIDENCE,
    ) {
        return Err(ActError::VerificationFailed("Option 1 private file-binding proof failed".into()));
    }

    // 7. Cross-curve bridge: BLS commitment to x equals Ristretto X_f=xB_f.
    proof.same_x_proof.verify(&expected_context, &proof.same_x_statement)?;

    Ok(response)
}

/// Unsafe compatibility verifier without revocation.
///
/// This function intentionally remains unavailable in production builds because
/// it accepts proofs without an explicit server-issued file-audit challenge.
/// Exposing it lets uploaders grind file commitments/challenge material.  Use
/// [`verify_upload_spend_with_server_challenge`] instead.
#[cfg(any(test, feature = "unsafe_compat_upload"))]
#[deprecated(note = "unsafe compatibility path: use verify_upload_spend_with_server_challenge")]
#[allow(clippy::too_many_arguments)]
pub fn verify_upload_spend_compat_unsafe_no_server_challenge<R: RngCore + CryptoRng>(
    proof: &UploadSpendProof,
    current_epoch: u32,
    now_unix: u64,
    generators: &Generators,
    pk_daily: &G2Projective,
    keys: &ServerKeys,
    h_ctx: Scalar,
    rng: &mut R,
) -> Result<SpendResponse> {
    verify_upload_spend_inner(proof, current_epoch, now_unix, 0, None, generators, pk_daily, keys, h_ctx, rng)
}

/// Production-safe upload verifier without revocation: requires the exact
/// server-issued challenge nonce for this committed file manifest.
#[allow(clippy::too_many_arguments)]
pub fn verify_upload_spend_with_server_challenge<R: RngCore + CryptoRng>(
    proof: &UploadSpendProof,
    current_epoch: u32,
    now_unix: u64,
    expected_file_challenge_nonce: [u8; 32],
    generators: &Generators,
    pk_daily: &G2Projective,
    keys: &ServerKeys,
    h_ctx: Scalar,
    rng: &mut R,
) -> Result<SpendResponse> {
    verify_upload_spend_inner(
        proof, current_epoch, now_unix, 0, Some(expected_file_challenge_nonce),
        generators, pk_daily, keys, h_ctx, rng,
    )
}

/// Unsafe compatibility verifier with revocation but without a server-issued
/// file-audit challenge.  Disabled by default for production builds.
#[cfg(any(test, feature = "unsafe_compat_upload"))]
#[deprecated(note = "unsafe compatibility path: use verify_upload_spend_with_revocation_and_server_challenge")]
#[allow(clippy::too_many_arguments)]
pub fn verify_upload_spend_with_revocation_compat_unsafe_no_server_challenge<R: RngCore + CryptoRng>(
    proof: &UploadSpendProof,
    current_epoch: u32,
    now_unix: u64,
    generators: &Generators,
    pk_daily: &G2Projective,
    keys: &ServerKeys,
    h_ctx: Scalar,
    revocation_ctx: &RevocationContext,
    revocation_proof: &RevocationProof,
    revocation_pk: &RevocationServerPublicKey,
    emax_ristretto_commitment: RistrettoPoint,
    rng: &mut R,
) -> Result<SpendResponse> {
    if revocation_ctx.now_unix != now_unix {
        return Err(ActError::VerificationFailed("revocation context time does not match upload time".into()));
    }
    let response = verify_upload_spend_inner(
        proof,
        current_epoch,
        now_unix,
        revocation_ctx.revocation_list_version,
        None,
        generators,
        pk_daily,
        keys,
        h_ctx,
        rng,
    )?;
    verify_spend_not_revoked(
        revocation_ctx, revocation_proof, revocation_pk, &proof.spend_proof, generators, emax_ristretto_commitment,
    )?;
    Ok(response)
}

/// Production-safe upload verifier with revocation and a required server-issued
/// file-audit challenge nonce.
#[allow(clippy::too_many_arguments)]
pub fn verify_upload_spend_with_revocation_and_server_challenge<R: RngCore + CryptoRng>(
    proof: &UploadSpendProof,
    current_epoch: u32,
    now_unix: u64,
    expected_file_challenge_nonce: [u8; 32],
    generators: &Generators,
    pk_daily: &G2Projective,
    keys: &ServerKeys,
    h_ctx: Scalar,
    revocation_ctx: &RevocationContext,
    revocation_proof: &RevocationProof,
    revocation_pk: &RevocationServerPublicKey,
    emax_ristretto_commitment: RistrettoPoint,
    rng: &mut R,
) -> Result<SpendResponse> {
    if revocation_ctx.now_unix != now_unix {
        return Err(ActError::VerificationFailed("revocation context time does not match upload time".into()));
    }
    let response = verify_upload_spend_inner(
        proof, current_epoch, now_unix, revocation_ctx.revocation_list_version,
        Some(expected_file_challenge_nonce), generators, pk_daily, keys, h_ctx, rng,
    )?;
    verify_spend_not_revoked(
        revocation_ctx, revocation_proof, revocation_pk, &proof.spend_proof, generators, emax_ristretto_commitment,
    )?;
    Ok(response)
}
