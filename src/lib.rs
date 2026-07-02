//! EBUT + non-transferable Option 1 file-binding integration.
//!
//! This tree keeps EBUT's master/refresh/spend flow and uses only the current
//! file-binding path: fresh per-file bases, same-`x` bridging, revocation-aware
//! expiry proofs, and cache-free Ristretto/Elligator file encoding. Legacy
//! reversible compressed-point/Option-A file-binding code has been removed.

#![cfg_attr(not(feature = "std"), no_std)]
#![warn(unsafe_code)]
#![warn(missing_docs, rust_2018_idioms)]

#[cfg(feature = "std")]
extern crate std;

pub mod error;
pub mod types;
pub mod hash;
pub mod msm;
pub mod setup;
pub mod commitments;
pub mod serde_utils;
#[cfg(feature = "std")]
pub mod bbs_proof;
#[cfg(feature = "std")]
pub mod batched_eq;
#[cfg(feature = "std")]
pub mod master_mint;
#[cfg(feature = "std")]
pub mod epoch_refresh;
#[cfg(feature = "std")]
pub mod spend;
#[cfg(feature = "std")]
pub mod ristretto_elligator_codec;
#[cfg(feature = "std")]
pub mod option1_file_binding;
#[cfg(feature = "std")]
pub mod revocation;
#[cfg(feature = "std")]
pub mod same_x_bridge;
#[cfg(feature = "std")]
pub mod upload;
#[cfg(feature = "std")]
pub mod v3_zkp;
#[cfg(feature = "server")]
pub mod server;

pub use error::{ActError, Result};
pub use types::{CompressedG1, CompressedG2, HexG1, HexG2, HexScalar, Scalar};
pub use setup::{Generators, ServerKeys};
#[cfg(feature = "std")]
pub use bbs_proof::{BbsProof, BbsSignature};
pub use hash::{compute_h_ctx, hash_to_g1, hash_to_scalar};
pub use commitments::{commit, verify_bridge, verify_bridge_single_base};
#[cfg(feature = "std")]
pub use master_mint::{MasterMintClient, MasterMintRequest, MasterMintServer, ProofOfKnowledge};
#[cfg(feature = "std")]
pub use epoch_refresh::{RefreshProof, RefreshProver, RefreshResponse, verify_refresh, verify_refresh_batch};
#[cfg(feature = "std")]
pub use spend::{SpendProof, SpendProver, SpendResponse, verify_spend, verify_spend_batch};

/// Number of BBS+ message generators after non-transferability integration:
/// h0 = signature blinding, h1 = x, h2 = current token secret, h3 = balance,
/// h4 = epoch, h5 = unique Unix Emax.
pub const MESSAGE_GENERATOR_COUNT: usize = 5;

/// The current EBUT BEQ range proof size for balances and expiry deltas.
/// Revocation v1 intentionally uses its own fixed 32-bit domain, documented in
/// `revocation::REVOCATION_DOMAIN_MAX_V1`.
pub const RANGE_PROOF_BITS: usize = 64;

/// Inclusive lower bound for an EBUT v4 expiry/revocation handle.
///
/// The signed-gap revocation proof uses `0` as the left sentinel of the
/// 32-bit open-gap domain, so a real user handle must be strictly greater than
/// zero.
pub const EMAX_HANDLE_MIN_V1: u64 = 1;

/// Inclusive upper bound for an EBUT v4 expiry/revocation handle.
///
/// The revocation domain uses `u32::MAX` as the right sentinel and proves
/// membership in *open* gaps.  Therefore `u32::MAX` itself cannot be a valid
/// hidden user handle.  Unix-second deployments using this v1 revocation layer
/// are valid through 2106-02-07 06:28:14 UTC.
pub const EMAX_HANDLE_MAX_V1: u64 = u32::MAX as u64 - 1;

/// Validate that an expiry/revocation handle is representable in the current
/// 32-bit signed-gap domain and is not one of the public sentinels.
pub fn validate_emax_handle_v1(e_max: u64) -> Result<()> {
    if !(EMAX_HANDLE_MIN_V1..=EMAX_HANDLE_MAX_V1).contains(&e_max) {
        return Err(ActError::ProtocolError(
            "Emax must be inside the v1 open revocation domain: 1 <= Emax < u32::MAX".into(),
        ));
    }
    Ok(())
}
