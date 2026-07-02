# EBUT v4 Codebase Hardening Audit

Date: 2026-07-02

This audit pass aligns the Rust implementation with the integrated EBUTv4 paper model: one final token schema, secret-bound non-transferability, hidden unique-`Emax` revocation, atomic server state, production-safe file-audit challenges, and detailed proof-progression benchmarks.

## Scope

Audited modules:

- `src/bbs_proof.rs`
- `src/master_mint.rs`
- `src/epoch_refresh.rs`
- `src/spend.rs`
- `src/revocation.rs`
- `src/v3_zkp/*`
- `src/option1_file_binding.rs`
- `src/upload.rs`
- `src/server.rs`
- `src/bin/benchmarks.rs`

I could not compile or run the crate in the current sandbox because the Rust toolchain (`cargo`, `rustc`, and `rustfmt`) is unavailable here. This report therefore records static-audit findings and code changes. Before merging, run:

```bash
cargo fmt
cargo test --all-features
cargo run --release --all-features --bin benchmarks -- --file-size 1048576 --confidence 0.90
```

## Critical fixes made

### 1. BBS+ disclosed-message binding bug

**Risk:** Critical proof soundness flaw.

The BBS+ proof accepted disclosed messages that were present in the Fiat--Shamir challenge but not algebraically forced into the Schnorr equation. A malicious prover could prove possession of a signature on one message vector while claiming different disclosed values.

**Fix:** In `bbs_proof.rs`, disclosed messages now use the commitment response relation

```text
z_m_i = m_i · z_r1
```

and the verifier rejects any disclosed attribute that does not satisfy that equation. The prover commitment also uses `m_i · rho_r1` for disclosed positions. Hidden positions remain normal randomized witness responses.

### 2. Unique `Emax` domain enforced everywhere

**Risk:** Revocation inconsistency and sentinel endpoint failure.

The paper uses `Emax` as a unique per-user revocation handle inside a 32-bit signed-gap domain. The old tests/benchmarks and some APIs used values outside this domain.

**Fixes:**

- Added `EMAX_HANDLE_MIN_V1 = 1` and `EMAX_HANDLE_MAX_V1 = u32::MAX - 1`.
- Added `validate_emax_handle_v1`.
- Enforced this validation in master issuance, refresh proving, exact spend proving, hidden spend proving, and revocation gap validation.
- Updated invalid benchmark/test constants from `5_000_000_000` to a valid v1 handle.

### 3. Revocation root was recursively self-referential

**Risk:** Stale/broad gap replay and non-canonical signed-list commitments.

`revocation_blacklist_root` included `ctx.blacklist_root` as an input to itself. That makes the list root non-canonical and prevents clean verification of list contents.

**Fix:** The root now commits to app id, policy id, server key id, list version, domain bits, and sorted unique blacklisted handles only. It explicitly excludes `ctx.blacklist_root` from its input.

### 4. Server state now has atomic finalizers

**Risk:** Race/crash double-spend or retry inconsistency.

The previous server flow verified a proof, consumed nonce state, committed nullifier state, and cached the response as separate operations. If a server crashed or two requests raced between those operations, the implementation no longer matched the formal `F_state` model.

**Fixes in `server.rs`:**

- Added `FinalizeOutcome`.
- Added `NullifierManager::finalize_refresh_response`.
- Added `NullifierManager::finalize_spend_response`.
- Implemented both with Redis Lua scripts.
- Refresh finalization atomically stores `(NT, digest) -> response`.
- Spend finalization atomically stores `(k_cur, nonce, digest) -> response` and consumes the nonce.
- Handlers now verify proofs before mutating state and use the atomic finalizers as the security-critical state. The old idempotency cache is only a fast replay cache.

### 5. High-privacy nonce root binding

**Risk:** Client-chosen Merkle root / non-authoritative nonce membership.

The compatibility high-privacy nonce verifier could accept a client-provided root without requiring it to be the server's currently published root.

**Fixes:**

- Added `verify_merkle_nonce_membership_only`, which requires `expected_root` to equal the server's current root and verifies the Merkle path without consuming the nonce.
- Spend handlers now use membership-only verification and let the atomic spend finalizer consume the nonce together with the spend nullifier.
- The compatibility `verify_merkle_nonce` now also uses Redis `SETEX` and a SHA-256-domain-separated Bloom filter.

### 6. File audit challenge bound to the committed manifest

**Risk:** Uploader could grind or choose challenge indices if the challenge was not server-issued after the file commitment/root was fixed.

**Fixes in `upload.rs`:**

- Added `derive_upload_file_challenge_nonce(server_audit_secret, ..., spend_proof, file_commitment)`.
- Added production-safe verifiers:
  - `verify_upload_spend_with_server_challenge`
  - `verify_upload_spend_with_revocation_and_server_challenge`
- Both require the proof's `file_challenge_nonce` to equal the server-derived expected nonce.
- The old wrappers remain for compatibility but are not the recommended production path.

### 7. File proof challenge indices are commitment-bound

**Risk:** Reusing a challenge nonce across different files or roots could make sampled block proofs ambiguous.

**Fixes in `option1_file_binding.rs`:**

- Challenge index derivation now hashes the challenge nonce together with file id, Merkle root, number of blocks, file size, `B_f`, `X_f`, and challenge count.
- Verification rejects empty proofs, duplicate challenge indices, out-of-range block indices, and mismatched expected indices.

### 8. File commitment shape validation

**Risk:** Empty files, identity bases, malformed block geometry, and inconsistent `file_size/num_blocks` could create edge cases outside the proof model.

**Fixes:**

- Empty files are rejected with `Option1FileBindingError::EmptyFile`.
- `file_base`, `file_public_key`, and `commitment_base` must be non-identity points.
- `encoding_version`, `point_payload_size`, `points_per_block`, and `file_size/num_blocks` must match the v4 shape.
- Decryption validates commitment shape before processing ciphertexts.

### 9. File batch transcript includes selector ciphertext length

**Risk:** Transcript ambiguity around hidden Elligator selector metadata.

**Fix:** The batch coefficient transcript now binds selector ciphertext length and bytes for each challenged block.

### 10. Benchmarks are now proof-progression benchmarks

The benchmark binary now reports detailed timings and sizes for:

- generator setup,
- server key generation,
- context hashing,
- master client PoK generation,
- master server PoK verification + blind BBS+ signing,
- master finalization,
- refresh proof generation,
- refresh verification + daily signing,
- refresh finalization,
- exact spend proof generation,
- exact spend verification + refund signing,
- exact spend finalization,
- hidden spend proof generation,
- hidden spend verification + refund signing,
- hidden spend finalization,
- revocation keygen,
- revocation list root/signing,
- revocation client proof total,
- revocation client proof substeps: BEQ, PS signed-gap proof, range proof,
- revocation verifier substeps: BEQ, PS signed-gap proof, range proof,
- file base derivation,
- file key derivation,
- full file encryption + Merkle root construction,
- file proof context derivation,
- server audit challenge derivation,
- file sampled proof creation,
- file sampled proof verification,
- same-x bridge proof generation,
- same-x bridge verification,
- canonical request/proof sizes,
- encrypted file storage estimates,
- audit proof size,
- throughput and challenged-block rates.

## Remaining security boundaries

1. **No post-quantum claim.** The implementation remains classical: BLS12-381, BBS+, PS-style signatures, Ristretto discrete log, Bulletproofs.

2. **Production upload flow must use server challenges.** The compatibility upload verifiers are preserved for old callers, but production code should always use the `*_with_server_challenge` variants.

3. **Redis is part of the security model for server handlers.** Deployment must use Redis or another datastore that provides equivalent atomic finalization semantics. Splitting nonce/nullifier/retry state across independent non-atomic writes is outside the proof.

4. **Spend recovery is stateful.** Client software must use a durable monotone spend counter or pending-spend journal. This patch does not make client spend recovery stateless.

5. **Native Elligator codec remains a TCB component.** The file-binding code depends on the native codec path being memory-safe and fail-closed. The Rust wrapper rejects malformed outputs, but the native implementation still deserves separate fuzzing and sanitizer review.

6. **Formal proof is not machine-checked.** The code now follows the paper more closely, but it still requires independent cryptographic review and implementation audit before production deployment.
