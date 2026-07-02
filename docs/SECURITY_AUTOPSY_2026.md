# EBUTv3 Security Autopsy and Hardening Patch

This document records the concrete security issues found during the July 2026 code autopsy and the fixes applied in this patch.  It is an engineering audit of the prototype code, not a formal proof or third-party cryptographic audit.

## Fixed in this patch

### 1. Upload file key was linkable across redemptions

**Problem.** `upload.rs` verified the same-x bridge against `RISTRETTO_BASEPOINT_POINT`, making the file encryption key `X_file = xG` with a fixed public base.  The same user would publish the same `xG` across uploads, so redemptions could be linked.

**Fix.** The verifier now requires the same-x Ristretto statement to use the fresh context-derived file/session base:

```text
B_f = derive_upload_option1_file_base(...)
X_f = x B_f
```

and rejects proofs where `ristretto_x_base != binding_generator`, `ristretto_x_commitment != encryption_public_key`, or the carried `binding_tag` is inconsistent with `encryption_public_key`.

### 2. Revocation range proof leaked coarse hidden-gap information

**Problem.** `v3_zkp::prover` selected `range_bits` from the secret distances `Emax-left-1` and `right-Emax-1`.  Because `range_bits` is public in the proof, it leaked whether both hidden distances fit in 32 bits.

**Fix.** Revocation non-membership now uses a fixed public `REVOCATION_RANGE_BITS = 32`, consistent with the declared `u32::MAX` revocation domain.

### 3. Revocation Bulletproof transcript was under-bound

**Problem.** The revocation range proof used only `Transcript::new(b"aggregated_diffs")`.  That allowed the range proof to be detached from the exact revocation context, server key, BLS bases, hidden Emax commitments, endpoint commitments, and diff commitments.

**Fix.** Added `revocation_range_transcript(...)`, binding:

- `gap_ctx`
- revocation server public key components
- BLS value and blinding bases
- user Ristretto/BLS Emax commitments
- hidden endpoint Ristretto/BLS commitments
- diff commitments
- fixed range size

The prover and verifier now use the same transcript.

### 4. v3 cross-curve equality did not bind caller-supplied BLS bases

**Problem.** `v3_zkp::batched_eq` supported caller-supplied BLS bases but did not include those bases in its batching coefficient hash or Fiat-Shamir challenge.  Since the bases are part of the statement, they must be bound into the transcript.

**Fix.** The gamma hash and equality challenge now include `bls_value_base` and `bls_blind_base`.

### 5. EBUT BEQ proof leaked whether hidden values fit in a smaller range

**Problem.** `src/batched_eq.rs` used 32-bit Bulletproofs whenever the hidden value fit in `u32`, and 64-bit otherwise.  Proof size therefore leaked a coarse predicate about hidden balances/expiry deltas.

**Fix.** EBUT BEQ now uses fixed 64-bit range proofs (`BEQ_RANGE_BITS = 64`) for all hidden values.

### 6. Server burned nullifiers/nonces before proof verification

**Problem.** `server.rs` inserted epoch nullifiers, consumed spend nonces, and inserted spend nullifiers before the expensive ZK proof had been verified.  An attacker could submit a valid-looking public nullifier/nonce with invalid ZK data and burn state, locking out an honest user.

**Fix.** Refresh and spend handlers now verify the proof first, then commit nonce/nullifier state.  This prevents invalid proofs from consuming state.  A racing duplicate can still lose the post-verification insert and be discarded; a production deployment should replace this with a single Lua/scripted atomic "verify digest / insert / response record" finalization if strict idempotent retry semantics are required.

### 7. Out-of-domain revocation entries were not filtered

**Problem.** `SignedRevocationList::sign_blacklist` accepted blacklist entries above the declared revocation domain.

**Fix.** It now retains only values `<= REVOCATION_DOMAIN_MAX_V1` before sorting/deduplicating.

## Still not production-final

### A. Revocation context should include a blacklist root

The current `gap_ctx` binds app, policy, server key id, and list version.  This prevents stale-list replay only if the server never reuses a version for a changed blacklist.  Production should bind a canonical root of the sorted blacklist or signed-gap list:

```text
gapCtx = H(app_id, policy_id, server_key_id, revocation_list_version, blacklist_root, domain_bits)
```

### B. GT serialization in `v3_zkp::gap` is not canonical

`gt_bytes()` uses `format!("{:?}", gt)`.  This is unsuitable for a stable wire protocol.  Replace it with canonical serialization from a pairing library that exposes `Gt` bytes, or restructure the protocol so the challenge hashes only canonical G1/G2 inputs and a canonical encoding of the target GT element.

### C. Zero-context v3 helper APIs remain for tests

Functions like `create_non_membership_proof_timed(...)` and `verify_non_membership_proof_timed(...)` default to `gap_ctx = 0`.  They are useful for legacy tests but should not be exposed to application code.  Production call sites must use the context-bound variants.

### D. Legacy file-binding path removed

The old reversible compressed-Ristretto / Option-A path has been removed from the active crate. Upload verification now uses `option1_file_binding.rs` end-to-end and rejects fixed-base file keys.

### E. Revocation is not enforced by the generic server handlers

The upload path has revocation-aware verification, but the plain `handle_refresh`/`handle_spend` server handlers still do not require a revocation proof.  If revocation is mandatory, the API layer must either remove those endpoints or add revocation proof parameters and call the revocation verifier.

### F. Idempotency cache is not the formal atomic finalize model

The code now avoids burning state on invalid proofs, but it still does not implement the full formal model where `(nullifier, statement_digest, response)` is committed atomically and duplicate identical requests return exactly the same stored response.  Use Redis Lua transactions or another linearizable store for production.

### G. External Elligator codec is native/unsafe FFI

`ristretto_elligator_codec.rs` fails closed when the native codec is unavailable, which is good.  But the native FFI boundary and vendored C library still require independent review, pinned hashes, reproducible builds, and supply-chain controls.

