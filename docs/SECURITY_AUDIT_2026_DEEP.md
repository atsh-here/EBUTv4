# EBUTv3 Deep Security Audit and Hardening Notes

This pass focused on the active EBUTv3 code path after legacy file-binding removal:

- master minting
- epoch refresh
- spend/refund
- Option 1 file binding
- same-x cross-curve bridge
- signed-gap revocation
- server nonce/nullifier/idempotency helpers

This is an engineering audit and patch pass, not a formal proof or third-party review.

## Patched high-impact issues

### 1. Public Emax leakage in SpendProof/upload contexts

`SpendProof` previously carried raw `e_max` publicly and upload file-base/proof contexts mixed it into public derivations. Since `Emax` is also the revocation handle, exposing it at redemption leaks a stable user-specific value.

Patch:

- removed public `SpendProof::e_max`;
- kept `Emax` only in `SpendClient` witness state;
- kept expiry enforcement via `c_delta = (Emax-now)*h5 + r_delta*h0` and the expiry BEQ;
- changed upload contexts to hash public commitments/nullifiers (`k_cur`, `t_issue`, `s`, `c_delta`, `x_bls_commitment`) instead of raw `Emax`.

### 2. Detached same-x bridge

The file same-x proof must use the exact BLS commitment to hidden `x` proven inside the spend proof. A detached fresh BLS commitment would prove a different statement and break accountability binding.

Patch:

- `SpendClient` now exposes `r_x`, the blinder for `spend_proof.x_bls_commitment`;
- benchmark/upload construction uses `spend_proof.x_bls_commitment` and `spend_client.r_x` for the same-x bridge;
- upload verification rejects if the same-x BLS commitment differs from `spend_proof.x_bls_commitment`.

### 3. Master issuance was self-bound, not registry-bound

The old master mint request proved knowledge of an opening to `K_sub`, but the issuance helper did not enforce that the hidden `x` equals the server's registered ownership public key for that subscriber.

Patch:

- `MasterMintRequest` now includes `x_public_key = x*h1`;
- `ProofOfKnowledge` proves the same `x` opens both `K_sub = x*h1 + r*h0` and `x_public_key = x*h1`;
- added `MasterMintServer::issue_bound_to_registered_key`, which compares the request key to the registry key before signing.

Production must call `issue_bound_to_registered_key`, not the lower-level compatibility `issue` helper.

### 4. BBS presentation challenge under-bound to credential schema

The BBS proof challenge did not bind the exact message-vector length and disclosure mask. That makes proofs ambiguous across schemas with similar disclosed values.

Patch:

- challenge now binds `messages.len()`, every disclosure-mask bit, disclosed values, and length-prefixed auxiliary context.

### 5. Revocation stale-list replay hardening

Signed gap proofs must not accept a stale broad interval from a previous blacklist. Binding only to `(left,right)` is not enough.

Patch:

- `ServerSecretKey` now has `yctx` and signs `x + y1*left + y2*right + yctx*gap_ctx`;
- `gap_ctx` now includes app id, policy id, server key id, revocation list version, blacklist root, and public domain bits;
- `SignedRevocationList::sign_blacklist` computes a canonical sorted blacklist root and stores it in the context before signing gaps.

### 6. Revocation range proof privacy leak

Choosing 32-bit vs 64-bit Bulletproof size from hidden gap distances leaks coarse information about where `Emax` lies in the hidden interval.

Patch:

- revocation v1 uses a fixed public 32-bit range domain;
- `range_bits` is verified against the fixed constant.

### 7. Revocation Bulletproof transcript under-bound

The revocation range transcript was formerly just `aggregated_diffs`, which is not enough to prevent proof splicing.

Patch:

- range transcript now binds `gap_ctx`, revocation server key, BLS bases, user Emax commitments, hidden endpoint commitments, diff commitments, and range bits.

### 8. v3 signed-gap proof hashed a GT Debug string

Hashing `format!("{:?}", gt)` is not canonical cryptographic serialization.

Patch:

- replaced the GT debug commitment with a canonical G2 transcript commitment `a_pair_g2 = Y1*r_ea + Y2*r_eb`;
- verification now checks the corresponding pairing equation without hashing a debug string.

### 9. High-privacy nonce Merkle tree lacked domain separation

The server nonce Merkle tree used raw `Sha256(leaf)` and `Sha256(left||right)`, and padded leaves with the all-zero nonce.

Patch:

- leaf hash is now `H("EBUT:NonceMerkle:Leaf:V2", nonce)`;
- internal node hash is `H("EBUT:NonceMerkle:Node:V2", left, right)`;
- padding leaves are domain-separated by index;
- all-zero nonces are rejected and not generated.

## Still-open production items

### Atomic finalization

The server no longer burns nullifiers before proof verification, but the implementation still does not fully implement the formal `(nullifier, statement_digest, response)` atomic finalize operation. Production should use a Redis Lua script or transactional database record that atomically stores the response with the nullifier and returns the same response on exact retries.

### Hidden spend mode

The current spend proof exposes `s`. This is fine for Unit/Exact mode, but Hidden mode is not complete. Hidden mode needs a hidden spend commitment and proof of `m = c_bal - s`, `1 <= s <= c_bal`, without disclosing `s`.

### Revocation domain

Revocation v1 is fixed to `Emax <= u32::MAX`, enough for Unix-second expiries until 2106. If the system needs true u64 expiry handles, revocation must move to a fixed 64-bit domain everywhere rather than dynamically choosing range size.

### Canonical idempotency digest

Server idempotency still hashes `format!("{proof:?}")`. That is better treated as a debug helper, not a production wire digest. Production should use a canonical serialization for refresh/spend statement digests and store `(digest,response)` atomically.

### Native Elligator codec

The Option 1 codec remains fail-closed unless `EBUT_ENABLE_EXTERNAL_ELLIGATOR=1` and the pinned native library path are provided. This is intentional. It prevents accidentally falling back to cache-based or suffix-search encoders.

## Property status after patch

- Long-term `x`: hidden in proofs; no raw `x` is emitted by protocol messages.
- Issuance-to-redemption unlinkability: no static file key; `Emax` no longer public in spend/upload; blind signatures still required for issuance unlinkability.
- Redemption-to-redemption unlinkability: file base `B_f` is fresh per file/session, token spend nullifier is one-use, and `X_f = xB_f` changes with `B_f`.
- Accountability: official file decryption scalar `k` is accepted only when `kB_f = X_f`, hence `k = x` in the prime-order group.
- Expiry: refresh/spend prove nonnegative expiry delta; revocation proof binds to the same hidden `Emax` commitment.
- Rate limit: still depends on deterministic epoch nullifier `N_T = xH_T`, spend nullifier uniqueness, and server atomic finalization.
