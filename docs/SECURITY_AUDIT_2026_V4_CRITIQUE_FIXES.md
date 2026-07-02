# EBUTv4 critique validation and security-fix pass

This pass addresses the security critique against `EBUTv4_optimized_pass2` while preserving the intentional design boundaries:

- File byte-decodability / selector correctness is **not** enforced; EBUT only proves accountable encryption of group plaintexts. Uploading gibberish is treated as an application/client problem.
- `Emax` remains both the unique per-user expiry and the 32-bit revocation handle. Production servers must enforce global uniqueness for active subscriptions.

## Valid critique items fixed

### 1. Critical hidden-revocation identity-signature bypass

`src/v3_zkp/gap.rs` now rejects identity randomized PS signature points and identity proof commitments before evaluating the pairing equation:

- `sigma1_blind == 0`
- `sigma2_blind == 0`
- `a1 == 0`
- `a2 == 0`
- `a_pair_g2 == 0`
- identity BLS bases / server public-key components

This prevents the vacuous pairing success that could otherwise let an attacker prove a fake broad unsigned interval.

A regression test `identity_blinded_gap_signature_is_rejected` was added.

### 2. BEQ Fiat--Shamir statement binding

`src/batched_eq.rs` now hashes the exact BLS Pedersen bases into both:

- the BEQ Fiat--Shamir challenge, and
- the embedded Bulletproof transcript.

This binds each BEQ proof to the precise BLS statement base pair, preventing transcript splicing across balance, spend, expiry, and other commitments that use different bases.

The default verifier still requires 64-bit range proofs for hidden EBUT values. Smaller public ranges are accepted only through the explicit canonical-x registration verifier.

### 3. Exact-spend transcript ambiguity

`src/spend.rs` now length-prefixes both exact-spend BEQ byte strings before hashing them into the outer exact-spend Fiat--Shamir challenge.

### 4. Canonical `x` enforcement at issuance

`src/master_mint.rs` now includes a `CanonicalXRangeProof` inside `MasterMintRequest`.

The proof decomposes the canonical 31-byte `x` into six public-width limbs:

```text
64 + 64 + 64 + 32 + 16 + 8 = 248 bits
```

For each limb it proves, using BEQ + Bulletproof range proof, that the BLS limb commitment contains a limb in the stated range. The verifier checks that the weighted sum of limb commitments equals:

```text
P_x + R h_0
```

where `R` is the aggregate blinding. This makes master issuance reject arbitrary non-canonical BLS scalars and preserves the cross-curve file-binding claim `X_f = xB_f`.

### 5. Unsafe upload verifier compatibility paths removed from production API

`src/upload.rs` no longer exposes the no-server-challenge upload verifiers by default. They are available only under:

```text
#[cfg(any(test, feature = "unsafe_compat_upload"))]
```

and are renamed with `compat_unsafe_no_server_challenge` plus deprecation warnings. Production code must use the `*_with_server_challenge` APIs.

### 6. Fast idempotency cache removed from the security path

`src/server.rs` handlers no longer return from the fast idempotency cache before authoritative state validation. Replay/idempotency is handled only by the Redis atomic finalizers, matching the formal state model and avoiding stale-cache acceptance around expiry boundaries.

## Critique items intentionally not changed

### File byte-decodability

Accepted as out of scope. The file proof remains an accountable group-encryption audit, not a ZK proof that the group plaintexts decode into a particular byte file.

### `Emax` as unique expiry/revocation handle

Kept by design. The code still enforces the 32-bit non-sentinel domain; the deployment must enforce global uniqueness per active subscription.

## Validation limitation

This environment does not provide `cargo`, `rustc`, or `rustfmt`, so this pass is a static source patch. Run locally:

```bash
cargo fmt
cargo test --all-features
cargo run --release --all-features --bin benchmarks -- --file-size 50000 --confidence 0.90 --bad-fraction 0.10
cargo run --release --all-features --bin benchmarks -- --file-size 1048576 --confidence 0.90 --bad-fraction 0.10
```

Expected benchmark effect: master issuance is now heavier because it carries canonical-x range proof verification. That is intentional; it moves the cross-curve soundness guarantee into issuance rather than assuming honest canonical registration.
