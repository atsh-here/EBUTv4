# Hidden Spend and Canonical Idempotency Fix

This patch removes the remaining debug-string idempotency path and adds a hidden spend proof.

## Canonical idempotency

`server.rs` no longer uses `format!("{proof:?}")` for refresh/spend idempotency keys. Each proof now exposes canonical statement bytes:

- `RefreshProof::canonical_bytes()`
- `SpendProof::canonical_bytes()`
- `HiddenSpendProof::canonical_bytes()`

The server derives domain-separated idempotency keys from those canonical bytes or their statement digests. This prevents differences in Rust `Debug` formatting from changing the request identity.

The digest intentionally does not include the server's wall-clock `now_unix`; otherwise the same retried request could miss the idempotency cache simply because it arrived one second later. Expiry is still verified by the proof verifier.

## Hidden spend

The existing `SpendProof` remains the exact/unit spend path and still publicly carries `s`.

The new `HiddenSpendProof` hides `s` with a Pedersen commitment:

```text
C_s = s*h3 + r_s*h0
```

The refund commitment is:

```text
K' = x*h1 + k_star*h2 + m*h3 + T*h4 + Emax*h5 + r_star*h0
```

The proof proves the signed current balance relation without revealing `s`:

```text
K' + C_s = x*h1 + k_star*h2 + c_bal*h3 + T*h4 + Emax*h5 + (r_star+r_s)*h0
```

It also proves:

```text
C_m = m*h3 + r_m*h0
C_s - h3 = (s-1)*h3 + r_s*h0
```

with BEQ/Bulletproof range proofs for `m >= 0` and `s >= 1`. Since the current token signs `c_bal`, and the ZK relation enforces `c_bal = m+s`, the user cannot overspend without revealing the spend amount.

## API

- Prove: `SpendProver::prove_hidden(...)`
- Verify: `verify_hidden_spend(...)`
- Server handler with idempotency and nonce/nullifier consumption: `handle_hidden_spend(...)`

Revocation remains v1 32-bit as requested.
