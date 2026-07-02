# Deep audit compile fix

The previous deep-audit patch accidentally removed `e_max` from the
`SpendProver::prove(...)` input list while still using it internally as a hidden
witness. `Emax` should be removed only from the public `SpendProof`, not from the
prover's private inputs.

This patch restores `e_max: u64` as a private prover argument:

```rust
SpendProver::prove(..., t_issue, e_max, now_unix, spend_amount, ...)
```

The public spend proof still does not expose raw `Emax`; it exposes the hidden
expiry-delta commitment `c_delta` and proves it is bound to the same signed token
attribute.
