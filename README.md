# EBUT Storage Integrated Codebase

This repository integrates the current EBUTv3 architecture only:

- non-transferable EBUT tokens carrying the hidden ownership secret `x`,
- epoch-bound refresh and intra-epoch spend/refund,
- expiry through a unique per-user Unix `Emax`,
- hidden-`Emax` revocation via current signed-gap non-membership,
- Option 1 cache-free Ristretto/Elligator file binding,
- BLS12-381 ↔ Ristretto same-`x` equality for upload accountability.

## Current design

The same hidden canonical ownership secret is carried forward:

```text
registered public key -> master token -> daily token -> refund token -> file key
```

The file layer uses fresh per-file/session bases:

```text
B_f = derive_upload_option1_file_base(...)
X_f = x B_f
```

A leaked official file decryption scalar `k` is valid only when:

```text
k B_f = X_f
```

so a valid leaked file key is the same hidden EBUT ownership secret `x`.

## Main modules

- `master_mint.rs`: blind master minting on `(x, cmax, Emax)`.
- `epoch_refresh.rs`: EBUT refresh, epoch nullifier, expiry proof, BLS `x` commitment.
- `spend.rs`: non-transferable spend/refund, balance proof, expiry proof, BLS `x` commitment.
- `revocation.rs`: signed-gap non-membership wrappers for hidden `Emax`.
- `v3_zkp/`: signed-gap, cross-curve equality, and Bulletproof range machinery.
- `option1_file_binding.rs`: current file-binding proof system.
- `ristretto_elligator_codec.rs`: external-codec FFI gate; fail-closed without native codec.
- `same_x_bridge.rs`: cross-curve equality proof for `x`.
- `upload.rs`: EBUT spend + optional revocation + Option 1 file binding + same-`x` composition.

## Removed legacy code

The old reversible compressed-Ristretto / Option-A file-binding path has been removed:

- no `src/file_binding.rs`,
- no `pub mod file_binding`,
- no upload verification using `FileCommitment` / `AccountableFileProof`,
- no benchmark dependency on `create_accountable_file_*`,
- no suffix-search or reverse-cache fallback.

See `docs/LEGACY_REMOVAL.md`.

## External Elligator codec

Normal tests do not link the native codec.  The codec is enabled only when both variables are set:

```bash
export EBUT_ENABLE_EXTERNAL_ELLIGATOR=1
export EBUT_RISTRETTO_ELGAMAL_LIB_DIR="$PWD/vendor/libristretto-elgamal/build/lib"
```

Build the pinned upstream library with:

```bash
sudo apt-get install -y build-essential git libssl-dev libgomp1
./scripts/install_libristretto_elgamal.sh
```

Without the native codec, Option 1 encode/decode returns `ExternalCodecUnavailable`. That is intentional: there is no fake reverse cache and no compressed-point suffix search fallback.

## Test

```bash
cargo clean
cargo test --all-features
```

To benchmark the full Option 1 file path, first enable the native codec, then run:

```bash
cargo run --release --all-features --bin benchmarks -- --file-size 51200
```

## Security notes still tracked

See `docs/SECURITY_AUTOPSY_2026.md` for the remaining audit items, especially canonical `Gt` serialization and production atomicity for nullifier finalization.
