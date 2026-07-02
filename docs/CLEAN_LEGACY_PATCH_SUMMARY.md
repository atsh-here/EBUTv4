# Clean Legacy Patch Summary

This patch removes code that conflicted with the latest EBUTv3 design.

## Removed

- `src/file_binding.rs`
- `pub mod file_binding` from `src/lib.rs`
- legacy upload dependency on `FileCommitment` / `AccountableFileProof`
- legacy benchmark dependency on `create_accountable_file_*`
- obsolete docs about Option-A, compressed-Ristretto bitpack encoding, and hidden-M patches for the legacy path

## Current upload verification

`src/upload.rs` now accepts only Option 1 objects:

- `Option1FileCommitment`
- `Option1FileProof`
- `B_f = derive_upload_option1_file_base(...)`
- `X_f = x B_f`

The verifier recomputes:

1. the EBUT/application context for the file base,
2. the expected Option 1 file base,
3. the exact proof context used by both file proof and same-`x` proof.

The proof is rejected if any of these drift:

- `file_commitment.file_base != expected B_f`
- `file_commitment.file_public_key != X_f`
- `same_x_statement.ristretto_x_base != B_f`
- `same_x_statement.ristretto_x_commitment != X_f`
- caller-supplied proof context differs from verifier-derived context

## Current benchmark

`src/bin/benchmarks.rs` now benchmarks the Option 1 path. It requires the native Elligator codec at runtime for file encryption. Without the codec, the codec fails closed instead of falling back to legacy encoding.

## Expected result

The codebase no longer contains the old compressed-point file-binding module or any Rust imports from it. The only active file-binding module is `option1_file_binding.rs`.
