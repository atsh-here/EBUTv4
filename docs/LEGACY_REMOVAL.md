# Legacy File-Binding Removal

This patch removes the old reversible compressed-Ristretto / Option-A file-binding path.

Removed from the active crate:

- `src/file_binding.rs`
- `pub mod file_binding`
- upload verification based on `FileCommitment` / `AccountableFileProof`
- benchmark references to `create_accountable_file_*`
- obsolete docs for suffix-search / bitpack compressed-Ristretto encoding

The only active file-binding path is now Option 1:

- `src/option1_file_binding.rs`
- `src/ristretto_elligator_codec.rs`
- upload verifier checks `Option1FileCommitment` and `Option1FileProof`
- file public key must be `X_f = x B_f` where `B_f` is recomputed from EBUT context and Option 1 nonce/salt data
- proof context is recomputed by the verifier and shared between the file audit proof and the same-`x` proof

Why this was removed:

1. Compressed Ristretto bytes are not a safe arbitrary byte container.
2. The legacy bitpack/suffix-search encoder was not the final Elligator design.
3. The legacy benchmark and upload verifier kept pulling fixed-base and Option-A assumptions back into the codebase.
4. The current architecture requires cache-free decoding, hidden selector metadata, fresh file bases, and same-`x` binding to `X_f=xB_f`.

The external Elligator codec is still fail-closed. Normal tests do not link it unless both:

```bash
export EBUT_ENABLE_EXTERNAL_ELLIGATOR=1
export EBUT_RISTRETTO_ELGAMAL_LIB_DIR=/path/to/vendor/libristretto-elgamal/build/lib
```

are set.
