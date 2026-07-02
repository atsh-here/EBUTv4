# EBUT v4 Option 1 file-accountability optimization pass

This revision keeps the same public cryptographic statement:

```text
C1_b      = r_b B_f
C2_bj     = M_bj + r_b X_f
K_bj      = M_bj + s_bj H_f
selector  = Enc_{H(r_b X_f)}(tau_bj)
proof: C2_bj - K_bj = r_b X_f - s_bj H_f
```

No verifier-side trust or security assumption is weakened.  The changes are performance-only and measurement-only except for making the audit policy explicit.

## Audit policy

The code now treats the 100 KiB boundary as a hard policy boundary:

- `file_size <= 100 KiB`: challenge every encrypted block, i.e. full audit.
- `file_size > 100 KiB`: statistical audit using target detection confidence and assumed minimum corrupt fraction.

The benchmark now prints both the confidence and the assumed minimum bad-block fraction, because a confidence number by itself is not meaningful.  The default remains 90% confidence against at least 10% corrupted blocks.

## Optimizations

### 1. CSPRNG expansion per block

The previous encryption path sampled fresh randomness from the caller RNG for every block scalar and every point blinding.  On many systems this means many `OsRng` calls and synchronization overhead.  The new path samples one 256-bit seed per file block, then expands it with SHA-512 domain separation into:

- the block ElGamal scalar `r_b`; and
- every per-point Pedersen blinding `s_bj`.

Conditioned on the block seed being secret and uniformly random, the derived scalars are random-oracle outputs.  The verifier never sees the seed, and the public statement is unchanged.

### 2. Parallel block encryption

File blocks are independent.  After the block seeds are sampled sequentially, block encoding, ElGamal encryption, Pedersen commitment generation, selector encryption, and leaf hashing run through Rayon over the block list.  This is safe because there is no shared mutable cryptographic state in the parallel region.

### 3. Variable-time MSM for public audit aggregation

The batch audit statement aggregation now uses `RistrettoPoint::vartime_multiscalar_mul` for the public Fiat--Shamir coefficients and public ciphertext/commitment points.  This avoids one scalar multiplication per challenged point.  It is safe because these scalars are public transcript-derived coefficients, not witness secrets.

Witness-dependent response calculations still use scalar arithmetic and fixed ordinary scalar multiplications where needed; no witness scalar is moved into a variable-time MSM.

### 4. Benchmark decomposition

The benchmark now separates:

- block-seed derivation;
- parallel encode + ElGamal + Pedersen commitment generation;
- Merkle-root construction;
- challenge-index derivation;
- Merkle tree construction for openings;
- opening collection;
- batch Sigma proof generation;
- expected challenge derivation;
- Merkle path verification; and
- batch Sigma verification.

This is intended to prevent misleading high-level numbers like “file audit took X ms” without showing the actual bottleneck.

## Remaining optimization targets

The file layer is still naturally heavier than normal AEAD file encryption because every payload point becomes a public group ciphertext and the audit proof is a group equation.  Further safe improvements would require one of:

- a precomputed fixed-base table for per-file `H_f` if `curve25519-dalek-ng` exposes a constant-time fixed-base table API compatible with variable bases;
- a larger per-block payload if the Elligator codec supports it without weakening reversibility;
- a separate production AEAD path plus accountability commitments instead of full point-level ElGamal ciphertexts; or
- a streaming manifest format that avoids keeping all ciphertext blocks and witnesses resident in memory for very large files.
