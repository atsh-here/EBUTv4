//! EBUT v4 full-stack proof-progression benchmark runner.
//!
//! Run:
//!   cargo run --release --all-features --bin benchmarks -- --file-size 1048576 --confidence 0.90
//!
//! The output is intentionally split by proof phase rather than only by end-to-end
//! issuance/spend.  This makes it visible whether time is going into BBS+ proof
//! generation, BEQ/range proofs, revocation signed-gap checks, same-x bridging,
//! file encryption, or file-audit sampling.

use std::time::{Duration, Instant};

use curve25519_dalek_ng::ristretto::RistrettoPoint;
use curve25519_dalek_ng::scalar::Scalar as RistrettoScalar;
use rand::rngs::OsRng;

use ebut_storage_integrated::epoch_refresh::{verify_refresh, RefreshProof, RefreshProver};
use ebut_storage_integrated::hash::compute_h_ctx;
use ebut_storage_integrated::master_mint::{MasterMintClient, MasterMintServer};
use ebut_storage_integrated::option1_file_binding::{
    create_option1_file_commitment_auto_timed, create_option1_file_proof_timed,
    expected_option1_challenge_count_with_bad_fraction, verify_option1_file_proof_with_policy_timed,
    Option1FileCommitment, Option1FileProof, OPTION1_BLOCK_PAYLOAD_SIZE,
    OPTION1_DEFAULT_BAD_FRACTION, OPTION1_FILE_ENCODING_V3, OPTION1_FULL_AUDIT_FILE_BYTES,
    OPTION1_POINT_PAYLOAD_SIZE, OPTION1_POINTS_PER_BLOCK,
};
use ebut_storage_integrated::revocation::{
    gap_context_scalar, verify_spend_not_revoked, RevocationContext, SignedRevocationList,
};
use ebut_storage_integrated::same_x_bridge::{CanonicalX, SameXProof, SameXStatement};
use ebut_storage_integrated::setup::{Generators, ServerKeys};
use ebut_storage_integrated::spend::{
    spend_emax_bls_commitment, verify_hidden_spend, verify_spend, HiddenSpendProof, SpendProof,
    SpendProver,
};
use ebut_storage_integrated::upload::{
    derive_upload_file_challenge_nonce, derive_upload_option1_file_base,
    derive_upload_option1_proof_context,
};
use ebut_storage_integrated::v3_zkp::gap::ServerSecretKey as RevocationServerSecretKey;
use ebut_storage_integrated::v3_zkp::prover::verify_non_membership_proof_timed_with_context_and_bases;
use ebut_storage_integrated::Result;

const DEFAULT_FILE_SIZE: usize = 50 * 1024;
const DEFAULT_CONFIDENCE: f64 = 0.90;
const DEFAULT_BAD_FRACTION: f64 = OPTION1_DEFAULT_BAD_FRACTION;

#[derive(Clone, Copy)]
struct Options {
    file_size: usize,
    confidence: f64,
    bad_fraction: f64,
}

fn parse_options() -> Options {
    let mut args = std::env::args().skip(1);
    let mut opts = Options { file_size: DEFAULT_FILE_SIZE, confidence: DEFAULT_CONFIDENCE, bad_fraction: DEFAULT_BAD_FRACTION };
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--file-size" => {
                let v = args.next().expect("--file-size needs a byte count");
                opts.file_size = v.parse::<usize>().expect("--file-size must be an integer byte count");
            }
            "--confidence" => {
                let v = args.next().expect("--confidence needs a value in (0,1)");
                opts.confidence = v.parse::<f64>().expect("--confidence must be a float");
            }
            "--bad-fraction" => {
                let v = args.next().expect("--bad-fraction needs a value in (0,1]");
                opts.bad_fraction = v.parse::<f64>().expect("--bad-fraction must be a float");
            }
            "--help" | "-h" => {
                println!("Usage: benchmarks [--file-size BYTES] [--confidence FLOAT] [--bad-fraction FLOAT]");
                std::process::exit(0);
            }
            other => panic!("unknown argument: {other}"),
        }
    }
    if !opts.confidence.is_finite() || !(0.0..1.0).contains(&opts.confidence) {
        panic!("--confidence must be finite and in (0,1)");
    }
    if !opts.bad_fraction.is_finite() || !(0.0..=1.0).contains(&opts.bad_fraction) {
        panic!("--bad-fraction must be finite and in (0,1]");
    }
    opts
}

fn timed<T>(label: &str, f: impl FnOnce() -> T) -> (T, Duration) {
    let start = Instant::now();
    let out = f();
    let elapsed = start.elapsed();
    println!("{:<56} {:>12.3} ms", label, elapsed.as_secs_f64() * 1000.0);
    (out, elapsed)
}

fn print_header(title: &str) {
    println!("\n{title}");
    println!("{}", "-".repeat(title.len()));
}

fn proof_size_refresh(p: &RefreshProof) -> usize { p.canonical_bytes().len() }
fn proof_size_spend(p: &SpendProof) -> usize { p.canonical_bytes().len() }
fn proof_size_hidden(p: &HiddenSpendProof) -> usize { p.canonical_bytes().len() }
fn proof_size_same_x(p: &SameXProof) -> usize {
    48 + 32 + p.c_bytes.len() + p.z_x_le.len() + 32 + 32
}
fn proof_size_file(p: &Option1FileProof) -> usize {
    bincode::serialize(p).expect("Option1FileProof should serialize").len()
}
fn public_file_ciphertext_size(commitment: &Option1FileCommitment) -> usize {
    // Per block: one C1, up to points_per_block C2 values, up to points_per_block
    // plaintext commitments, plus selector ciphertext and small lengths.  This is
    // intentionally an estimate because Vec length and serialization framing are
    // transport-specific.
    commitment.num_blocks as usize * (32 + commitment.points_per_block * 64 + 16)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("benchmark failed: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let opts = parse_options();
    let mut rng = OsRng;

    print_header("EBUT v4 integrated proof-progression benchmark");
    println!("file_size_bytes: {}", opts.file_size);
    println!("file_audit_confidence: {:.6}", opts.confidence);
    println!("file_audit_assumed_min_bad_fraction: {:.6}", opts.bad_fraction);
    println!("file_full_audit_threshold_bytes: {OPTION1_FULL_AUDIT_FILE_BYTES}");
    println!("point_payload_bytes_per_point: {OPTION1_POINT_PAYLOAD_SIZE}");
    println!("points_per_file_audit_block: {OPTION1_POINTS_PER_BLOCK}");
    println!("payload_bytes_per_file_audit_block: {OPTION1_BLOCK_PAYLOAD_SIZE}");

    let c_max = 100u32;
    let e_max = 4_000_000_000u64;
    let epoch = 1_000u32;
    let now_unix = 1_700_000_000u64;
    let spend_amount = 30u32;
    let nonce_exact = [0xAAu8; 16];
    let nonce_hidden = [0xBBu8; 16];

    print_header("1. System setup");
    let (generators, setup_gen_t) = timed("setup.generators", Generators::new);
    let (keys, setup_key_t) = timed("setup.server_keys", || ServerKeys::generate(&mut rng));
    let (h_ctx, hctx_t) = timed("setup.context_hash", || compute_h_ctx("bench-app", &keys.pk_master, &keys.pk_daily, &generators));

    print_header("2. Master issuance");
    let ((master_client, mint_req), master_begin_t) = timed("master.client_begin.commitment+PoK", || {
        MasterMintClient::begin(&mut rng, c_max, e_max, &generators, h_ctx)
    });
    let canonical_x: CanonicalX = master_client.canonical_x;
    let k_sub = master_client.k_sub;
    let ((a_sub, e_sub, s_prime_sub), master_issue_t) = timed("master.server_verify_PoK+blind_BBS_sign", || {
        MasterMintServer::issue(&mut rng, &mint_req, c_max, e_max, &generators, &keys, h_ctx)
            .expect("master issue")
    });
    let (master_sig, master_finalize_t) = timed("master.client_finalize_signature", || master_client.finalize(a_sub, e_sub, s_prime_sub));

    print_header("3. Epoch refresh proof");
    let ((refresh_client, refresh_proof), refresh_prove_t) = timed("refresh.prove.BBS+BEQ128+expiry", || {
        RefreshProver::prove(
            &mut rng, &master_sig, k_sub, c_max, e_max, epoch, now_unix,
            &generators, &keys.pk_master, h_ctx,
        ).expect("refresh prove")
    });
    let (refresh_response, refresh_verify_t) = timed("refresh.verify+daily_blind_BBS_sign", || {
        verify_refresh(&refresh_proof, epoch, now_unix, &generators, &keys.pk_master, &keys, h_ctx, &mut rng)
            .expect("refresh verify")
    });
    let ((daily_sig, k_daily), refresh_finalize_t) = timed("refresh.client_finalize_daily_token", || refresh_client.finalize(refresh_response));

    print_header("4. Exact spend proof");
    let ((spend_client, spend_proof), spend_prove_t) = timed("spend.exact.prove.BBS+balance+BEQ128", || {
        SpendProver::prove(
            &mut rng, &daily_sig, k_sub, k_daily, c_max, epoch, e_max, now_unix,
            spend_amount, &nonce_exact, &generators, &keys.pk_daily, h_ctx,
        ).expect("exact spend prove")
    });
    let (spend_response, spend_verify_t) = timed("spend.exact.verify+refund_blind_BBS_sign", || {
        verify_spend(&spend_proof, epoch, now_unix, &nonce_exact, &generators, &keys.pk_daily, &keys, h_ctx, &mut rng)
            .expect("exact spend verify")
    });
    let (_, spend_finalize_t) = timed("spend.exact.client_finalize_refund", || spend_client.clone().finalize(spend_response));

    print_header("5. Hidden spend proof");
    let ((hidden_client, hidden_proof), hidden_prove_t) = timed("spend.hidden.prove.BBS+two_range+BEQ128", || {
        SpendProver::prove_hidden(
            &mut rng, &daily_sig, k_sub, k_daily, c_max, epoch, e_max, now_unix,
            spend_amount, &nonce_hidden, &generators, &keys.pk_daily, h_ctx,
        ).expect("hidden spend prove")
    });
    let (hidden_response, hidden_verify_t) = timed("spend.hidden.verify+refund_blind_BBS_sign", || {
        verify_hidden_spend(&hidden_proof, epoch, now_unix, &nonce_hidden, &generators, &keys.pk_daily, &keys, h_ctx, &mut rng)
            .expect("hidden spend verify")
    });
    let (_, hidden_finalize_t) = timed("spend.hidden.client_finalize_refund", || hidden_client.finalize(hidden_response));

    print_header("6. Hidden signed-gap revocation proof");
    let ((rev_sk, rev_pk), rev_key_t) = timed("revocation.PS_gap_keygen", RevocationServerSecretKey::generate);
    let rev_ctx = RevocationContext {
        app_id: b"bench-app".to_vec(),
        policy_id: b"bench-policy".to_vec(),
        server_key_id: [0x52u8; 32],
        revocation_list_version: 77,
        blacklist_root: [0u8; 32],
        domain_bits: 32,
        now_unix,
    };
    let (rev_list, rev_list_t) = timed("revocation.sort_dedup_root+sign_all_gaps", || {
        SignedRevocationList::sign_blacklist(rev_ctx, &rev_sk, vec![1_900_000_000, 2_100_000_000])
    });
    let (client_rev, rev_prove_outer_t) = timed("revocation.client_prove.total", || {
        rev_list.prove_spend_client(&mut rng, &rev_pk, &spend_client, &generators)
            .expect("revocation spend proof")
    });
    println!("{:<56} {:>12.3} ms", "revocation.client_prove.eq_batched", client_rev.proof.times.eq_batched.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "revocation.client_prove.PS_signed_gap", client_rev.proof.times.gap.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "revocation.client_prove.range", client_rev.proof.times.range.as_secs_f64() * 1000.0);

    let user_com_bls = spend_emax_bls_commitment(&spend_proof, now_unix, &generators);
    let ((rev_ok, rev_verify_timing), rev_verify_low_t) = timed("revocation.verify.low_level_parallel_total", || {
        verify_non_membership_proof_timed_with_context_and_bases(
            &client_rev.proof, &rev_pk, client_rev.user_com_rist, user_com_bls,
            gap_context_scalar(&rev_list.ctx), generators.h[5], generators.h[0],
        )
    });
    assert!(rev_ok, "low-level revocation proof must verify");
    println!("{:<56} {:>12.3} ms", "revocation.verify.eq_batched", rev_verify_timing.eq_batched.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "revocation.verify.PS_signed_gap", rev_verify_timing.gap.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "revocation.verify.range", rev_verify_timing.range.as_secs_f64() * 1000.0);
    let (_, rev_verify_wrapper_t) = timed("revocation.verify.EBUT_wrapper", || {
        verify_spend_not_revoked(&rev_list.ctx, &client_rev.proof, &rev_pk, &spend_proof, &generators, client_rev.user_com_rist)
            .expect("wrapper revocation verification")
    });

    print_header("7. Option 1 file encryption + policy audit proof");
    let x_rist = canonical_x.to_ristretto_scalar();
    let file_id = [0x44u8; 32];
    let server_nonce = [0x45u8; 32];
    let file_salt = [0x46u8; 32];
    let placeholder_commitment = Option1FileCommitment {
        file_id,
        root_hash: [0u8; 32],
        num_blocks: 1,
        file_size: 1,
        point_payload_size: OPTION1_POINT_PAYLOAD_SIZE,
        points_per_block: OPTION1_POINTS_PER_BLOCK,
        encoding_version: OPTION1_FILE_ENCODING_V3,
        file_base: RistrettoPoint::default(),
        file_public_key: RistrettoPoint::default(),
        commitment_base: RistrettoPoint::default(),
        file_salt,
        server_nonce,
    };
    let (file_base, file_base_t) = timed("file.derive_fresh_base_Bf", || {
        derive_upload_option1_file_base(h_ctx, epoch, now_unix, &spend_proof, &placeholder_commitment, rev_list.ctx.revocation_list_version)
    });
    let (file_public_key, file_key_t) = timed("file.compute_public_key_Xf=xBf", || x_rist * file_base);
    let file_data: Vec<u8> = (0..opts.file_size).map(|i| (i as u8).wrapping_mul(31).wrapping_add(7)).collect();
    let ((file_commitment, public_blocks, leaves, witnesses, file_encrypt_timings), file_encrypt_t) = timed("file.encrypt.total", || {
        create_option1_file_commitment_auto_timed(&mut rng, file_id, &file_data, file_base, file_public_key, server_nonce, file_salt)
            .expect("Option 1 file encryption requires linked Elligator codec")
    });
    println!("{:<56} {:>12.3} ms", "file.encrypt.derive_block_seeds", file_encrypt_timings.derive_block_seeds.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "file.encrypt.encode+ElGamal+commit.parallel", file_encrypt_timings.encode_encrypt_commit_blocks.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "file.encrypt.Merkle_root", file_encrypt_timings.merkle_root.as_secs_f64() * 1000.0);
    let (file_context, file_context_t) = timed("file.derive_proof_context", || {
        derive_upload_option1_proof_context(h_ctx, epoch, now_unix, &spend_proof, &file_commitment, rev_list.ctx.revocation_list_version)
    });
    let server_audit_secret = [0xA5u8; 32];
    let (file_challenge_nonce, file_challenge_t) = timed("file.derive_server_audit_challenge", || {
        derive_upload_file_challenge_nonce(
            &server_audit_secret, h_ctx, epoch, now_unix, rev_list.ctx.revocation_list_version,
            &spend_proof, &file_commitment,
        )
    });
    let challenge_count = expected_option1_challenge_count_with_bad_fraction(&file_commitment, opts.confidence, opts.bad_fraction);
    println!("{:<56} {:>12}", "file.total_encrypted_blocks", file_commitment.num_blocks);
    println!("{:<56} {:>12}", "file.challenged_blocks", challenge_count);
    let ((file_proof, file_proof_timings), file_proof_t) = timed("file.prove.total", || {
        create_option1_file_proof_timed(
            &mut rng, &file_commitment, &public_blocks, &leaves, &file_challenge_nonce,
            challenge_count, &witnesses, &file_context,
        )
    });
    println!("{:<56} {:>12.3} ms", "file.prove.derive_challenge_indices", file_proof_timings.derive_indices.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "file.prove.build_Merkle_tree", file_proof_timings.build_merkle_tree.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "file.prove.collect_openings", file_proof_timings.collect_openings.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "file.prove.batch_sigma", file_proof_timings.batch_sigma.as_secs_f64() * 1000.0);
    let ((file_ok, file_verify_timings), file_verify_t) = timed("file.verify.total", || {
        verify_option1_file_proof_with_policy_timed(
            &file_proof, &file_commitment, &file_challenge_nonce, &file_context, opts.confidence, opts.bad_fraction,
        )
    });
    println!("{:<56} {:>12.3} ms", "file.verify.derive_expected_indices", file_verify_timings.derive_expected_indices.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "file.verify.Merkle_paths", file_verify_timings.merkle_paths.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "file.verify.batch_sigma", file_verify_timings.batch_sigma.as_secs_f64() * 1000.0);
    assert!(file_ok, "file proof must verify");

    print_header("8. Same-x bridge EBUT x == file x");
    let same_x_statement = SameXStatement {
        bls_x_base: generators.h[1],
        bls_blind_base: generators.h[0],
        bls_x_commitment: spend_proof.x_bls_commitment,
        ristretto_x_base: file_base,
        ristretto_blind_base: RistrettoPoint::default(),
        ristretto_x_commitment: file_public_key,
    };
    let (same_x_proof, same_x_prove_t) = timed("same_x.prove.integer_cross_curve", || {
        SameXProof::prove(
            &mut rng, &file_context, canonical_x, spend_client.r_x.0,
            RistrettoScalar::from(0u64), &same_x_statement,
        ).expect("same-x prove")
    });
    let (_, same_x_verify_t) = timed("same_x.verify", || same_x_proof.verify(&file_context, &same_x_statement).expect("same-x verify"));

    print_header("9. Proof/request sizes");
    println!("{:<56} {:>12} bytes", "refresh.canonical_request", proof_size_refresh(&refresh_proof));
    println!("{:<56} {:>12} bytes", "spend_exact.canonical_request", proof_size_spend(&spend_proof));
    println!("{:<56} {:>12} bytes", "spend_hidden.canonical_request", proof_size_hidden(&hidden_proof));
    println!("{:<56} {:>12} bytes", "revocation.eq_batched", client_rev.proof.sizes.eq_batched);
    println!("{:<56} {:>12} bytes", "revocation.PS_gap", client_rev.proof.sizes.gap);
    println!("{:<56} {:>12} bytes", "revocation.range", client_rev.proof.sizes.range);
    println!("{:<56} {:>12} bytes", "revocation.total", client_rev.proof.sizes.total);
    println!("{:<56} {:>12} bytes", "file.public_ciphertext_estimate", public_file_ciphertext_size(&file_commitment));
    println!("{:<56} {:>12} bytes", "file.audit_proof_serialized", proof_size_file(&file_proof));
    println!("{:<56} {:>12} bytes", "same_x.proof_estimate", proof_size_same_x(&same_x_proof));

    print_header("10. Aggregate derived metrics");
    let file_mib = opts.file_size as f64 / (1024.0 * 1024.0);
    println!("{:<56} {:>12.3} MiB/s", "file.encryption_throughput", file_mib / file_encrypt_t.as_secs_f64());
    println!("{:<56} {:>12.3} blocks/s", "file.prove_challenged_block_rate", challenge_count as f64 / file_proof_t.as_secs_f64());
    println!("{:<56} {:>12.3} blocks/s", "file.verify_challenged_block_rate", challenge_count as f64 / file_verify_t.as_secs_f64());
    if file_commitment.file_size <= OPTION1_FULL_AUDIT_FILE_BYTES {
        assert_eq!(challenge_count, file_commitment.num_blocks as usize);
        println!("{:<56} full", "file.audit_policy");
    } else {
        println!("{:<56} statistical", "file.audit_policy");
        println!("{:<56} {:.6}", "file.audit_assumed_min_bad_fraction", opts.bad_fraction);
        println!("{:<56} {:.6}", "file.audit_target_detection_confidence", opts.confidence);
    }

    let total_core = setup_gen_t + setup_key_t + hctx_t + master_begin_t + master_issue_t + master_finalize_t
        + refresh_prove_t + refresh_verify_t + refresh_finalize_t + spend_prove_t + spend_verify_t + spend_finalize_t;
    let total_extended = total_core + hidden_prove_t + hidden_verify_t + hidden_finalize_t + rev_key_t + rev_list_t
        + rev_prove_outer_t + rev_verify_low_t + rev_verify_wrapper_t + file_base_t + file_key_t + file_encrypt_t
        + file_context_t + file_challenge_t + file_proof_t + file_verify_t + same_x_prove_t + same_x_verify_t;
    println!("{:<56} {:>12.3} ms", "aggregate.core_issue_refresh_exact_spend", total_core.as_secs_f64() * 1000.0);
    println!("{:<56} {:>12.3} ms", "aggregate.full_extended_path", total_extended.as_secs_f64() * 1000.0);

    Ok(())
}
