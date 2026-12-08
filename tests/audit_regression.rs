use aeon_crypto::asymmetric::{
    eval_dual_mirror_owf, EbastCiphertext, EbastPublicKey, EBAST_CT_BYTES, EBAST_PK_BYTES,
    EBAST_RING_DIM, MIN_ZK_ROUNDS, OWF_ROUNDS,
};
use aeon_crypto::{
    Aeon256, AeonSponge, EbastKem, FulcrumOracle, LacunarySeal, MfKem256, TranscendentalRng,
    ZkSecretKey, U256,
};

#[test]
fn audit_1_zk_sign_secret_seed_isolation_and_219_round_enforcement() {
    let sk = ZkSecretKey::from_seed([0x5A; 32]);
    let pk = sk.public_key();
    let msg = b"Audit regression test message";

    // Even if caller passes < 219 rounds, sign_with_rounds clamps up to MIN_ZK_ROUNDS (219)
    let sig = sk.sign_with_rounds(msg, 1);
    assert_eq!(sig.rounds.len(), MIN_ZK_ROUNDS);
    assert_eq!(MIN_ZK_ROUNDS, 219);
    assert!(pk.verify(msg, &sig).is_ok());

    // Truncating rounds below 219 (e.g., 1 round or 218 rounds) MUST be rejected by verify()
    let mut truncated_1 = sig.clone();
    truncated_1.rounds.truncate(1);
    assert!(pk.verify(msg, &truncated_1).is_err());

    let mut truncated_218 = sig.clone();
    truncated_218.rounds.truncate(218);
    assert!(pk.verify(msg, &truncated_218).is_err());

    // Verify public `salt` CANNOT reproduce any party seed
    let mut pub_rng = TranscendentalRng::from_seed(&sig.salt, 0x5A4B_5345_4352);
    let guessed_seed = pub_rng.next_u256().to_le_bytes();
    for ro in &sig.rounds {
        assert_ne!(ro.seed_e, guessed_seed);
        assert_ne!(ro.seed_next, guessed_seed);
    }
}

#[test]
fn audit_2_aeon256_zero_key_or_nonce_bit_loss_exhaustive_512_bits() {
    let base_key = U256::from_le_bytes(&[0xA5; 32]);
    let base_nonce = U256::from_le_bytes(&[0x3C; 32]);
    let pt = U256::from_le_bytes(b"Exhaustive 512-bit sensitivity!!");
    let base_ct = Aeon256::from_u256(base_key, base_nonce).encrypt_u256(pt);

    // Flip EVERY single bit 0..256 of master_key (especially bit 0!)
    for bit in 0..256 {
        let mut k2 = base_key;
        k2.flip_bit(bit);
        let ct2 = Aeon256::from_u256(k2, base_nonce).encrypt_u256(pt);
        assert_ne!(base_ct, ct2, "Key bit {bit} was ignored!");
        let hamming = (base_ct ^ ct2).bit_count();
        assert!((80..=176).contains(&hamming), "Weak diffusion on key bit {bit}: {hamming}");
    }

    // Flip EVERY single bit 0..256 of nonce (especially bit 255!)
    for bit in 0..256 {
        let mut n2 = base_nonce;
        n2.flip_bit(bit);
        let ct2 = Aeon256::from_u256(base_key, n2).encrypt_u256(pt);
        assert_ne!(base_ct, ct2, "Nonce bit {bit} was ignored!");
        let hamming = (base_ct ^ ct2).bit_count();
        assert!((80..=176).contains(&hamming), "Weak diffusion on nonce bit {bit}: {hamming}");
    }
}

#[test]
fn audit_3_lacunary_sequential_counter_nonce_splice_rejection() {
    let key = [0x7F; 32];
    let mut nonce_0 = [0u8; 32];
    let mut nonce_1 = [0u8; 32];
    nonce_0[0] = 0;
    nonce_1[0] = 1; // Sequential counter nonces N and N + 1!

    let seal_0 = LacunarySeal::new(&key, &nonce_0);
    let seal_1 = LacunarySeal::new(&key, &nonce_1);

    let aad = b"seq-nonce-channel";
    let msg_a = [0x11u8; 32]; // 32B SIV + 3 Lacunary blocks = 128 bytes ciphertext
    let msg_b = [0x22u8; 32];

    let ct_0 = seal_0.seal(aad, &msg_a);
    let ct_1 = seal_1.seal(aad, &msg_b);
    assert_eq!(ct_0.len(), 128);

    // Attempt to splice block 1 of message N=0 into block 0 of message N=1
    let mut spliced = ct_1.clone();
    spliced[32..64].copy_from_slice(&ct_0[64..96]);
    assert!(seal_1.open(aad, &spliced).is_err());
}

#[test]
fn audit_4_fulcrum_full_256bit_entropy_and_nonce_reuse_safety() {
    let seed_base = [0x44u8; 32];
    let mut seed_high_flip = seed_base;
    seed_high_flip[31] ^= 0x80; // Flip bit 255 of secret seed (far above bit 48!)

    let (tau_1, _) = FulcrumOracle::mahler_tau_at_precision(&seed_base, 256);
    let (tau_2, _) = FulcrumOracle::mahler_tau_at_precision(&seed_high_flip, 256);
    assert_ne!(tau_1, tau_2, "High seed bits must affect Mahler tau!");

    // Check that reusing challenge_nonce across two messages does NOT cancel via XOR to raw delta
    let nonce = [0x99u8; 32];
    let m1 = b"Document version 1";
    let m2 = b"Document version 2";
    let p1 = FulcrumOracle::prove_zoom(&seed_base, m1, 0, 256, nonce);
    let p2 = FulcrumOracle::prove_zoom(&seed_base, m2, 0, 256, nonce);
    let (raw1, _) = FulcrumOracle::eval_data_raw_slice(&seed_base, m1, 0, 256);
    let (raw2, _) = FulcrumOracle::eval_data_raw_slice(&seed_base, m2, 0, 256);

    let tag_xor: Vec<u8> = p1.prf_tag.iter().zip(&p2.prf_tag).map(|(a, b)| a ^ b).collect();
    let raw_xor: Vec<u8> = raw1.iter().zip(&raw2).map(|(a, b)| a ^ b).collect();
    assert_ne!(tag_xor, raw_xor, "PRF tags must not leak XOR of raw polynomial evaluations!");
}

#[test]
fn audit_5_sponge_padding_and_mf_kem_896_security_parameters() {
    // Multi-rate padding injectivity check
    let h_empty = AeonSponge::hash_u256(1, b"");
    let h_zero = AeonSponge::hash_u256(1, &[0u8]);
    let h_32 = AeonSponge::hash_u256(1, &[0u8; 32]);
    assert_ne!(h_empty, h_zero);
    assert_ne!(h_zero, h_32);

    // Verify upgraded MF-KEM parameters (n = 896, Q = 65521 -> 168.8b classical / 153.2b quantum, 0% DFR)
    assert_eq!(aeon_crypto::asymmetric::MF_DIM_N, 896);
    assert_eq!(aeon_crypto::asymmetric::MF_Q_MOD, 65_521);
    let (pk, sk) = MfKem256::keygen_from_seed(&[0xFE; 32]);
    assert_eq!(pk.to_packed_bytes().len(), 14_368);
    let (ct, ss1) = MfKem256::encaps(&pk).unwrap();
    assert_eq!(ct.to_packed_bytes().len(), 28_768);
    let ss2 = MfKem256::decaps(&sk, &ct).unwrap();
    assert_eq!(ss1, ss2);
}

#[test]
fn audit_6_owf_4round_blocks_both_ends_lifting_and_aux_tamper() {
    assert_eq!(OWF_ROUNDS, 4);

    // 1. Prove that flipping middle bits (127, 128) affects even the lowest 8 bits (including bit 0)
    // of PK = F_4(F_3(F_2(F_1(SK)))) + SK, destroying the 1-round both-ends simultaneous lifting attack!
    let mut rng = TranscendentalRng::from_seed(&[0x22; 32], 0x4F57_4634);
    for mid_bit in [127usize, 128usize] {
        let mut lsb_flips = 0u32;
        let mut low8_changed = 0u32;
        let mut total_hamming = 0u32;
        let trials = 64u32;
        for _ in 0..trials {
            let sk0 = rng.next_u256();
            let mut sk1 = sk0;
            sk1.flip_bit(mid_bit);
            let pk0 = eval_dual_mirror_owf(sk0);
            let pk1 = eval_dual_mirror_owf(sk1);
            let diff = pk0 ^ pk1;
            if (diff.0[0] & 1) == 1 {
                lsb_flips += 1;
            }
            if (diff.0[0] & 0xFF) != 0 {
                low8_changed += 1;
            }
            total_hamming += diff.bit_count();
        }
        assert!(
            lsb_flips > 10 && lsb_flips < trials - 10,
            "Middle bit {mid_bit} must diffuse to PK bit 0 (~50%): {lsb_flips}/{trials}"
        );
        assert!(
            low8_changed >= trials - 2,
            "Middle bit {mid_bit} must diffuse to PK mod 2^8: {low8_changed}/{trials}"
        );
        let avg_hamming = (total_hamming as f64) / (trials as f64);
        assert!(
            (110.0..=146.0).contains(&avg_hamming),
            "Middle bit {mid_bit} full avalanche out of range: {avg_hamming}"
        );
    }

    // 2. Verify tampering with Party 2's mirrored witness auxiliary share fails verification
    let sk = ZkSecretKey::from_seed([0xCD; 32]);
    let pk = sk.public_key();
    let msg = b"4-round linkage integrity test";
    let sig = sk.sign(msg);
    assert!(pk.verify(msg, &sig).is_ok());

    let mut tampered = sig.clone();
    let ro = tampered
        .rounds
        .iter_mut()
        .find(|r| r.aux_p2.is_some())
        .expect("at least one round opens party 2");
    ro.aux_p2.as_mut().unwrap()[1] = ro.aux_p2.as_ref().unwrap()[1].wrapping_add(U256::ONE);
    assert!(pk.verify(msg, &tampered).is_err());
}

#[test]
fn audit_7_ebast_v2_eisenstein_trapdoor_and_low_bit_indistinguishability() {
    assert_eq!(EBAST_RING_DIM, 1024);
    assert_eq!(EBAST_PK_BYTES, 6176);
    assert_eq!(EBAST_CT_BYTES, 1792);

    let (pk, sk) = EbastKem::keygen_from_seed(&[0x73; 32]);
    let pk_bytes = pk.to_packed_bytes();
    assert_eq!(pk_bytes.len(), EBAST_PK_BYTES);
    assert_eq!(EbastPublicKey::from_packed_bytes(&pk_bytes).unwrap(), pk);
    assert!(EbastPublicKey::from_packed_bytes(&pk_bytes[..100]).is_err());

    // Verify public ring elements H_1, H_2, H_3 are units in O = (Z/2^16Z)[X]/(X^1024 + 1)
    // (odd coefficient parity sum, zero mod-2 valuation leakage)
    for h in [&pk.h1, &pk.h2, &pk.h3] {
        let parity: u16 = h.iter().fold(0u16, |acc, &x| acc ^ (x & 1));
        assert_eq!(parity, 1, "Public quotient in Eisenstein local ring must be a unit!");
    }

    // Multi-seed exact Banach contraction roundtrip + low-bit leakage statistical check + CCA rejection
    let mut rng = TranscendentalRng::from_seed(&[0xE2; 32], 0x4542_5632);
    let mut low_bit_matches = 0u32;
    let trials = 32u32;

    for t in 0..trials {
        let seed_32 = rng.next_u256().to_le_bytes();
        let (ct, ss_enc) = EbastKem::encaps_deterministic(&pk, &seed_32);
        assert_eq!(ct.to_bytes().len(), EBAST_CT_BYTES);
        assert_eq!(EbastCiphertext::from_bytes(ct.to_bytes()).unwrap(), ct);

        let ss_dec = EbastKem::decaps(&sk, &ct).unwrap();
        assert_eq!(ss_enc, ss_dec, "Banach contraction failed on trial {t}");

        // Check low-bit correlation between packed ciphertext bits and raw 256-bit seed
        for i in 0..256usize {
            let s_bit = (seed_32[i >> 3] >> (i & 7)) & 1;
            let c_bit = (ct.packed[i >> 3] >> (i & 7)) & 1;
            if s_bit == c_bit {
                low_bit_matches += 1;
            }
        }

        // IND-CCA2 implicit rejection on single-bit modifications across start, middle, and end
        if t < 4 {
            for idx in [0usize, EBAST_CT_BYTES / 2, EBAST_CT_BYTES - 1] {
                let mut mod_ct = ct.clone();
                mod_ct.packed[idx] ^= 0x01;
                let ss_rej = EbastKem::decaps(&sk, &mod_ct).unwrap();
                assert_ne!(ss_enc, ss_rej, "Modified ciphertext at byte {idx} must implicitly reject");
            }
        }
    }

    let total_bits = trials * 256; // 8,192 bits
    let ratio = (low_bit_matches as f64) / (total_bits as f64);
    assert!(
        (0.45..=0.55).contains(&ratio),
        "Ciphertext low bits must be statistically independent of seed bits: {ratio:.4}"
    );
}

#[test]
fn audit_8_ebast_mod2_inverse_blocks_sparse_support_collapse() {
    // Black-box check on public key `(H_1, H_2, H_3)`:
    // If `g_1 ≡ 1 (mod 2)` and `f` had sparse odd support (e.g. 145 entries), `H_1^-1 mod 2`
    // would directly expose the sparse support of `f` (Hamming weight 145 instead of ~512),
    // and `H_2 * H_1^-1 mod 2`, `H_3 * H_1^-1 mod 2` would expose sparse weights of `G_2, G_3`.
    let sq_gf2 = |a: &[u8; EBAST_RING_DIM]| -> [u8; EBAST_RING_DIM] {
        let mut out = [0u8; EBAST_RING_DIM];
        for i in 0..(EBAST_RING_DIM / 2) {
            out[2 * i] = (a[i] ^ a[i + EBAST_RING_DIM / 2]) & 1;
        }
        out
    };
    let mul_gf2 = |a: &[u8; EBAST_RING_DIM], b: &[u8; EBAST_RING_DIM]| -> [u8; EBAST_RING_DIM] {
        let mut out = [0u8; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            if (a[i] & 1) != 0 {
                for j in 0..EBAST_RING_DIM {
                    let dst = (i + j) & (EBAST_RING_DIM - 1);
                    out[dst] ^= b[j] & 1;
                }
            }
        }
        out
    };

    for seed_byte in [0x11u8, 0x22, 0x33, 0x44] {
        let (pk, _sk) = EbastKem::keygen_from_seed(&[seed_byte; 32]);
        let mut cur = [0u8; EBAST_RING_DIM];
        let mut h2_m2 = [0u8; EBAST_RING_DIM];
        let mut h3_m2 = [0u8; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            cur[i] = (pk.h1[i] & 1) as u8;
            h2_m2[i] = (pk.h2[i] & 1) as u8;
            h3_m2[i] = (pk.h3[i] & 1) as u8;
        }
        let mut h1_inv_m2 = cur;
        for _ in 0..9 {
            cur = sq_gf2(&cur);
            h1_inv_m2 = mul_gf2(&h1_inv_m2, &cur);
        }

        // Verify H_1 * H_1^-1 ≡ 1 (mod 2)
        let mut h1_m2 = [0u8; EBAST_RING_DIM];
        for i in 0..EBAST_RING_DIM {
            h1_m2[i] = (pk.h1[i] & 1) as u8;
        }
        let prod_chk = mul_gf2(&h1_m2, &h1_inv_m2);
        assert_eq!(prod_chk[0], 1);
        assert!(prod_chk[1..].iter().all(|&b| b == 0));

        let g2_ratio_m2 = mul_gf2(&h2_m2, &h1_inv_m2);
        let g3_ratio_m2 = mul_gf2(&h3_m2, &h1_inv_m2);

        for (label, poly_m2) in [
            ("H_1^-1 mod 2", &h1_inv_m2),
            ("H_2 * H_1^-1 mod 2", &g2_ratio_m2),
            ("H_3 * H_1^-1 mod 2", &g3_ratio_m2),
        ] {
            let weight: usize = poly_m2.iter().map(|&b| b as usize).sum();
            assert!(
                (430..=594).contains(&weight),
                "{label} collapsed to non-uniform weight {weight} (expected ~512 Haar-uniform)!"
            );
        }
    }
}

#[test]
fn audit_9_lacunary_siv_nonce_misuse_and_splice_resistance() {
    let seal = LacunarySeal::new(&[0x07u8; 32], &[0x09u8; 32]);
    let aad = b"hdr";

    // Exact nonce-misuse scenario: identical key, nonce, AAD, and length, differing by 1 bit in last block
    let m1 = vec![0xAAu8; 14 * 5 - 8];
    let mut m2 = m1.clone();
    let last = m2.len() - 1;
    m2[last] ^= 1;

    let c1 = seal.seal(aad, &m1);
    let c2 = seal.seal(aad, &m2);
    assert_eq!(c1.len(), 32 + 5 * 32);
    assert_eq!(c2.len(), 32 + 5 * 32);
    assert_eq!(seal.open(aad, &c1).unwrap(), m1);
    assert_eq!(seal.open(aad, &c2).unwrap(), m2);

    // 1. ZERO identical 32-byte blocks (neither SIV header nor any prefix block 0..4)
    for blk in 0..(c1.len() / 32) {
        assert_ne!(
            &c1[blk * 32..(blk + 1) * 32],
            &c2[blk * 32..(blk + 1) * 32],
            "Block {blk} leaked prefix equality under nonce reuse!"
        );
    }

    // 2. Cross-message splicing of ANY block (including SIV or body blocks) MUST fail verification
    for blk in 0..(c1.len() / 32) {
        let mut spliced = c1.clone();
        spliced[blk * 32..(blk + 1) * 32].copy_from_slice(&c2[blk * 32..(blk + 1) * 32]);
        assert!(
            seal.open(aad, &spliced).is_err(),
            "Cross-message splice at block {blk} under reused nonce must be rejected!"
        );
    }
}

#[test]
fn audit_10_ebast_v2_unconditional_deterministic_banach_convergence_gate() {
    use aeon_crypto::asymmetric::{EBAST_MAX_L1_F, EBAST_MAX_LIPSCHITZ_NUM};
    // Verify across 16 independent keypairs that EVERY generated key strictly satisfies
    // all three inequalities of the unconditional deterministic l_inf Banach contraction theorem:
    //   1) ||f||_1 <= 830
    //   2) ||g1*||_1 + 4||G2||_1 + 18||G3||_1 <= 18494 (kappa_inf <= 0.860 < 1)
    //   3) K_0 + ||g1*||_1 + 2||G2||_1 + 6||G3||_1 + 3||f||_1 < 32768 (zero wrap-around)
    for k in 0..16u8 {
        let (_pk, sk) = EbastKem::keygen_from_seed(&[k.wrapping_add(0xA0); 32]);
        let (l1_f, lip_num, raw_max) = sk.banach_contraction_invariants();
        assert!(l1_f <= EBAST_MAX_L1_F, "Key {k}: ||f||_1 = {l1_f} > {EBAST_MAX_L1_F}");
        assert!(
            lip_num <= EBAST_MAX_LIPSCHITZ_NUM,
            "Key {k}: lip_num = {lip_num} > {EBAST_MAX_LIPSCHITZ_NUM} (kappa_inf > 0.860)"
        );
        assert!(raw_max < 32_768, "Key {k}: raw_max = {raw_max} >= 32768 (wrap-around risk!)");
    }
}

#[test]
fn audit_11_zk_sign_4round_b2a_compression_and_tamper_rejection() {
    assert_eq!(OWF_ROUNDS, 4);
    let sk_seed = [0x9E; 32];
    let sk = ZkSecretKey::from_seed(sk_seed);
    let pk = sk.public_key();
    let msg = b"AEON-ZK 4-round B2A ZKBoo++ compression & soundness audit";

    let sig = sk.sign(msg);
    assert_eq!(sig.rounds.len(), MIN_ZK_ROUNDS);
    assert!(pk.verify(msg, &sig).is_ok());

    // 1. Verify ~16.5x signature size compression (~465 KB instead of old ~7.7 MB)
    let sz = sig.byte_len();
    assert!(
        (440_000..=490_000).contains(&sz),
        "Expected compact 4-round signature in 440..=490 KB range, got {sz} bytes"
    );

    // 2. Verify all 3 challenge branches (0, 1, 2) appear and `aux_p2` presence strictly matches
    let mut chal_counts = [0usize; 3];
    for ro in &sig.rounds {
        chal_counts[ro.opened_challenge as usize] += 1;
        assert_eq!(ro.aux_p2.is_some(), ro.opened_challenge != 0);
        assert_eq!(ro.next_b2a_outputs.len(), 16);
        assert_eq!(ro.next_nonlinear_outputs.len(), 44);
    }
    assert!(chal_counts.iter().all(|&c| c > 40), "Unbalanced Fiat-Shamir challenges: {chal_counts:?}");

    // 3. Exhaustive tamper rejection across every single RoundOpening field
    // 3a. Mutate `seed_e`
    let mut t = sig.clone();
    t.rounds[0].seed_e[15] ^= 0x80;
    assert!(pk.verify(msg, &t).is_err());

    // 3b. Mutate `seed_next`
    let mut t = sig.clone();
    t.rounds[1].seed_next[31] ^= 0x01;
    assert!(pk.verify(msg, &t).is_err());

    // 3c. Mutate `aux_p2` (SK share and each OWF round's mirrored witness share)
    let p2_idx = sig.rounds.iter().position(|r| r.aux_p2.is_some()).unwrap();
    for slot in 0..5 {
        let mut t = sig.clone();
        t.rounds[p2_idx].aux_p2.as_mut().unwrap()[slot].flip_bit(0);
        assert!(pk.verify(msg, &t).is_err(), "aux_p2[{slot}] tamper must fail");
    }

    // 3d. Strip `aux_p2` when required, or inject `aux_p2` when `e == 0`
    let mut t = sig.clone();
    t.rounds[p2_idx].aux_p2 = None;
    assert!(pk.verify(msg, &t).is_err());

    let p0_idx = sig.rounds.iter().position(|r| r.opened_challenge == 0).unwrap();
    let mut t = sig.clone();
    t.rounds[p0_idx].aux_p2 = Some([U256::ZERO; 5]);
    assert!(pk.verify(msg, &t).is_err());

    // 3e. Mutate B2A `u_en`, B2A `w_en` (low bit + illegal bit 255 canonical guard)
    let mut t = sig.clone();
    t.rounds[2].next_b2a_outputs[0].flip_bit(0);
    assert!(pk.verify(msg, &t).is_err());

    let mut t = sig.clone();
    t.rounds[2].next_b2a_outputs[1].flip_bit(0);
    assert!(pk.verify(msg, &t).is_err());

    let mut t = sig.clone();
    t.rounds[2].next_b2a_outputs[1].flip_bit(255); // bit 255 of `w` must be 0
    assert!(pk.verify(msg, &t).is_err());

    // 3f. Mutate nonlinear gate outputs (first and last gate of round 4)
    for g in [0usize, 43] {
        let mut t = sig.clone();
        t.rounds[3].next_nonlinear_outputs[g] =
            t.rounds[3].next_nonlinear_outputs[g].wrapping_add(U256::ONE);
        assert!(pk.verify(msg, &t).is_err(), "nl gate {g} tamper must fail");
    }

    // 3g. Mutate `unopened_commitment`, `opened_challenge`, and `salt`
    let mut t = sig.clone();
    t.rounds[4].unopened_commitment[0] ^= 0x01;
    assert!(pk.verify(msg, &t).is_err());

    let mut t = sig.clone();
    t.rounds[4].opened_challenge = (t.rounds[4].opened_challenge + 1) % 3;
    assert!(pk.verify(msg, &t).is_err());

    let mut t = sig.clone();
    t.salt[0] ^= 0x01;
    assert!(pk.verify(msg, &t).is_err());
}
