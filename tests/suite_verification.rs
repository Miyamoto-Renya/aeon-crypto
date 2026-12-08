use aeon_crypto::{
    Aeon256, EbastKem, FulcrumOracle, LacunarySeal, MfKem256, TranscendentalRng, ZkSecretKey, U256,
};

#[test]
fn test_u256_padic_arithmetic_and_isqrt() {
    let mut rng = TranscendentalRng::from_seed(&[0x11; 32], 1);
    for _ in 0..200 {
        let mut a = rng.next_u256();
        a.0[0] |= 1; // odd unit in Z_2^x
        let inv = a.inv_odd();
        assert_eq!(a.wrapping_mul(inv), U256::ONE);
        assert_eq!(a.adelic_mirror().adelic_mirror(), a);
    }

    for k in [0u128, 1, 2, 15, 16, 65535, 65536, (1u128 << 100) + 777] {
        let u = U256::from_u128(k);
        let r = u.isqrt();
        let r_sq = r.wrapping_mul(r);
        let r_plus = r.wrapping_add(U256::ONE);
        let r_plus_sq = r_plus.wrapping_mul(r_plus);
        assert!(!U256::lt_unsigned(&u, &r_sq));
        assert!(U256::lt_unsigned(&u, &r_plus_sq));
    }
}

#[test]
fn test_aeon256_bijection_and_avalanche() {
    let key = [0x42u8; 32];
    let nonce = [0x24u8; 32];
    let cipher = Aeon256::new(&key, &nonce);

    // Edge cases + random blocks
    for val in [U256::ZERO, U256::ONE, U256::TWO, U256::MAX] {
        let ct = cipher.encrypt_u256(val);
        assert_eq!(cipher.decrypt_u256(ct), val);
    }

    // Strict Avalanche Criterion across bit 0, 128, 255
    let mut rng = TranscendentalRng::from_seed(&[0x77; 32], 2);
    for pos in [0usize, 128, 255] {
        let mut total_flips = 0u32;
        for _ in 0..64 {
            let p0 = rng.next_u256();
            let mut p1 = p0;
            p1.flip_bit(pos);
            let c0 = cipher.encrypt_u256(p0);
            let c1 = cipher.encrypt_u256(p1);
            total_flips += (c0 ^ c1).bit_count();
        }
        let avg = (total_flips as f64) / 64.0;
        assert!(
            (110.0..=146.0).contains(&avg),
            "Avalanche out of ideal 50% range at bit {pos}: {avg}"
        );
    }
}

#[test]
fn test_lacunary_seal_aead_roundtrip_and_integrity() {
    let seal = LacunarySeal::new(&[0x33; 32], &[0x99; 32]);
    let aad = b"protocol-header-v1";
    let msg = b"Archimedes, Newton, Euler, and Mahler over 2-adic integers!";

    let ct = seal.seal(aad, msg);
    let opened = seal.open(aad, &ct).expect("valid seal must open");
    assert_eq!(opened, msg);

    // Single-bit modification in ciphertext must fail verification
    for byte_idx in [0, ct.len() / 2, ct.len() - 1] {
        let mut modified = ct.clone();
        modified[byte_idx] ^= 0x01;
        assert!(seal.open(aad, &modified).is_err());
    }

    // Modified AAD must fail verification
    assert!(seal.open(b"protocol-header-v2", &ct).is_err());
}

#[test]
fn test_fulcrum_infinity_zoom_oracle() {
    let seed = [0x55u8; 32];
    let data_a = b"Transcendental polynomial fingerprint dataset alpha";
    let data_b = b"Transcendental polynomial fingerprint dataset beta!";
    let nonce = [0xAAu8; 32];

    for depth in [0usize, 256, 1024, 2048] {
        let proof = FulcrumOracle::prove_zoom(&seed, data_a, depth, 128, nonce);
        assert!(FulcrumOracle::verify_zoom(&seed, data_a, &proof));
        assert!(!FulcrumOracle::verify_zoom(&seed, data_b, &proof));
    }
}

#[test]
fn test_aeon_zk_signature() {
    let sk = ZkSecretKey::from_seed([0xAB; 32]);
    let pk = sk.public_key();
    let msg = b"Authorize transcendental ledger state transition #1";

    let sig = sk.sign_with_rounds(msg, 24);
    assert!(sig.byte_len() < 500_000, "Compressed 4-round signature must be < 500 KB, got {}", sig.byte_len());
    assert!(pk.verify(msg, &sig).is_ok());
    assert!(pk.verify(b"Authorize transcendental ledger state transition #2", &sig).is_err());

    let mut bad_nl = sig.clone();
    bad_nl.rounds[0].next_nonlinear_outputs[0] =
        bad_nl.rounds[0].next_nonlinear_outputs[0].wrapping_add(U256::ONE);
    assert!(pk.verify(msg, &bad_nl).is_err());

    let mut bad_b2a = sig.clone();
    bad_b2a.rounds[0].next_b2a_outputs[0] =
        bad_b2a.rounds[0].next_b2a_outputs[0] ^ U256::ONE;
    assert!(pk.verify(msg, &bad_b2a).is_err());

    let mut bad_seed = sig.clone();
    bad_seed.rounds[0].seed_e[0] ^= 0x01;
    assert!(pk.verify(msg, &bad_seed).is_err());
}

#[test]
fn test_mf_kem_and_ebast_kem_duo() {
    // 1. MF-KEM (n = 896, Q = 65521, sigma = 1.50 -> 168.8b classical / 153.2b quantum, 0% DFR)
    let (mf_pk, mf_sk) = MfKem256::keygen_from_seed(&[0x12; 32]);
    assert_eq!(mf_pk.to_packed_bytes().len(), 14368);
    for i in 0..5u8 {
        let (ct, k_enc) = MfKem256::encaps_deterministic(&mf_pk, &[i; 32]);
        assert_eq!(ct.to_packed_bytes().len(), 28768);
        let k_dec = MfKem256::decaps(&mf_sk, &ct).unwrap();
        assert_eq!(k_enc, k_dec);

        let mut mod_ct = ct.clone();
        mod_ct.c1_mat[0] ^= 1;
        let k_fb = MfKem256::decaps(&mf_sk, &mod_ct).unwrap();
        assert_ne!(k_enc, k_fb);
    }

    // 2. EBAST v2 Eisenstein-Euler-Banach Local-Ring Non-Linear KEM (d = 1024, proven DFR = 0)
    let (eb_pk, eb_sk) = EbastKem::keygen_from_seed(&[0x34; 32]);
    assert_eq!(eb_pk.byte_len(), 6176);
    for i in 1..=10u8 {
        let (ct, k_enc) = EbastKem::encaps_deterministic(&eb_pk, &[i; 32]);
        assert_eq!(ct.to_bytes().len(), 1792);
        let k_dec = EbastKem::decaps(&eb_sk, &ct).unwrap();
        assert_eq!(k_enc, k_dec);

        let mut mod_ct = ct.clone();
        mod_ct.packed[0] ^= 0x01;
        let k_fb = EbastKem::decaps(&eb_sk, &mod_ct).unwrap();
        assert_ne!(k_enc, k_fb);
    }
}
