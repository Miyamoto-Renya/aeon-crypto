use std::time::Instant;
use aeon_crypto::{
    Aeon256, EbastKem, FulcrumOracle, LacunarySeal, MfKem256, ZkSecretKey, U256,
};

fn main() {
    println!("=========================================================================");
    println!("  TRANSCENDENTAL-RESISTANT CRYPTOGRAPHY FULL-STACK BENCHMARK (Rust)");
    println!("=========================================================================\n");

    // 1. AEON-256 Block Cipher
    let aeon = Aeon256::new(&[0x11; 32], &[0x22; 32]);
    let pt = U256::from_le_bytes(b"2-adic Euler Factorial Series!!!");
    let iters = 1_000;
    let t0 = Instant::now();
    let mut state = pt;
    for _ in 0..iters {
        state = aeon.encrypt_u256(state);
    }
    let enc_us = t0.elapsed().as_secs_f64() * 1e6 / (iters as f64);

    let t1 = Instant::now();
    for _ in 0..iters {
        state = aeon.decrypt_u256(state);
    }
    let dec_us = t1.elapsed().as_secs_f64() * 1e6 / (iters as f64);
    assert_eq!(state, pt);
    println!(
        "[1] AEON-256 Block Cipher     | Enc: {:7.2} us/blk | Dec: {:7.2} us/blk | Exact: OK",
        enc_us, dec_us
    );

    // 2. AEON-Lacunary Seal (Hashless AEAD)
    let seal = LacunarySeal::new(&[0x33; 32], &[0x44; 32]);
    let payload = [0xABu8; 64];
    let aad = b"associated-context";
    let t2 = Instant::now();
    let sealed = seal.seal(aad, &payload);
    let seal_us = t2.elapsed().as_secs_f64() * 1e6;
    let t3 = Instant::now();
    let opened = seal.open(aad, &sealed).expect("valid open");
    let open_us = t3.elapsed().as_secs_f64() * 1e6;
    assert_eq!(opened.as_slice(), &payload);
    println!(
        "[2] AEON-Lacunary AEAD (64 B) | Seal: {:6.2} us     | Open: {:6.2} us     | Size: {} B",
        seal_us,
        open_us,
        sealed.len()
    );

    // 3. FULCRUM-infinity Dynamic Zoom Oracle (Depth 2048..2176 bits)
    let doc = vec![0x5Au8; 1024];
    let t4 = Instant::now();
    let proof = FulcrumOracle::prove_zoom(&[0x77; 32], &doc, 2048, 128, [0x01; 32]);
    let prove_us = t4.elapsed().as_secs_f64() * 1e6;
    let ok_zoom = FulcrumOracle::verify_zoom(&[0x77; 32], &doc, &proof);
    assert!(ok_zoom);
    println!(
        "[3] FULCRUM-inf (1KB @ 2048b) | Prove: {:5.2} us     | Steps: {:2} sqr   | Verified: {}",
        prove_us, proof.mahler_steps, ok_zoom
    );

    // 4. AEON-ZK Public-Key Signature
    let zk_sk = ZkSecretKey::from_seed([0x88; 32]);
    let zk_pk = zk_sk.public_key();
    let t5 = Instant::now();
    let sig = zk_sk.sign(b"Transcendental non-abelian message");
    let sign_ms = t5.elapsed().as_secs_f64() * 1e3;
    let t6 = Instant::now();
    zk_pk
        .verify(b"Transcendental non-abelian message", &sig)
        .expect("valid signature");
    let ver_ms = t6.elapsed().as_secs_f64() * 1e3;
    println!(
        "[4] AEON-ZK Sign (4R / 219r)  | Sign: {:6.2} ms     | Verify: {:5.2} ms   | PK: 32 B, Sig: {:.1} KB",
        sign_ms,
        ver_ms,
        (sig.byte_len() as f64) / 1024.0
    );

    // 5. MF-KEM-256 (Compact Cross-Radix KEM)
    let t7 = Instant::now();
    let (mf_pk, mf_sk) = MfKem256::keygen_from_seed(&[0x99; 32]);
    let mf_kg_ms = t7.elapsed().as_secs_f64() * 1e3;
    let t8 = Instant::now();
    let (mf_ct, mf_ss1) = MfKem256::encaps_deterministic(&mf_pk, &[0xAA; 32]);
    let mf_enc_ms = t8.elapsed().as_secs_f64() * 1e3;
    let t9 = Instant::now();
    let mf_ss2 = MfKem256::decaps(&mf_sk, &mf_ct).unwrap();
    let mf_dec_ms = t9.elapsed().as_secs_f64() * 1e3;
    assert_eq!(mf_ss1, mf_ss2);
    println!(
        "[5] MF-KEM-256 (Cross-Radix)  | KG: {:5.2}ms Enc: {:5.2}ms Dec: {:5.2}ms | PK: {} B, CT: {} B",
        mf_kg_ms,
        mf_enc_ms,
        mf_dec_ms,
        mf_pk.to_packed_bytes().len(),
        mf_ct.to_packed_bytes().len()
    );

    // 6. EBAST-KEM v2 (Eisenstein-Euler-Banach Local-Ring Non-Linear Trapdoor)
    let t10 = Instant::now();
    let (eb_pk, eb_sk) = EbastKem::keygen_from_seed(&[0xBB; 32]);
    let eb_kg_ms = t10.elapsed().as_secs_f64() * 1e3;
    let t11 = Instant::now();
    let (eb_ct, eb_ss1) = EbastKem::encaps_deterministic(&eb_pk, &[0xCC; 32]);
    let eb_enc_ms = t11.elapsed().as_secs_f64() * 1e3;
    let t12 = Instant::now();
    let eb_ss2 = EbastKem::decaps(&eb_sk, &eb_ct).unwrap();
    let eb_dec_ms = t12.elapsed().as_secs_f64() * 1e3;
    assert_eq!(eb_ss1, eb_ss2);
    println!(
        "[6] EBAST-KEM v2 (Eisenstein) | KG: {:5.2}ms Enc: {:5.2}ms Dec: {:5.2}ms | PK: {} B, CT: {} B",
        eb_kg_ms,
        eb_enc_ms,
        eb_dec_ms,
        eb_pk.byte_len(),
        eb_ct.to_bytes().len()
    );
}
