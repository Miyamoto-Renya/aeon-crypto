use aeon_crypto::{
    EbastKem, FulcrumOracle, LacunarySeal, MfKem256, ZkSecretKey,
};

#[test]
fn test_end_to_end_transcendental_protocol() {
    // 1. Alice generates long-term ZkSignature identity + EBAST pure non-linear KEM keypair + MF-KEM keypair
    let alice_id_sk = ZkSecretKey::from_seed([0xA1; 32]);
    let alice_id_pk = alice_id_sk.public_key();
    let (eb_pk, eb_sk) = EbastKem::keygen_from_seed(&[0xA2; 32]);
    let (mf_pk, mf_sk) = MfKem256::keygen_from_seed(&[0xA3; 32]);

    // Alice signs her public keys digest
    let mut bundle = Vec::new();
    bundle.extend_from_slice(&eb_pk.digest());
    bundle.extend_from_slice(&mf_pk.to_packed_bytes());
    let sig = alice_id_sk.sign_with_rounds(&bundle, 18);

    // 2. Bob verifies Alice's signature and encapsulates hybrid session keys (MF-KEM + EBAST)
    alice_id_pk.verify(&bundle, &sig).expect("Alice identity verified");
    let (eb_ct, ss_eb_bob) = EbastKem::encaps(&eb_pk).unwrap();
    let (mf_ct, ss_mf_bob) = MfKem256::encaps(&mf_pk).unwrap();

    let mut session_key_bob = [0u8; 32];
    for i in 0..32 {
        session_key_bob[i] = ss_eb_bob[i] ^ ss_mf_bob[i];
    }

    // 3. Bob encrypts a confidential payload with LacunarySeal (hashless AEAD)
    let nonce = [0x07u8; 32];
    let aad = b"e2e-hybrid-channel";
    let secret_document = b"Confidential payload protected solely by 2-adic transcendental series.";
    let bob_seal = LacunarySeal::new(&session_key_bob, &nonce);
    let ciphertext = bob_seal.seal(aad, secret_document);

    // 4. Alice decapsulates both KEMs, reconstructs the hybrid session key, and opens the sealed message
    let ss_eb_alice = EbastKem::decaps(&eb_sk, &eb_ct).unwrap();
    let ss_mf_alice = MfKem256::decaps(&mf_sk, &mf_ct).unwrap();
    let mut session_key_alice = [0u8; 32];
    for i in 0..32 {
        session_key_alice[i] = ss_eb_alice[i] ^ ss_mf_alice[i];
    }
    assert_eq!(session_key_alice, session_key_bob);

    let alice_seal = LacunarySeal::new(&session_key_alice, &nonce);
    let decrypted = alice_seal.open(aad, &ciphertext).expect("Lacunary AEAD verified");
    assert_eq!(decrypted.as_slice(), secret_document);

    // 5. Deep archival audit at bit depth [4096 .. 4352) via FULCRUM-infinity
    let proof_4096 = FulcrumOracle::prove_zoom(&session_key_alice, &decrypted, 4096, 256, [0x55; 32]);
    assert!(FulcrumOracle::verify_zoom(&session_key_bob, secret_document, &proof_4096));
}
