use crate::error::{CryptoError, Result};
use crate::padic::{U256, FACTS_256};
use crate::rng::TranscendentalRng;
use crate::symmetric::{Aeon256, AeonSponge};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Strict minimum round count enforcing >= 128-bit soundness: `(2/3)^219 < 2^-128.1`.
pub const MIN_ZK_ROUNDS: usize = 219;
pub const DEFAULT_ZK_ROUNDS: usize = 219;

/// Number of composed Dual-Mirror Mahler-Euler OWF rounds with Davies-Meyer feed-forward:
/// `PK = F_4(F_3(F_2(F_1(SK)))) + SK mod 2^256`.
///
/// Upgraded from 2 -> 4 rounds (`44` nonlinear 256-bit arithmetic gates + `4` full 256-bit
/// Adelic mirror B2A bindings, composed algebraic degree `32^4 > 10^6`) to provide 3 full
/// rounds of security margin above the broken 1-round version and defeat split-state algebraic attacks.
pub const OWF_ROUNDS: usize = 4;

const NONLINEAR_MAHLER_SQUARINGS: usize = 5; // z^2, z^4, z^8, z^16, z^32 per branch
const NONLINEAR_GATES_PER_ROUND: usize = 2 * NONLINEAR_MAHLER_SQUARINGS + 1; // 11 per OWF round
const TOTAL_NONLINEAR_GATES: usize = OWF_ROUNDS * NONLINEAR_GATES_PER_ROUND; // 44 total
/// 1-AND-per-bit B2A words per OWF round: `(u_x, w_x, u_xr, w_xr)` = 4 `U256`s (`128 B`).
const B2A_WORDS_PER_ROUND: usize = 4;
const TOTAL_B2A_WORDS: usize = OWF_ROUNDS * B2A_WORDS_PER_ROUND; // 16 total (`512 B`)
/// Party 2 additive witness shares: `[sk_share_2, x_rev_share_2[0..4]]` = 5 `U256`s (`160 B`).
const P2_AUX_WITNESS_WORDS: usize = 1 + OWF_ROUNDS; // 5 total

struct OwfRoundParams {
    c1: [U256; NONLINEAR_MAHLER_SQUARINGS + 2],
    c2: [U256; NONLINEAR_MAHLER_SQUARINGS + 2],
    gamma: U256,
}

struct PublicOwfParams {
    rounds: [OwfRoundParams; OWF_ROUNDS],
}

fn generate_owf_round_params(rng: &mut TranscendentalRng) -> OwfRoundParams {
    let facts = &*FACTS_256;
    let mut c1 = [U256::ZERO; NONLINEAR_MAHLER_SQUARINGS + 2];
    let mut c2 = [U256::ZERO; NONLINEAR_MAHLER_SQUARINGS + 2];
    for k in 0..c1.len() {
        let mut u = rng.next_u256();
        u.0[0] |= 1;
        c1[k] = u.wrapping_mul(facts[k + 1]);
        let mut v = rng.next_u256();
        v.0[0] |= 1;
        c2[k] = v.wrapping_mul(facts[k + 1]);
    }
    let mut gamma = rng.next_u256();
    gamma.0[0] |= 1;
    OwfRoundParams { c1, c2, gamma }
}

static OWF_PARAMS: LazyLock<PublicOwfParams> = LazyLock::new(|| {
    let mut rng = TranscendentalRng::from_u256(
        U256([
            0xAE0E_5A4B_1676_1760,
            0x1852_1929_2026_1207,
            0x2718_2818_2845_9045,
            0x3141_5926_5358_9793,
        ]),
        0x5A4B_5F4F_5746_3452,
    );
    let r0 = generate_owf_round_params(&mut rng);
    let r1 = generate_owf_round_params(&mut rng);
    let r2 = generate_owf_round_params(&mut rng);
    let r3 = generate_owf_round_params(&mut rng);
    PublicOwfParams {
        rounds: [r0, r1, r2, r3],
    }
});

#[inline]
fn eval_dual_mirror_round(params: &OwfRoundParams, x: U256) -> U256 {
    let x_rev = x.adelic_mirror();

    let z1 = x.shl_bits(1).wrapping_add(U256::from_u64(6));
    let z2 = x_rev.shl_bits(1).wrapping_add(U256::from_u64(10));

    let mut phi1 = params.c1[0].wrapping_add(params.c1[1].wrapping_mul(z1));
    let mut cur1 = z1;
    for k in 0..NONLINEAR_MAHLER_SQUARINGS {
        cur1 = cur1.wrapping_mul(cur1);
        phi1 = phi1.wrapping_add(params.c1[k + 2].wrapping_mul(cur1));
    }

    let mut phi2 = params.c2[0].wrapping_add(params.c2[1].wrapping_mul(z2));
    let mut cur2 = z2;
    for k in 0..NONLINEAR_MAHLER_SQUARINGS {
        cur2 = cur2.wrapping_mul(cur2);
        phi2 = phi2.wrapping_add(params.c2[k + 2].wrapping_mul(cur2));
    }

    let lhs = x.shl_bits(1).wrapping_add(U256::ONE);
    let rhs = x_rev.shl_bits(1).wrapping_add(U256::from_u64(3));
    let cross = params.gamma.wrapping_mul(lhs.wrapping_mul(rhs));

    phi1.wrapping_add(phi2)
        .wrapping_add(x)
        .wrapping_add(x_rev)
        .wrapping_add(cross)
}

/// Evaluates the 4-round 32-byte Dual-Mirror Mahler-Euler Transcendental One-Way Function
/// with Davies-Meyer feed-forward: `PK = F_4(F_3(F_2(F_1(SK)))) + SK mod 2^256`.
pub fn eval_dual_mirror_owf(sk: U256) -> U256 {
    let params = &*OWF_PARAMS;
    let mut st = sk;
    for rp in &params.rounds {
        st = eval_dual_mirror_round(rp, st);
    }
    st.wrapping_add(sk)
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ZkPublicKey(pub [u8; 32]);

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ZkSecretKey {
    secret: [u8; 32],
    pub_key: [u8; 32],
}

/// Compact ZKBoo++ round opening for 4-round Dual-Mirror OWF.
///
/// Key size optimizations (~16.5x smaller than v1 while doubling OWF rounds 2 -> 4):
/// - Replaces 512/1024 separate 256-bit bitness gates (`~32 KB/round`) with 1-AND-per-bit
///   ripple-carry Boolean-to-Arithmetic (`B2A`) bindings (`512 B/round` for all 4 OWF rounds).
/// - Uses ZKBoo++ verifier recomputation: `view_e`'s entire B2A and arithmetic transcript is
///   deterministically recomputed from `(seed_e, seed_next, aux_p2)`, so only `view_next`'s
///   transcript (`16` B2A words + `44` arithmetic words = `1,920 B`) is transmitted.
/// - Round-to-round state feeds directly (`X^{(r+1)} = out^{(r)}`), eliminating `aux_link_r`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoundOpening {
    pub opened_challenge: u8,
    pub seed_e: [u8; 32],
    pub seed_next: [u8; 32],
    /// Present iff Party 2 is one of the opened parties (`e == 1` or `e == 2`).
    pub aux_p2: Option<[U256; P2_AUX_WITNESS_WORDS]>,
    pub next_b2a_outputs: Vec<U256>,       // len TOTAL_B2A_WORDS (16)
    pub next_nonlinear_outputs: Vec<U256>, // len TOTAL_NONLINEAR_GATES (44)
    pub unopened_commitment: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkSignature {
    pub salt: [u8; 32],
    pub rounds: Vec<RoundOpening>,
}

impl ZkSignature {
    /// Exact compact binary payload size in bytes (excluding framing overhead).
    pub fn byte_len(&self) -> usize {
        let mut total = 32usize; // salt
        for ro in &self.rounds {
            total += 1 + 32 + 32 + 32; // challenge + seed_e + seed_next + unopened_commitment
            if ro.aux_p2.is_some() {
                total += P2_AUX_WITNESS_WORDS * 32;
            }
            total += ro.next_b2a_outputs.len() * 32;
            total += ro.next_nonlinear_outputs.len() * 32;
        }
        total
    }
}

struct PartyTape {
    wit_shares: [U256; P2_AUX_WITNESS_WORDS],
    b2a_tapes: [U256; TOTAL_B2A_WORDS],
    nl_tapes: [U256; TOTAL_NONLINEAR_GATES],
}

/// Deterministic tape expansion from a 32-byte secret party seed using `Aeon256` stream mode.
fn expand_party_seed_words(party_seed: &[u8; 32], domain_nonce: u64, count: usize) -> Vec<U256> {
    let mut nonce = [0u8; 32];
    nonce[..8].copy_from_slice(&domain_nonce.to_le_bytes());
    let stream_cipher = Aeon256::new(party_seed, &nonce);
    let mut raw = vec![0u8; count * 32];
    stream_cipher.apply_keystream(&mut raw);
    raw.chunks_exact(32)
        .map(|c| {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(c);
            U256::from_le_bytes(&arr)
        })
        .collect()
}

fn expand_party_tape(
    party_idx: usize,
    party_seed: &[u8; 32],
    aux_p2: Option<[U256; P2_AUX_WITNESS_WORDS]>,
) -> Result<PartyTape> {
    match party_idx {
        0 | 1 => {
            let count = P2_AUX_WITNESS_WORDS + TOTAL_B2A_WORDS + TOTAL_NONLINEAR_GATES;
            let words = expand_party_seed_words(party_seed, 0x5040 + party_idx as u64, count);
            let mut wit_shares = [U256::ZERO; P2_AUX_WITNESS_WORDS];
            let mut b2a_tapes = [U256::ZERO; TOTAL_B2A_WORDS];
            let mut nl_tapes = [U256::ZERO; TOTAL_NONLINEAR_GATES];
            wit_shares.copy_from_slice(&words[..P2_AUX_WITNESS_WORDS]);
            b2a_tapes.copy_from_slice(
                &words[P2_AUX_WITNESS_WORDS..P2_AUX_WITNESS_WORDS + TOTAL_B2A_WORDS],
            );
            nl_tapes.copy_from_slice(&words[P2_AUX_WITNESS_WORDS + TOTAL_B2A_WORDS..]);
            Ok(PartyTape {
                wit_shares,
                b2a_tapes,
                nl_tapes,
            })
        }
        2 => {
            let Some(wit_shares) = aux_p2 else {
                return Err(CryptoError::InvalidSignature);
            };
            let count = TOTAL_B2A_WORDS + TOTAL_NONLINEAR_GATES;
            let words = expand_party_seed_words(party_seed, 0x5042, count);
            let mut b2a_tapes = [U256::ZERO; TOTAL_B2A_WORDS];
            let mut nl_tapes = [U256::ZERO; TOTAL_NONLINEAR_GATES];
            b2a_tapes.copy_from_slice(&words[..TOTAL_B2A_WORDS]);
            nl_tapes.copy_from_slice(&words[TOTAL_B2A_WORDS..]);
            Ok(PartyTape {
                wit_shares,
                b2a_tapes,
                nl_tapes,
            })
        }
        _ => Err(CryptoError::InvalidSignature),
    }
}

fn hash_full_party_view(
    party_idx: usize,
    salt: &[u8; 32],
    round_idx: usize,
    party_seed: &[u8; 32],
    aux_p2: Option<&[U256; P2_AUX_WITNESS_WORDS]>,
    b2a_outputs: &[U256],
    nonlinear_outputs: &[U256],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        80 + (P2_AUX_WITNESS_WORDS + TOTAL_B2A_WORDS + TOTAL_NONLINEAR_GATES) * 32,
    );
    buf.extend_from_slice(salt);
    buf.extend_from_slice(&(round_idx as u64).to_le_bytes());
    buf.push(party_idx as u8);
    buf.extend_from_slice(party_seed);
    if party_idx == 2 {
        if let Some(aux) = aux_p2 {
            for w in aux {
                buf.extend_from_slice(&w.to_le_bytes());
            }
        }
    }
    for w in b2a_outputs {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    for w in nonlinear_outputs {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    AeonSponge::hash_u256(0x5A4B_5649_4557_3452, &buf).to_le_bytes()
}

#[inline]
fn mpc_mul_share(
    x_e: U256,
    x_next: U256,
    y_e: U256,
    y_next: U256,
    r_e: U256,
    r_next: U256,
) -> U256 {
    x_e.wrapping_mul(y_e)
        .wrapping_add(x_e.wrapping_mul(y_next))
        .wrapping_add(x_next.wrapping_mul(y_e))
        .wrapping_add(r_e)
        .wrapping_sub(r_next)
}

#[inline]
fn get_bit_u256(v: &U256, bit: usize) -> u64 {
    (v.0[bit >> 6] >> (bit & 63)) & 1
}

#[inline]
fn set_bit_u256(v: &mut U256, bit: usize, val: u64) {
    v.0[bit >> 6] |= (val & 1) << (bit & 63);
}

/// Converts 3-party additive shares `(a[0], a[1], a[2])` of `V = a[0] + a[1] + a[2] mod 2^256`
/// into 3-party XOR shares `(s[0], s[1], s[2])` (`s[0] ^ s[1] ^ s[2] == V`) using:
/// 1) 1 masked word for `u = (a[0] + a[1]) mod 2^256`
/// 2) 1 single-AND-per-bit 255-bit ripple-carry adder for `s = (u + a[2]) mod 2^256`.
/// Returns `(s_shares, u_shares, w_shares)`.
fn b2a_all_parties(
    a: [U256; 3],
    r_u: [U256; 3],
    r_c: [U256; 3],
) -> ([U256; 3], [U256; 3], [U256; 3]) {
    let u = [
        a[0].wrapping_add(a[1]) ^ r_u[0] ^ r_u[1],
        r_u[1] ^ r_u[2],
        r_u[2] ^ r_u[0],
    ];
    let v = [U256::ZERO, U256::ZERO, a[2]];
    let mut c = [U256::ZERO; 3];
    let mut w = [U256::ZERO; 3];

    for bit in 0..255usize {
        let mut x_b = [0u64; 3];
        let mut y_b = [0u64; 3];
        let mut rc_b = [0u64; 3];
        let mut c_cur = [0u64; 3];
        for p in 0..3 {
            c_cur[p] = get_bit_u256(&c[p], bit);
            x_b[p] = get_bit_u256(&u[p], bit) ^ c_cur[p];
            y_b[p] = get_bit_u256(&v[p], bit) ^ c_cur[p];
            rc_b[p] = get_bit_u256(&r_c[p], bit);
        }
        for p in 0..3 {
            let pn = (p + 1) % 3;
            let wp = (x_b[p] & y_b[p])
                ^ (x_b[p] & y_b[pn])
                ^ (x_b[pn] & y_b[p])
                ^ rc_b[p]
                ^ rc_b[pn];
            set_bit_u256(&mut w[p], bit, wp);
            set_bit_u256(&mut c[p], bit + 1, c_cur[p] ^ wp);
        }
    }

    let s = [u[0] ^ v[0] ^ c[0], u[1] ^ v[1] ^ c[1], u[2] ^ v[2] ^ c[2]];
    debug_assert_eq!(
        s[0] ^ s[1] ^ s[2],
        a[0].wrapping_add(a[1]).wrapping_add(a[2])
    );
    (s, u, w)
}

/// Verifier-side ZKBoo++ B2A recomputation for opened pair `(e, en = (e+1)%3)`.
/// Deterministically recomputes `u_e`, `w_e`, `s_e` and `s_en` using received `(u_en, w_en)`.
fn b2a_verify_pair(
    e: usize,
    a_e: U256,
    a_en: U256,
    r_u_e: U256,
    r_u_en: U256,
    r_c_e: U256,
    r_c_en: U256,
    u_en: U256,
    w_en: U256,
) -> Result<(U256, U256, U256, U256)> {
    // Bit 255 of `w_en` must be 0 (only bits 0..254 exist in a 256-bit ripple-carry adder)
    if get_bit_u256(&w_en, 255) != 0 {
        return Err(CryptoError::InvalidSignature);
    }
    let en = (e + 1) % 3;
    let u_e = if e == 0 {
        a_e.wrapping_add(a_en) ^ r_u_e ^ r_u_en
    } else {
        r_u_e ^ r_u_en
    };
    let v_e = if e == 2 { a_e } else { U256::ZERO };
    let v_en = if en == 2 { a_en } else { U256::ZERO };

    // Reconstruct carry word `c_en` from received `w_en`
    let mut c_en = U256::ZERO;
    for bit in 0..255usize {
        let cur = get_bit_u256(&c_en, bit);
        let wb = get_bit_u256(&w_en, bit);
        set_bit_u256(&mut c_en, bit + 1, cur ^ wb);
    }
    let s_en = u_en ^ v_en ^ c_en;

    // Recompute `w_e` and `c_e` bit-by-bit
    let mut c_e = U256::ZERO;
    let mut w_e = U256::ZERO;
    for bit in 0..255usize {
        let ce_cur = get_bit_u256(&c_e, bit);
        let cen_cur = get_bit_u256(&c_en, bit);
        let xe = get_bit_u256(&u_e, bit) ^ ce_cur;
        let xen = get_bit_u256(&u_en, bit) ^ cen_cur;
        let ye = get_bit_u256(&v_e, bit) ^ ce_cur;
        let yen = get_bit_u256(&v_en, bit) ^ cen_cur;
        let we_bit = (xe & ye)
            ^ (xe & yen)
            ^ (xen & ye)
            ^ get_bit_u256(&r_c_e, bit)
            ^ get_bit_u256(&r_c_en, bit);
        set_bit_u256(&mut w_e, bit, we_bit);
        set_bit_u256(&mut c_e, bit + 1, ce_cur ^ we_bit);
    }
    let s_e = u_e ^ v_e ^ c_e;
    Ok((u_e, w_e, s_e, s_en))
}

impl ZkSecretKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk_u = U256::from_le_bytes(&seed);
        let pk_u = eval_dual_mirror_owf(sk_u);
        Self {
            secret: seed,
            pub_key: pk_u.to_le_bytes(),
        }
    }

    pub fn generate() -> Result<Self> {
        let mut seed = [0u8; 32];
        crate::rng::os_fill_bytes(&mut seed)?;
        Ok(Self::from_seed(seed))
    }

    pub fn public_key(&self) -> ZkPublicKey {
        ZkPublicKey(self.pub_key)
    }

    /// Produces a standard >= 219-round (128-bit soundness) signature for 4-round AEON-OWF.
    pub fn sign(&self, message: &[u8]) -> ZkSignature {
        self.sign_with_rounds(message, DEFAULT_ZK_ROUNDS)
    }

    /// Produces a signature with `num_rounds` repetitions (clamped to at least `MIN_ZK_ROUNDS = 219`).
    pub fn sign_with_rounds(&self, message: &[u8], num_rounds: usize) -> ZkSignature {
        let effective_rounds = num_rounds.max(MIN_ZK_ROUNDS);
        let sk_u = U256::from_le_bytes(&self.secret);
        let params = &*OWF_PARAMS;

        // Precompute true round inputs and mirrored inputs across all 4 OWF rounds
        let mut true_x = [U256::ZERO; OWF_ROUNDS];
        let mut true_xr = [U256::ZERO; OWF_ROUNDS];
        let mut st = sk_u;
        for r in 0..OWF_ROUNDS {
            true_x[r] = st;
            true_xr[r] = st.adelic_mirror();
            st = eval_dual_mirror_round(&params.rounds[r], st);
        }

        // 1. Public salt + ISOLATED secret tape seed (never revealed)
        let mut derivation_sp = AeonSponge::new(0x5349_475F_4D41_5354);
        derivation_sp.absorb_bytes(&self.secret);
        derivation_sp.absorb_bytes(message);
        let salt = derivation_sp.squeeze_u256().to_le_bytes();

        let mut priv_sp = AeonSponge::new(0x5349_475F_5052_4956);
        priv_sp.absorb_bytes(&self.secret);
        priv_sp.absorb_bytes(&salt);
        priv_sp.absorb_bytes(message);
        let mut secret_tape_seed = priv_sp.squeeze_u256().to_le_bytes();
        let mut secret_rng = TranscendentalRng::from_seed(&secret_tape_seed, 0x5A4B_5345_4352);
        secret_tape_seed.zeroize();

        struct RoundTrace {
            p_seeds: [[u8; 32]; 3],
            aux_p2: [U256; P2_AUX_WITNESS_WORDS],
            b2a_outputs: [[U256; TOTAL_B2A_WORDS]; 3],
            nl_outputs: [[U256; TOTAL_NONLINEAR_GATES]; 3],
            commits: [[u8; 32]; 3],
            z_mirrors: [[U256; 3]; OWF_ROUNDS],
            y_shares: [U256; 3],
        }

        let mut traces: Vec<RoundTrace> = Vec::with_capacity(effective_rounds);

        for r_idx in 0..effective_rounds {
            let p_seeds: [[u8; 32]; 3] = [
                secret_rng.next_u256().to_le_bytes(),
                secret_rng.next_u256().to_le_bytes(),
                secret_rng.next_u256().to_le_bytes(),
            ];

            let t0 = expand_party_tape(0, &p_seeds[0], None).expect("valid party 0");
            let t1 = expand_party_tape(1, &p_seeds[1], None).expect("valid party 1");

            // Compute Party 2's 5 compact additive witness shares: [SK, X_rev[0..4]]
            let mut aux_p2 = [U256::ZERO; P2_AUX_WITNESS_WORDS];
            aux_p2[0] = true_x[0]
                .wrapping_sub(t0.wit_shares[0])
                .wrapping_sub(t1.wit_shares[0]);
            for owf_r in 0..OWF_ROUNDS {
                aux_p2[1 + owf_r] = true_xr[owf_r]
                    .wrapping_sub(t0.wit_shares[1 + owf_r])
                    .wrapping_sub(t1.wit_shares[1 + owf_r]);
            }
            let t2 = expand_party_tape(2, &p_seeds[2], Some(aux_p2)).expect("valid party 2");
            let tapes = [&t0, &t1, &t2];

            let mut b2a_outputs = [[U256::ZERO; TOTAL_B2A_WORDS]; 3];
            let mut nl_outputs = [[U256::ZERO; TOTAL_NONLINEAR_GATES]; 3];
            let mut z_mirrors = [[U256::ZERO; 3]; OWF_ROUNDS];

            let sk_shares = [t0.wit_shares[0], t1.wit_shares[0], t2.wit_shares[0]];
            let mut cur_x = sk_shares;
            let mut g_idx = 0usize;

            for owf_r in 0..OWF_ROUNDS {
                let rp = &params.rounds[owf_r];
                let xr_sh = [
                    t0.wit_shares[1 + owf_r],
                    t1.wit_shares[1 + owf_r],
                    t2.wit_shares[1 + owf_r],
                ];

                // 1. Bind `xr_sh == J_256(cur_x)` via 1-AND-per-bit B2A conversions
                let b_base = owf_r * B2A_WORDS_PER_ROUND;
                let (s_x, u_x, w_x) = b2a_all_parties(
                    cur_x,
                    [
                        tapes[0].b2a_tapes[b_base],
                        tapes[1].b2a_tapes[b_base],
                        tapes[2].b2a_tapes[b_base],
                    ],
                    [
                        tapes[0].b2a_tapes[b_base + 1],
                        tapes[1].b2a_tapes[b_base + 1],
                        tapes[2].b2a_tapes[b_base + 1],
                    ],
                );
                let (s_xr, u_xr, w_xr) = b2a_all_parties(
                    xr_sh,
                    [
                        tapes[0].b2a_tapes[b_base + 2],
                        tapes[1].b2a_tapes[b_base + 2],
                        tapes[2].b2a_tapes[b_base + 2],
                    ],
                    [
                        tapes[0].b2a_tapes[b_base + 3],
                        tapes[1].b2a_tapes[b_base + 3],
                        tapes[2].b2a_tapes[b_base + 3],
                    ],
                );
                for p in 0..3 {
                    b2a_outputs[p][b_base] = u_x[p];
                    b2a_outputs[p][b_base + 1] = w_x[p];
                    b2a_outputs[p][b_base + 2] = u_xr[p];
                    b2a_outputs[p][b_base + 3] = w_xr[p];
                    z_mirrors[owf_r][p] = s_xr[p] ^ s_x[p].adelic_mirror();
                }
                debug_assert_eq!(
                    z_mirrors[owf_r][0] ^ z_mirrors[owf_r][1] ^ z_mirrors[owf_r][2],
                    U256::ZERO
                );

                // 2. Evaluate the 11 nonlinear arithmetic gates of OWF round `owf_r`
                let z1 = [
                    cur_x[0].shl_bits(1).wrapping_add(U256::from_u64(6)),
                    cur_x[1].shl_bits(1),
                    cur_x[2].shl_bits(1),
                ];
                let z2 = [
                    xr_sh[0].shl_bits(1).wrapping_add(U256::from_u64(10)),
                    xr_sh[1].shl_bits(1),
                    xr_sh[2].shl_bits(1),
                ];

                let mut phi1 = [
                    rp.c1[0].wrapping_add(rp.c1[1].wrapping_mul(z1[0])),
                    rp.c1[1].wrapping_mul(z1[1]),
                    rp.c1[1].wrapping_mul(z1[2]),
                ];
                let mut cur1 = z1;
                for k in 0..NONLINEAR_MAHLER_SQUARINGS {
                    let mut next1 = [U256::ZERO; 3];
                    for p in 0..3 {
                        let pn = (p + 1) % 3;
                        next1[p] = mpc_mul_share(
                            cur1[p],
                            cur1[pn],
                            cur1[p],
                            cur1[pn],
                            tapes[p].nl_tapes[g_idx],
                            tapes[pn].nl_tapes[g_idx],
                        );
                        nl_outputs[p][g_idx] = next1[p];
                        phi1[p] = phi1[p].wrapping_add(rp.c1[k + 2].wrapping_mul(next1[p]));
                    }
                    cur1 = next1;
                    g_idx += 1;
                }

                let mut phi2 = [
                    rp.c2[0].wrapping_add(rp.c2[1].wrapping_mul(z2[0])),
                    rp.c2[1].wrapping_mul(z2[1]),
                    rp.c2[1].wrapping_mul(z2[2]),
                ];
                let mut cur2 = z2;
                for k in 0..NONLINEAR_MAHLER_SQUARINGS {
                    let mut next2 = [U256::ZERO; 3];
                    for p in 0..3 {
                        let pn = (p + 1) % 3;
                        next2[p] = mpc_mul_share(
                            cur2[p],
                            cur2[pn],
                            cur2[p],
                            cur2[pn],
                            tapes[p].nl_tapes[g_idx],
                            tapes[pn].nl_tapes[g_idx],
                        );
                        nl_outputs[p][g_idx] = next2[p];
                        phi2[p] = phi2[p].wrapping_add(rp.c2[k + 2].wrapping_mul(next2[p]));
                    }
                    cur2 = next2;
                    g_idx += 1;
                }

                let lhs = [
                    cur_x[0].shl_bits(1).wrapping_add(U256::ONE),
                    cur_x[1].shl_bits(1),
                    cur_x[2].shl_bits(1),
                ];
                let rhs = [
                    xr_sh[0].shl_bits(1).wrapping_add(U256::from_u64(3)),
                    xr_sh[1].shl_bits(1),
                    xr_sh[2].shl_bits(1),
                ];

                let mut next_x = [U256::ZERO; 3];
                for p in 0..3 {
                    let pn = (p + 1) % 3;
                    let prod_p = mpc_mul_share(
                        lhs[p],
                        lhs[pn],
                        rhs[p],
                        rhs[pn],
                        tapes[p].nl_tapes[g_idx],
                        tapes[pn].nl_tapes[g_idx],
                    );
                    nl_outputs[p][g_idx] = prod_p;
                    next_x[p] = phi1[p]
                        .wrapping_add(phi2[p])
                        .wrapping_add(cur_x[p])
                        .wrapping_add(xr_sh[p])
                        .wrapping_add(rp.gamma.wrapping_mul(prod_p));
                }
                g_idx += 1;
                cur_x = next_x;
            }
            debug_assert_eq!(g_idx, TOTAL_NONLINEAR_GATES);

            // Final Davies-Meyer feed-forward (+ SK)
            let y_shares = [
                cur_x[0].wrapping_add(sk_shares[0]),
                cur_x[1].wrapping_add(sk_shares[1]),
                cur_x[2].wrapping_add(sk_shares[2]),
            ];
            debug_assert_eq!(
                y_shares[0].wrapping_add(y_shares[1]).wrapping_add(y_shares[2]),
                U256::from_le_bytes(&self.pub_key)
            );

            let commits = [
                hash_full_party_view(
                    0,
                    &salt,
                    r_idx,
                    &p_seeds[0],
                    None,
                    &b2a_outputs[0],
                    &nl_outputs[0],
                ),
                hash_full_party_view(
                    1,
                    &salt,
                    r_idx,
                    &p_seeds[1],
                    None,
                    &b2a_outputs[1],
                    &nl_outputs[1],
                ),
                hash_full_party_view(
                    2,
                    &salt,
                    r_idx,
                    &p_seeds[2],
                    Some(&aux_p2),
                    &b2a_outputs[2],
                    &nl_outputs[2],
                ),
            ];

            traces.push(RoundTrace {
                p_seeds,
                aux_p2,
                b2a_outputs,
                nl_outputs,
                commits,
                z_mirrors,
                y_shares,
            });
        }

        // Fiat-Shamir challenge transcript over all commitments, B2A mirror checks, and final y shares
        let mut fs = AeonSponge::new(0x4649_4154_5348_3452);
        fs.absorb_bytes(&self.pub_key);
        fs.absorb_bytes(message);
        fs.absorb_bytes(&salt);
        for tr in &traces {
            for c in &tr.commits {
                fs.absorb_bytes(c);
            }
            for owf_r in 0..OWF_ROUNDS {
                for p in 0..3 {
                    fs.absorb_u256(tr.z_mirrors[owf_r][p]);
                }
            }
            for &y in &tr.y_shares {
                fs.absorb_u256(y);
            }
        }

        let mut rounds = Vec::with_capacity(effective_rounds);
        for tr in traces {
            let chal = loop {
                let w = fs.squeeze_u256().0[0];
                if w < u64::MAX {
                    break (w % 3) as u8;
                }
            };
            let e = chal as usize;
            let en = (e + 1) % 3;
            let eu = (e + 2) % 3;
            let include_p2 = e == 2 || en == 2;
            rounds.push(RoundOpening {
                opened_challenge: chal,
                seed_e: tr.p_seeds[e],
                seed_next: tr.p_seeds[en],
                aux_p2: if include_p2 { Some(tr.aux_p2) } else { None },
                next_b2a_outputs: tr.b2a_outputs[en].to_vec(),
                next_nonlinear_outputs: tr.nl_outputs[en].to_vec(),
                unopened_commitment: tr.commits[eu],
            });
        }

        ZkSignature { salt, rounds }
    }
}

impl ZkPublicKey {
    /// Verifies a compact 4-round AEON-ZK signature via ZKBoo++ deterministic view recomputation.
    pub fn verify(&self, message: &[u8], sig: &ZkSignature) -> Result<()> {
        if sig.rounds.len() < MIN_ZK_ROUNDS {
            return Err(CryptoError::InvalidSignature);
        }
        let pk_u = U256::from_le_bytes(&self.0);
        let params = &*OWF_PARAMS;

        let mut fs = AeonSponge::new(0x4649_4154_5348_3452);
        fs.absorb_bytes(&self.0);
        fs.absorb_bytes(message);
        fs.absorb_bytes(&sig.salt);

        for (r_idx, ro) in sig.rounds.iter().enumerate() {
            if ro.opened_challenge > 2 {
                return Err(CryptoError::InvalidSignature);
            }
            if ro.next_b2a_outputs.len() != TOTAL_B2A_WORDS
                || ro.next_nonlinear_outputs.len() != TOTAL_NONLINEAR_GATES
            {
                return Err(CryptoError::InvalidSignature);
            }
            let e = ro.opened_challenge as usize;
            let en = (e + 1) % 3;
            let eu = (e + 2) % 3;

            let expect_p2 = e == 2 || en == 2;
            if ro.aux_p2.is_some() != expect_p2 {
                return Err(CryptoError::InvalidSignature);
            }

            let te = expand_party_tape(e, &ro.seed_e, if e == 2 { ro.aux_p2 } else { None })?;
            let tn = expand_party_tape(en, &ro.seed_next, if en == 2 { ro.aux_p2 } else { None })?;

            let mut e_b2a_outputs = [U256::ZERO; TOTAL_B2A_WORDS];
            let mut e_nl_outputs = [U256::ZERO; TOTAL_NONLINEAR_GATES];
            let mut z_mirrors = [[U256::ZERO; 3]; OWF_ROUNDS];

            let sk_e = te.wit_shares[0];
            let sk_n = tn.wit_shares[0];
            let mut cur_x_e = sk_e;
            let mut cur_x_n = sk_n;
            let mut g_idx = 0usize;

            for owf_r in 0..OWF_ROUNDS {
                let rp = &params.rounds[owf_r];
                let xr_e = te.wit_shares[1 + owf_r];
                let xr_n = tn.wit_shares[1 + owf_r];

                // 1. Recompute party `e`'s B2A transcript and derive `z_mirror` shares for all 3 parties
                let b_base = owf_r * B2A_WORDS_PER_ROUND;
                let (u_x_e, w_x_e, s_x_e, s_x_n) = b2a_verify_pair(
                    e,
                    cur_x_e,
                    cur_x_n,
                    te.b2a_tapes[b_base],
                    tn.b2a_tapes[b_base],
                    te.b2a_tapes[b_base + 1],
                    tn.b2a_tapes[b_base + 1],
                    ro.next_b2a_outputs[b_base],
                    ro.next_b2a_outputs[b_base + 1],
                )?;
                let (u_xr_e, w_xr_e, s_xr_e, s_xr_n) = b2a_verify_pair(
                    e,
                    xr_e,
                    xr_n,
                    te.b2a_tapes[b_base + 2],
                    tn.b2a_tapes[b_base + 2],
                    te.b2a_tapes[b_base + 3],
                    tn.b2a_tapes[b_base + 3],
                    ro.next_b2a_outputs[b_base + 2],
                    ro.next_b2a_outputs[b_base + 3],
                )?;

                e_b2a_outputs[b_base] = u_x_e;
                e_b2a_outputs[b_base + 1] = w_x_e;
                e_b2a_outputs[b_base + 2] = u_xr_e;
                e_b2a_outputs[b_base + 3] = w_xr_e;

                let z_e = s_xr_e ^ s_x_e.adelic_mirror();
                let z_n = s_xr_n ^ s_x_n.adelic_mirror();
                let z_u = z_e ^ z_n; // Enforces z_0 ^ z_1 ^ z_2 == 0 <=> X_rev == J_256(X)
                z_mirrors[owf_r][e] = z_e;
                z_mirrors[owf_r][en] = z_n;
                z_mirrors[owf_r][eu] = z_u;

                // 2. Recompute party `e`'s 11 arithmetic gates and step party `en` via received outputs
                let z1_e = if e == 0 {
                    cur_x_e.shl_bits(1).wrapping_add(U256::from_u64(6))
                } else {
                    cur_x_e.shl_bits(1)
                };
                let z1_n = if en == 0 {
                    cur_x_n.shl_bits(1).wrapping_add(U256::from_u64(6))
                } else {
                    cur_x_n.shl_bits(1)
                };
                let z2_e = if e == 0 {
                    xr_e.shl_bits(1).wrapping_add(U256::from_u64(10))
                } else {
                    xr_e.shl_bits(1)
                };
                let z2_n = if en == 0 {
                    xr_n.shl_bits(1).wrapping_add(U256::from_u64(10))
                } else {
                    xr_n.shl_bits(1)
                };

                let mut phi1_e = if e == 0 {
                    rp.c1[0].wrapping_add(rp.c1[1].wrapping_mul(z1_e))
                } else {
                    rp.c1[1].wrapping_mul(z1_e)
                };
                let mut phi1_n = if en == 0 {
                    rp.c1[0].wrapping_add(rp.c1[1].wrapping_mul(z1_n))
                } else {
                    rp.c1[1].wrapping_mul(z1_n)
                };
                let mut cur1_e = z1_e;
                let mut cur1_n = z1_n;
                for k in 0..NONLINEAR_MAHLER_SQUARINGS {
                    let out_e = mpc_mul_share(
                        cur1_e,
                        cur1_n,
                        cur1_e,
                        cur1_n,
                        te.nl_tapes[g_idx],
                        tn.nl_tapes[g_idx],
                    );
                    let out_n = ro.next_nonlinear_outputs[g_idx];
                    e_nl_outputs[g_idx] = out_e;
                    phi1_e = phi1_e.wrapping_add(rp.c1[k + 2].wrapping_mul(out_e));
                    phi1_n = phi1_n.wrapping_add(rp.c1[k + 2].wrapping_mul(out_n));
                    cur1_e = out_e;
                    cur1_n = out_n;
                    g_idx += 1;
                }

                let mut phi2_e = if e == 0 {
                    rp.c2[0].wrapping_add(rp.c2[1].wrapping_mul(z2_e))
                } else {
                    rp.c2[1].wrapping_mul(z2_e)
                };
                let mut phi2_n = if en == 0 {
                    rp.c2[0].wrapping_add(rp.c2[1].wrapping_mul(z2_n))
                } else {
                    rp.c2[1].wrapping_mul(z2_n)
                };
                let mut cur2_e = z2_e;
                let mut cur2_n = z2_n;
                for k in 0..NONLINEAR_MAHLER_SQUARINGS {
                    let out_e = mpc_mul_share(
                        cur2_e,
                        cur2_n,
                        cur2_e,
                        cur2_n,
                        te.nl_tapes[g_idx],
                        tn.nl_tapes[g_idx],
                    );
                    let out_n = ro.next_nonlinear_outputs[g_idx];
                    e_nl_outputs[g_idx] = out_e;
                    phi2_e = phi2_e.wrapping_add(rp.c2[k + 2].wrapping_mul(out_e));
                    phi2_n = phi2_n.wrapping_add(rp.c2[k + 2].wrapping_mul(out_n));
                    cur2_e = out_e;
                    cur2_n = out_n;
                    g_idx += 1;
                }

                let lhs_e = if e == 0 {
                    cur_x_e.shl_bits(1).wrapping_add(U256::ONE)
                } else {
                    cur_x_e.shl_bits(1)
                };
                let lhs_n = if en == 0 {
                    cur_x_n.shl_bits(1).wrapping_add(U256::ONE)
                } else {
                    cur_x_n.shl_bits(1)
                };
                let rhs_e = if e == 0 {
                    xr_e.shl_bits(1).wrapping_add(U256::from_u64(3))
                } else {
                    xr_e.shl_bits(1)
                };
                let rhs_n = if en == 0 {
                    xr_n.shl_bits(1).wrapping_add(U256::from_u64(3))
                } else {
                    xr_n.shl_bits(1)
                };

                let prod_e = mpc_mul_share(
                    lhs_e,
                    lhs_n,
                    rhs_e,
                    rhs_n,
                    te.nl_tapes[g_idx],
                    tn.nl_tapes[g_idx],
                );
                let prod_n = ro.next_nonlinear_outputs[g_idx];
                e_nl_outputs[g_idx] = prod_e;
                g_idx += 1;

                cur_x_e = phi1_e
                    .wrapping_add(phi2_e)
                    .wrapping_add(cur_x_e)
                    .wrapping_add(xr_e)
                    .wrapping_add(rp.gamma.wrapping_mul(prod_e));
                cur_x_n = phi1_n
                    .wrapping_add(phi2_n)
                    .wrapping_add(cur_x_n)
                    .wrapping_add(xr_n)
                    .wrapping_add(rp.gamma.wrapping_mul(prod_n));
            }

            let y_e = cur_x_e.wrapping_add(sk_e);
            let y_n = cur_x_n.wrapping_add(sk_n);
            let y_u = pk_u.wrapping_sub(y_e).wrapping_sub(y_n); // Enforces y_0 + y_1 + y_2 == PK
            let mut y_shares = [U256::ZERO; 3];
            y_shares[e] = y_e;
            y_shares[en] = y_n;
            y_shares[eu] = y_u;

            let mut commits = [[0u8; 32]; 3];
            commits[e] = hash_full_party_view(
                e,
                &sig.salt,
                r_idx,
                &ro.seed_e,
                if e == 2 { ro.aux_p2.as_ref() } else { None },
                &e_b2a_outputs,
                &e_nl_outputs,
            );
            commits[en] = hash_full_party_view(
                en,
                &sig.salt,
                r_idx,
                &ro.seed_next,
                if en == 2 { ro.aux_p2.as_ref() } else { None },
                &ro.next_b2a_outputs,
                &ro.next_nonlinear_outputs,
            );
            commits[eu] = ro.unopened_commitment;

            for c in &commits {
                fs.absorb_bytes(c);
            }
            for owf_r in 0..OWF_ROUNDS {
                for p in 0..3 {
                    fs.absorb_u256(z_mirrors[owf_r][p]);
                }
            }
            for &y in &y_shares {
                fs.absorb_u256(y);
            }
        }

        for ro in &sig.rounds {
            let expected_chal = loop {
                let w = fs.squeeze_u256().0[0];
                if w < u64::MAX {
                    break (w % 3) as u8;
                }
            };
            if ro.opened_challenge != expected_chal {
                return Err(CryptoError::InvalidSignature);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_whitebox_b2a_3party_soundness_and_verifier_recomputation() {
        let mut rng = TranscendentalRng::from_seed(&[0x42; 32], 0x4232_4154);

        // Edge cases (carry chains across all 256 bits) + 64 random additive triples
        let mut cases: Vec<[U256; 3]> = vec![
            [U256::ZERO, U256::ZERO, U256::ZERO],
            [U256::MAX, U256::ONE, U256::ZERO],
            [U256::MAX, U256::MAX, U256::MAX],
            [U256::MAX, U256::ZERO, U256::ONE],
            [U256([0, 0, 0, 1u64 << 63]), U256([0, 0, 0, 1u64 << 63]), U256::MAX],
        ];
        for _ in 0..64 {
            cases.push([rng.next_u256(), rng.next_u256(), rng.next_u256()]);
        }

        for a in cases {
            let r_u = [rng.next_u256(), rng.next_u256(), rng.next_u256()];
            let r_c = [rng.next_u256(), rng.next_u256(), rng.next_u256()];
            let (s, u, w) = b2a_all_parties(a, r_u, r_c);

            // Exact Boolean-to-Arithmetic identity over Z/2^256Z
            let expected = a[0].wrapping_add(a[1]).wrapping_add(a[2]);
            assert_eq!(s[0] ^ s[1] ^ s[2], expected);

            // All 3 challenge pairs (0,1), (1,2), (2,0) must recompute identically
            for e in 0..3usize {
                let en = (e + 1) % 3;
                let (u_e, w_e, s_e, s_en) = b2a_verify_pair(
                    e, a[e], a[en], r_u[e], r_u[en], r_c[e], r_c[en], u[en], w[en],
                )
                .expect("honest pair must verify");
                assert_eq!(u_e, u[e]);
                assert_eq!(w_e, w[e]);
                assert_eq!(s_e, s[e]);
                assert_eq!(s_en, s[en]);
            }
        }
    }
}
