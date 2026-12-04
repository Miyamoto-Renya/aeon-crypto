use crate::error::{CryptoError, Result};
use crate::padic::{ct_eq_bytes, U256, FACTS_256};
use crate::rng::TranscendentalRng;
use crate::symmetric::{Aeon256, AeonSponge};
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Strict minimum round count enforcing >= 128-bit soundness: `(2/3)^219 < 2^-128.1`.
pub const MIN_ZK_ROUNDS: usize = 219;
pub const DEFAULT_ZK_ROUNDS: usize = 219;

/// Number of composed Dual-Mirror Mahler-Euler OWF rounds with Davies-Meyer feed-forward:
/// `PK = F_2(F_1(SK)) + SK mod 2^256`.
/// Composing 2 rounds diffuses middle bits of `SK` into low bits of `F_2(F_1(SK))` (blocking
/// both-ends 2-adic lifting), while adding `+ SK` blocks independent layer-peeling inversion of `F_2`.
pub const OWF_ROUNDS: usize = 2;

const NONLINEAR_MAHLER_SQUARINGS: usize = 7;
const NONLINEAR_GATES_PER_ROUND: usize = 2 * NONLINEAR_MAHLER_SQUARINGS + 1; // 15 per OWF round
const TOTAL_NONLINEAR_GATES: usize = OWF_ROUNDS * NONLINEAR_GATES_PER_ROUND; // 30 total
const TOTAL_BIT_GATES: usize = OWF_ROUNDS * 256; // 512 total
const LINK_GATE_IDX: usize = NONLINEAR_GATES_PER_ROUND - 1; // Gate 14 links Round 1 -> Round 2

struct OwfRoundParams {
    c1: [U256; NONLINEAR_MAHLER_SQUARINGS + 2],
    c2: [U256; NONLINEAR_MAHLER_SQUARINGS + 2],
    gamma: U256,
    gamma_inv: U256,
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
    let gamma_inv = gamma.inv_odd();
    OwfRoundParams {
        c1,
        c2,
        gamma,
        gamma_inv,
    }
}

static OWF_PARAMS: LazyLock<PublicOwfParams> = LazyLock::new(|| {
    let mut rng = TranscendentalRng::from_u256(
        U256([
            0xAE0E_5A4B_1676_1760,
            0x1852_1929_2026_1204,
            0x2718_2818_2845_9045,
            0x3141_5926_5358_9793,
        ]),
        0x5A4B_5F4F_5746_3252,
    );
    let r0 = generate_owf_round_params(&mut rng);
    let r1 = generate_owf_round_params(&mut rng);
    PublicOwfParams { rounds: [r0, r1] }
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

    // Include linear feed-forward (x + x_rev) so even bit 0 depends on both ends (0 extra MPC gates)
    phi1.wrapping_add(phi2)
        .wrapping_add(x)
        .wrapping_add(x_rev)
        .wrapping_add(cross)
}

/// Evaluates the 2-round 32-byte Dual-Mirror Mahler-Euler Transcendental One-Way Function
/// with Davies-Meyer feed-forward: `PK = F_2(F_1(SK)) + SK mod 2^256`.
/// Feed-forward prevents independent layer-by-layer peeling (`F_2^-1` then `F_1^-1`).
pub fn eval_dual_mirror_owf(sk: U256) -> U256 {
    let params = &*OWF_PARAMS;
    let mid = eval_dual_mirror_round(&params.rounds[0], sk);
    eval_dual_mirror_round(&params.rounds[1], mid).wrapping_add(sk)
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ZkPublicKey(pub [u8; 32]);

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ZkSecretKey {
    secret: [u8; 32],
    pub_key: [u8; 32],
}

/// Seed-compressed party view for 2-round Dual-Mirror OWF:
/// - Party 0 expands all 512 bit shares, 512 bit-check masks, and 30 nonlinear masks from `party_seed`.
/// - Party 1 expands 512 bit shares + 29 nonlinear masks from `party_seed`, carrying `aux_bit_r` (512) and `aux_link_r`.
/// - Party 2 expands 29 nonlinear masks from `party_seed`, carrying `aux_bit_shares` (512), `aux_bit_r` (512), and `aux_link_r`.
///
/// Unopened party's `party_seed` is derived strictly from `(secret_key, salt, message)` and NEVER revealed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PartyView {
    pub party_seed: [u8; 32],
    pub aux_bit_shares: Vec<U256>, // empty for p=0,1; len 512 for p=2
    pub aux_bit_r: Vec<U256>,      // empty for p=0; len 512 for p=1,2
    pub aux_link_r: Option<U256>,  // None for p=0; Some for p=1,2 (binds Round 1 output == Round 2 input)
    pub nonlinear_outputs: [U256; TOTAL_NONLINEAR_GATES],
    pub y_share: U256,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RoundOpening {
    pub opened_challenge: u8,
    pub view_e: PartyView,
    pub view_next: PartyView,
    pub unopened_commitment: [u8; 32],
    pub y_shares: [U256; 3],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ZkSignature {
    pub salt: [u8; 32],
    pub rounds: Vec<RoundOpening>,
}

/// Fast deterministic tape expansion from a 32-byte secret party seed using `Aeon256` stream mode.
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

fn reconstruct_party_tapes(
    party_idx: usize,
    view: &PartyView,
) -> Result<(Vec<U256>, Vec<U256>, Vec<U256>)> {
    match party_idx {
        0 => {
            if !view.aux_bit_shares.is_empty()
                || !view.aux_bit_r.is_empty()
                || view.aux_link_r.is_some()
            {
                return Err(CryptoError::InvalidSignature);
            }
            let words = expand_party_seed_words(
                &view.party_seed,
                0x5030,
                TOTAL_BIT_GATES + TOTAL_BIT_GATES + TOTAL_NONLINEAR_GATES,
            );
            let b_sh = words[..TOTAL_BIT_GATES].to_vec();
            let b_rt = words[TOTAL_BIT_GATES..2 * TOTAL_BIT_GATES].to_vec();
            let nl_rt = words[2 * TOTAL_BIT_GATES..].to_vec();
            Ok((b_sh, b_rt, nl_rt))
        }
        1 => {
            let Some(link_r) = view.aux_link_r else {
                return Err(CryptoError::InvalidSignature);
            };
            if !view.aux_bit_shares.is_empty() || view.aux_bit_r.len() != TOTAL_BIT_GATES {
                return Err(CryptoError::InvalidSignature);
            }
            let words = expand_party_seed_words(
                &view.party_seed,
                0x5031,
                TOTAL_BIT_GATES + TOTAL_NONLINEAR_GATES,
            );
            let b_sh = words[..TOTAL_BIT_GATES].to_vec();
            let mut nl_rt = words[TOTAL_BIT_GATES..].to_vec();
            nl_rt[LINK_GATE_IDX] = link_r;
            Ok((b_sh, view.aux_bit_r.clone(), nl_rt))
        }
        2 => {
            let Some(link_r) = view.aux_link_r else {
                return Err(CryptoError::InvalidSignature);
            };
            if view.aux_bit_shares.len() != TOTAL_BIT_GATES
                || view.aux_bit_r.len() != TOTAL_BIT_GATES
            {
                return Err(CryptoError::InvalidSignature);
            }
            let mut nl_rt =
                expand_party_seed_words(&view.party_seed, 0x5032, TOTAL_NONLINEAR_GATES);
            nl_rt[LINK_GATE_IDX] = link_r;
            Ok((view.aux_bit_shares.clone(), view.aux_bit_r.clone(), nl_rt))
        }
        _ => Err(CryptoError::InvalidSignature),
    }
}

fn hash_party_view(
    party_idx: usize,
    salt: &[u8; 32],
    round_idx: usize,
    view: &PartyView,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(
        128 + (view.aux_bit_shares.len() + view.aux_bit_r.len() + TOTAL_NONLINEAR_GATES + 2) * 32,
    );
    buf.extend_from_slice(salt);
    buf.extend_from_slice(&(round_idx as u64).to_le_bytes());
    buf.push(party_idx as u8);
    buf.extend_from_slice(&view.party_seed);
    match view.aux_link_r {
        Some(lr) => {
            buf.push(1u8);
            buf.extend_from_slice(&lr.to_le_bytes());
        }
        None => {
            buf.push(0u8);
        }
    }
    for w in &view.aux_bit_shares {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    for w in &view.aux_bit_r {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    for w in &view.nonlinear_outputs {
        buf.extend_from_slice(&w.to_le_bytes());
    }
    buf.extend_from_slice(&view.y_share.to_le_bytes());
    AeonSponge::hash_u256(0x5A4B_5649_4557_3252, &buf).to_le_bytes()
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

    /// Produces a standard >= 219-round (128-bit soundness) signature for 2-round AEON-OWF.
    pub fn sign(&self, message: &[u8]) -> ZkSignature {
        self.sign_with_rounds(message, DEFAULT_ZK_ROUNDS)
    }

    /// Produces a signature with `num_rounds` repetitions (clamped to at least `MIN_ZK_ROUNDS = 219`).
    pub fn sign_with_rounds(&self, message: &[u8], num_rounds: usize) -> ZkSignature {
        let effective_rounds = num_rounds.max(MIN_ZK_ROUNDS);
        let sk_u = U256::from_le_bytes(&self.secret);
        let params = &*OWF_PARAMS;
        let mid_u = eval_dual_mirror_round(&params.rounds[0], sk_u);
        let round_witnesses = [sk_u, mid_u];

        // 1. Public salt derived from (secret, message), plus SEPARATE unexposed master secret tape seed
        let mut derivation_sp = AeonSponge::new(0x5349_475F_4D41_5354);
        derivation_sp.absorb_bytes(&self.secret);
        derivation_sp.absorb_bytes(message);
        let salt = derivation_sp.squeeze_u256().to_le_bytes();

        // CRITICAL ISOLATION: secret_tape_seed binds `self.secret` with domain separation and is NEVER published
        let mut priv_sp = AeonSponge::new(0x5349_475F_5052_4956);
        priv_sp.absorb_bytes(&self.secret);
        priv_sp.absorb_bytes(&salt);
        priv_sp.absorb_bytes(message);
        let mut secret_tape_seed = priv_sp.squeeze_u256().to_le_bytes();
        let mut secret_rng = TranscendentalRng::from_seed(&secret_tape_seed, 0x5A4B_5345_4352);
        secret_tape_seed.zeroize();

        let mut all_views: Vec<[PartyView; 3]> = Vec::with_capacity(effective_rounds);
        let mut all_commits: Vec<[[u8; 32]; 3]> = Vec::with_capacity(effective_rounds);

        for r_idx in 0..effective_rounds {
            let p_seeds: [[u8; 32]; 3] = [
                secret_rng.next_u256().to_le_bytes(),
                secret_rng.next_u256().to_le_bytes(),
                secret_rng.next_u256().to_le_bytes(),
            ];

            let words0 = expand_party_seed_words(
                &p_seeds[0],
                0x5030,
                TOTAL_BIT_GATES + TOTAL_BIT_GATES + TOTAL_NONLINEAR_GATES,
            );
            let words1 = expand_party_seed_words(
                &p_seeds[1],
                0x5031,
                TOTAL_BIT_GATES + TOTAL_NONLINEAR_GATES,
            );
            let mut nl_rt2 =
                expand_party_seed_words(&p_seeds[2], 0x5032, TOTAL_NONLINEAR_GATES);

            let b0 = &words0[..TOTAL_BIT_GATES];
            let r0_bits = &words0[TOTAL_BIT_GATES..2 * TOTAL_BIT_GATES];
            let nl_rt0 = &words0[2 * TOTAL_BIT_GATES..];

            let b1 = &words1[..TOTAL_BIT_GATES];
            let mut nl_rt1 = words1[TOTAL_BIT_GATES..].to_vec();

            // Build party 2's additive shares for all 512 bits (256 for sk, 256 for mid)
            let mut b2 = Vec::with_capacity(TOTAL_BIT_GATES);
            for (owf_r, &wit) in round_witnesses.iter().enumerate() {
                let base = owf_r * 256;
                for b_i in 0..256 {
                    let idx = base + b_i;
                    let true_bit = if wit.bit(b_i) { U256::ONE } else { U256::ZERO };
                    b2.push(true_bit.wrapping_sub(b0[idx]).wrapping_sub(b1[idx]));
                }
            }

            // Align r1_bits and r2_bits so all 512 bit-check outputs vanish identically (z_0 = z_1 = z_2 = 0)
            let mut r1_bits = Vec::with_capacity(TOTAL_BIT_GATES);
            let mut r2_bits = Vec::with_capacity(TOTAL_BIT_GATES);
            for idx in 0..TOTAL_BIT_GATES {
                let x = [b0[idx], b1[idx], b2[idx]];
                let y = [b0[idx].wrapping_sub(U256::ONE), b1[idx], b2[idx]];
                let raw0 = x[0]
                    .wrapping_mul(y[0])
                    .wrapping_add(x[0].wrapping_mul(y[1]))
                    .wrapping_add(x[1].wrapping_mul(y[0]));
                let raw1 = x[1]
                    .wrapping_mul(y[1])
                    .wrapping_add(x[1].wrapping_mul(y[2]))
                    .wrapping_add(x[2].wrapping_mul(y[1]));
                let r1 = raw0.wrapping_add(r0_bits[idx]);
                let r2 = raw1.wrapping_add(r1);
                r1_bits.push(r1);
                r2_bits.push(r2);
            }

            let b_all = [b0, b1, b2.as_slice()];

            // Reassemble linear shares of X and J_256(X) for both OWF rounds
            let mut x_sh = [[U256::ZERO; 3]; OWF_ROUNDS];
            let mut x_rev_sh = [[U256::ZERO; 3]; OWF_ROUNDS];
            for owf_r in 0..OWF_ROUNDS {
                let base = owf_r * 256;
                for p in 0..3 {
                    for b_i in 0..256 {
                        x_sh[owf_r][p] =
                            x_sh[owf_r][p].wrapping_add(b_all[p][base + b_i].shl_bits(b_i));
                        x_rev_sh[owf_r][p] = x_rev_sh[owf_r][p]
                            .wrapping_add(b_all[p][base + (255 - b_i)].shl_bits(b_i));
                    }
                }
            }

            let mut nl_outputs = [[U256::ZERO; TOTAL_NONLINEAR_GATES]; 3];
            let mut aux_link_r1 = U256::ZERO;
            let mut aux_link_r2 = U256::ZERO;
            let mut y_shares = [U256::ZERO; 3];
            let mut g_idx = 0usize;

            for owf_r in 0..OWF_ROUNDS {
                let rp = &params.rounds[owf_r];
                let z1 = [
                    x_sh[owf_r][0].shl_bits(1).wrapping_add(U256::from_u64(6)),
                    x_sh[owf_r][1].shl_bits(1),
                    x_sh[owf_r][2].shl_bits(1),
                ];
                let z2 = [
                    x_rev_sh[owf_r][0]
                        .shl_bits(1)
                        .wrapping_add(U256::from_u64(10)),
                    x_rev_sh[owf_r][1].shl_bits(1),
                    x_rev_sh[owf_r][2].shl_bits(1),
                ];

                let mut phi1 = [
                    rp.c1[0].wrapping_add(rp.c1[1].wrapping_mul(z1[0])),
                    rp.c1[1].wrapping_mul(z1[1]),
                    rp.c1[1].wrapping_mul(z1[2]),
                ];
                let mut cur1 = z1;
                for k in 0..NONLINEAR_MAHLER_SQUARINGS {
                    let nl_tapes = [nl_rt0, nl_rt1.as_slice(), nl_rt2.as_slice()];
                    let mut next1 = [U256::ZERO; 3];
                    for p in 0..3 {
                        let pn = (p + 1) % 3;
                        next1[p] = mpc_mul_share(
                            cur1[p],
                            cur1[pn],
                            cur1[p],
                            cur1[pn],
                            nl_tapes[p][g_idx],
                            nl_tapes[pn][g_idx],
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
                    let nl_tapes = [nl_rt0, nl_rt1.as_slice(), nl_rt2.as_slice()];
                    let mut next2 = [U256::ZERO; 3];
                    for p in 0..3 {
                        let pn = (p + 1) % 3;
                        next2[p] = mpc_mul_share(
                            cur2[p],
                            cur2[pn],
                            cur2[p],
                            cur2[pn],
                            nl_tapes[p][g_idx],
                            nl_tapes[pn][g_idx],
                        );
                        nl_outputs[p][g_idx] = next2[p];
                        phi2[p] = phi2[p].wrapping_add(rp.c2[k + 2].wrapping_mul(next2[p]));
                    }
                    cur2 = next2;
                    g_idx += 1;
                }

                let lhs = [
                    x_sh[owf_r][0].shl_bits(1).wrapping_add(U256::ONE),
                    x_sh[owf_r][1].shl_bits(1),
                    x_sh[owf_r][2].shl_bits(1),
                ];
                let rhs = [
                    x_rev_sh[owf_r][0]
                        .shl_bits(1)
                        .wrapping_add(U256::from_u64(3)),
                    x_rev_sh[owf_r][1].shl_bits(1),
                    x_rev_sh[owf_r][2].shl_bits(1),
                ];

                let mut lin = [U256::ZERO; 3];
                for p in 0..3 {
                    lin[p] = phi1[p]
                        .wrapping_add(phi2[p])
                        .wrapping_add(x_sh[owf_r][p])
                        .wrapping_add(x_rev_sh[owf_r][p]);
                }

                // For Round 0, align r_link_1 and r_link_2 so that `mid_p == x_sh[1][p]` identically
                // for all 3 parties (zero extra bytes in RoundOpening, 100% sound & perfect ZK).
                if owf_r == 0 {
                    debug_assert_eq!(g_idx, LINK_GATE_IDX);
                    let raw0 = lhs[0]
                        .wrapping_mul(rhs[0])
                        .wrapping_add(lhs[0].wrapping_mul(rhs[1]))
                        .wrapping_add(lhs[1].wrapping_mul(rhs[0]));
                    let raw1 = lhs[1]
                        .wrapping_mul(rhs[1])
                        .wrapping_add(lhs[1].wrapping_mul(rhs[2]))
                        .wrapping_add(lhs[2].wrapping_mul(rhs[1]));

                    let delta0 = rp
                        .gamma_inv
                        .wrapping_mul(x_sh[1][0].wrapping_sub(lin[0]))
                        .wrapping_sub(raw0);
                    let delta1 = rp
                        .gamma_inv
                        .wrapping_mul(x_sh[1][1].wrapping_sub(lin[1]))
                        .wrapping_sub(raw1);

                    let r_link_0 = nl_rt0[g_idx];
                    aux_link_r1 = r_link_0.wrapping_sub(delta0);
                    aux_link_r2 = aux_link_r1.wrapping_sub(delta1);
                    nl_rt1[g_idx] = aux_link_r1;
                    nl_rt2[g_idx] = aux_link_r2;
                }

                let nl_tapes = [nl_rt0, nl_rt1.as_slice(), nl_rt2.as_slice()];
                for p in 0..3 {
                    let pn = (p + 1) % 3;
                    let prod_p = mpc_mul_share(
                        lhs[p],
                        lhs[pn],
                        rhs[p],
                        rhs[pn],
                        nl_tapes[p][g_idx],
                        nl_tapes[pn][g_idx],
                    );
                    nl_outputs[p][g_idx] = prod_p;
                    let round_out_p = lin[p].wrapping_add(rp.gamma.wrapping_mul(prod_p));
                    if owf_r == 0 {
                        debug_assert_eq!(round_out_p, x_sh[1][p]);
                    } else {
                        // Davies-Meyer feed-forward (+ SK): 100% linear (0 extra MPC gates)
                        y_shares[p] = round_out_p.wrapping_add(x_sh[0][p]);
                    }
                }
                g_idx += 1;
            }
            debug_assert_eq!(g_idx, TOTAL_NONLINEAR_GATES);
            debug_assert_eq!(
                y_shares[0].wrapping_add(y_shares[1]).wrapping_add(y_shares[2]),
                U256::from_le_bytes(&self.pub_key)
            );

            let views = [
                PartyView {
                    party_seed: p_seeds[0],
                    aux_bit_shares: Vec::new(),
                    aux_bit_r: Vec::new(),
                    aux_link_r: None,
                    nonlinear_outputs: nl_outputs[0],
                    y_share: y_shares[0],
                },
                PartyView {
                    party_seed: p_seeds[1],
                    aux_bit_shares: Vec::new(),
                    aux_bit_r: r1_bits,
                    aux_link_r: Some(aux_link_r1),
                    nonlinear_outputs: nl_outputs[1],
                    y_share: y_shares[1],
                },
                PartyView {
                    party_seed: p_seeds[2],
                    aux_bit_shares: b2,
                    aux_bit_r: r2_bits,
                    aux_link_r: Some(aux_link_r2),
                    nonlinear_outputs: nl_outputs[2],
                    y_share: y_shares[2],
                },
            ];
            let commits = [
                hash_party_view(0, &salt, r_idx, &views[0]),
                hash_party_view(1, &salt, r_idx, &views[1]),
                hash_party_view(2, &salt, r_idx, &views[2]),
            ];
            all_views.push(views);
            all_commits.push(commits);
        }

        let mut fs = AeonSponge::new(0x4649_4154_5348_3252);
        fs.absorb_bytes(&self.pub_key);
        fs.absorb_bytes(message);
        fs.absorb_bytes(&salt);
        for (r_idx, commits) in all_commits.iter().enumerate() {
            for c in commits {
                fs.absorb_bytes(c);
            }
            for view in &all_views[r_idx] {
                fs.absorb_u256(view.y_share);
            }
        }

        let mut rounds = Vec::with_capacity(effective_rounds);
        for (r_idx, views) in all_views.into_iter().enumerate() {
            // Rejection-sampled unbiased challenge in {0, 1, 2} (2^64 - 1 is divisible by 3)
            let chal = loop {
                let w = fs.squeeze_u256().0[0];
                if w < u64::MAX {
                    break (w % 3) as u8;
                }
            };
            let e = chal as usize;
            let en = (e + 1) % 3;
            let eu = (e + 2) % 3;
            let y_shares = [views[0].y_share, views[1].y_share, views[2].y_share];
            rounds.push(RoundOpening {
                opened_challenge: chal,
                view_e: views[e].clone(),
                view_next: views[en].clone(),
                unopened_commitment: all_commits[r_idx][eu],
                y_shares,
            });
        }

        ZkSignature { salt, rounds }
    }
}

impl ZkPublicKey {
    /// Verifies a 2-round OWF signature, strictly enforcing `sig.rounds.len() >= MIN_ZK_ROUNDS` (219 rounds = 128-bit soundness).
    pub fn verify(&self, message: &[u8], sig: &ZkSignature) -> Result<()> {
        if sig.rounds.len() < MIN_ZK_ROUNDS {
            return Err(CryptoError::InvalidSignature);
        }
        let pk_u = U256::from_le_bytes(&self.0);
        let params = &*OWF_PARAMS;

        let mut reconstructed_commits: Vec<[[u8; 32]; 3]> = Vec::with_capacity(sig.rounds.len());

        for (r_idx, ro) in sig.rounds.iter().enumerate() {
            if ro.opened_challenge > 2 {
                return Err(CryptoError::InvalidSignature);
            }
            let e = ro.opened_challenge as usize;
            let en = (e + 1) % 3;
            let eu = (e + 2) % 3;

            let ve = &ro.view_e;
            let vn = &ro.view_next;

            if ro.y_shares[e].ct_eq(&ve.y_share) != 1 || ro.y_shares[en].ct_eq(&vn.y_share) != 1 {
                return Err(CryptoError::InvalidSignature);
            }
            let y_sum = ro.y_shares[0]
                .wrapping_add(ro.y_shares[1])
                .wrapping_add(ro.y_shares[2]);
            if y_sum.ct_eq(&pk_u) != 1 {
                return Err(CryptoError::InvalidSignature);
            }

            let (be, re_bits, re_nl) = reconstruct_party_tapes(e, ve)?;
            let (bn, rn_bits, rn_nl) = reconstruct_party_tapes(en, vn)?;

            // Verify all 512 bit-validity gates (256 per OWF round) evaluate strictly to zero
            let mut x_e = [U256::ZERO; OWF_ROUNDS];
            let mut x_n = [U256::ZERO; OWF_ROUNDS];
            let mut xr_e = [U256::ZERO; OWF_ROUNDS];
            let mut xr_n = [U256::ZERO; OWF_ROUNDS];

            for owf_r in 0..OWF_ROUNDS {
                let base = owf_r * 256;
                for b_i in 0..256 {
                    let idx = base + b_i;
                    let xe_i = be[idx];
                    let xn_i = bn[idx];
                    let ye_i = if e == 0 {
                        xe_i.wrapping_sub(U256::ONE)
                    } else {
                        xe_i
                    };
                    let yn_i = if en == 0 {
                        xn_i.wrapping_sub(U256::ONE)
                    } else {
                        xn_i
                    };
                    let z_bit = mpc_mul_share(xe_i, xn_i, ye_i, yn_i, re_bits[idx], rn_bits[idx]);
                    if z_bit.ct_is_zero() != 1 {
                        return Err(CryptoError::InvalidSignature);
                    }
                    x_e[owf_r] = x_e[owf_r].wrapping_add(xe_i.shl_bits(b_i));
                    x_n[owf_r] = x_n[owf_r].wrapping_add(xn_i.shl_bits(b_i));
                    xr_e[owf_r] = xr_e[owf_r].wrapping_add(be[base + (255 - b_i)].shl_bits(b_i));
                    xr_n[owf_r] = xr_n[owf_r].wrapping_add(bn[base + (255 - b_i)].shl_bits(b_i));
                }
            }

            // Verify both composed Dual-Mirror OWF rounds and their exact intermediate linkage
            let mut g_idx = 0usize;
            for owf_r in 0..OWF_ROUNDS {
                let rp = &params.rounds[owf_r];

                let z1_e = x_e[owf_r]
                    .shl_bits(1)
                    .wrapping_add(if e == 0 { U256::from_u64(6) } else { U256::ZERO });
                let z1_n = x_n[owf_r]
                    .shl_bits(1)
                    .wrapping_add(if en == 0 { U256::from_u64(6) } else { U256::ZERO });
                let z2_e = xr_e[owf_r]
                    .shl_bits(1)
                    .wrapping_add(if e == 0 { U256::from_u64(10) } else { U256::ZERO });
                let z2_n = xr_n[owf_r]
                    .shl_bits(1)
                    .wrapping_add(if en == 0 { U256::from_u64(10) } else { U256::ZERO });

                let mut phi1_e = rp.c1[1]
                    .wrapping_mul(z1_e)
                    .wrapping_add(if e == 0 { rp.c1[0] } else { U256::ZERO });
                let mut cur1_e = z1_e;
                let mut cur1_n = z1_n;
                for k in 0..NONLINEAR_MAHLER_SQUARINGS {
                    let expected =
                        mpc_mul_share(cur1_e, cur1_n, cur1_e, cur1_n, re_nl[g_idx], rn_nl[g_idx]);
                    if ve.nonlinear_outputs[g_idx].ct_eq(&expected) != 1 {
                        return Err(CryptoError::InvalidSignature);
                    }
                    cur1_e = ve.nonlinear_outputs[g_idx];
                    cur1_n = vn.nonlinear_outputs[g_idx];
                    phi1_e = phi1_e.wrapping_add(rp.c1[k + 2].wrapping_mul(cur1_e));
                    g_idx += 1;
                }

                let mut phi2_e = rp.c2[1]
                    .wrapping_mul(z2_e)
                    .wrapping_add(if e == 0 { rp.c2[0] } else { U256::ZERO });
                let mut cur2_e = z2_e;
                let mut cur2_n = z2_n;
                for k in 0..NONLINEAR_MAHLER_SQUARINGS {
                    let expected =
                        mpc_mul_share(cur2_e, cur2_n, cur2_e, cur2_n, re_nl[g_idx], rn_nl[g_idx]);
                    if ve.nonlinear_outputs[g_idx].ct_eq(&expected) != 1 {
                        return Err(CryptoError::InvalidSignature);
                    }
                    cur2_e = ve.nonlinear_outputs[g_idx];
                    cur2_n = vn.nonlinear_outputs[g_idx];
                    phi2_e = phi2_e.wrapping_add(rp.c2[k + 2].wrapping_mul(cur2_e));
                    g_idx += 1;
                }

                let lhs_e = x_e[owf_r]
                    .shl_bits(1)
                    .wrapping_add(if e == 0 { U256::ONE } else { U256::ZERO });
                let lhs_n = x_n[owf_r]
                    .shl_bits(1)
                    .wrapping_add(if en == 0 { U256::ONE } else { U256::ZERO });
                let rhs_e = xr_e[owf_r]
                    .shl_bits(1)
                    .wrapping_add(if e == 0 { U256::from_u64(3) } else { U256::ZERO });
                let rhs_n = xr_n[owf_r]
                    .shl_bits(1)
                    .wrapping_add(if en == 0 { U256::from_u64(3) } else { U256::ZERO });

                let expected_cross =
                    mpc_mul_share(lhs_e, lhs_n, rhs_e, rhs_n, re_nl[g_idx], rn_nl[g_idx]);
                if ve.nonlinear_outputs[g_idx].ct_eq(&expected_cross) != 1 {
                    return Err(CryptoError::InvalidSignature);
                }

                let expected_out_e = phi1_e
                    .wrapping_add(phi2_e)
                    .wrapping_add(x_e[owf_r])
                    .wrapping_add(xr_e[owf_r])
                    .wrapping_add(rp.gamma.wrapping_mul(expected_cross));

                if owf_r == 0 {
                    // Enforce exact Round 1 output == Round 2 bit-decomposed input
                    if expected_out_e.ct_eq(&x_e[1]) != 1 {
                        return Err(CryptoError::InvalidSignature);
                    }
                } else {
                    // Enforce Davies-Meyer feed-forward: y_e == F_2(mid)_e + SK_e
                    let expected_ye = expected_out_e.wrapping_add(x_e[0]);
                    if ve.y_share.ct_eq(&expected_ye) != 1 {
                        return Err(CryptoError::InvalidSignature);
                    }
                }
                g_idx += 1;
            }

            let mut commits = [[0u8; 32]; 3];
            commits[e] = hash_party_view(e, &sig.salt, r_idx, ve);
            commits[en] = hash_party_view(en, &sig.salt, r_idx, vn);
            commits[eu] = ro.unopened_commitment;
            reconstructed_commits.push(commits);
        }

        let mut fs = AeonSponge::new(0x4649_4154_5348_3252);
        fs.absorb_bytes(&self.0);
        fs.absorb_bytes(message);
        fs.absorb_bytes(&sig.salt);
        for (r_idx, commits) in reconstructed_commits.iter().enumerate() {
            for c in commits {
                fs.absorb_bytes(c);
            }
            for p in 0..3 {
                fs.absorb_u256(sig.rounds[r_idx].y_shares[p]);
            }
        }
        for ro in &sig.rounds {
            let expected_chal = loop {
                let w = fs.squeeze_u256().0[0];
                if w < u64::MAX {
                    break (w % 3) as u8;
                }
            };
            if !ct_eq_bytes(&[ro.opened_challenge], &[expected_chal]) {
                return Err(CryptoError::InvalidSignature);
            }
        }
        Ok(())
    }
}
