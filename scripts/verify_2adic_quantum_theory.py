import math
import random
from collections import deque

# ==============================================================================
# REPRODUCIBLE VERIFICATION FOR docs/QUANTUM_COMPLEXITY_PROOF.md
# 1) Lemma 3.1 & Theorem 3: Constructive 3-SAT <=_p 2ADIC-MIRROR-SOLVE reduction
# 2) Theorem 2: Exact S_{2^N} generation & Pro-2 Sylow 2-subgroup breakout
# 3) Theorem 4: Exact 10-qubit QFT_{1024} (Shor) & WHT_{1024} (Simon) flatness
# ==============================================================================

def j_mirror(x: int, n_bits: int) -> int:
    """Adelic reciprocal mirror J_N: bit reversal on Z / 2^N Z."""
    res = 0
    for i in range(n_bits):
        if (x >> i) & 1:
            res |= 1 << (n_bits - 1 - i)
    return res

def extract_bit_via_2adic_mirror(x: int, i: int, n_bits: int) -> int:
    """Lemma 3.1: bit_i(X) = J_N(2^(N-1) * J_N(2^(N-1-i) * X mod 2^N) mod 2^N)."""
    mask = (1 << n_bits) - 1
    t1 = (x * (1 << (n_bits - 1 - i))) & mask
    t2 = j_mirror(t1, n_bits)
    t3 = (t2 * (1 << (n_bits - 1))) & mask
    return j_mirror(t3, n_bits)

def eval_3sat_as_single_2adic_mirror_eq(x: int, clauses: list, n_bits: int) -> int:
    """Theorem 3: Single univariate equation E_Phi(X) ≡ 0 (mod 2^N) encoding 3-SAT."""
    mask = (1 << n_bits) - 1
    total = 0
    for clause in clauses:
        prod = 1
        for (var_idx, is_neg) in clause:
            b = extract_bit_via_2adic_mirror(x, var_idx, n_bits)
            lit = (1 - b) if is_neg else b
            prod = (prod * (1 - lit)) & mask
        total = (total + prod) & mask
    return total

def verify_reduction():
    print("=== 1. CONSTRUCTIVE REDUCTION: 3-SAT <=_p 2ADIC-MIRROR-SOLVE ===")
    n_bits = 10
    rng = random.Random(2026_1207)

    for x in range(1 << n_bits):
        for i in range(n_bits):
            assert extract_bit_via_2adic_mirror(x, i, n_bits) == ((x >> i) & 1)
    print(f"  [Lemma 3.1 OK] Exact bit extraction verified on all {1 << n_bits} x {n_bits} = {(1<<n_bits)*n_bits} inputs.")

    sat_cnt = unsat_cnt = 0
    for inst in range(20):
        num_clauses = 42 if inst < 10 else 65
        clauses = [
            [(v, rng.choice([False, True])) for v in rng.sample(range(n_bits), 3)]
            for _ in range(num_clauses)
        ]
        sat_sols = set()
        eq_sols = set()
        for x in range(1 << n_bits):
            if all(any((((x >> v) & 1) == (0 if neg else 1)) for (v, neg) in cl) for cl in clauses):
                sat_sols.add(x)
            if eval_3sat_as_single_2adic_mirror_eq(x, clauses, n_bits) == 0:
                eq_sols.add(x)
        assert sat_sols == eq_sols
        if sat_sols:
            sat_cnt += 1
        else:
            unsat_cnt += 1
    print(f"  [Theorem 3 OK] 20/20 random 3-SAT instances ({sat_cnt} SAT, {unsat_cnt} UNSAT) 100% solution-set bijection.")

def verify_group_generation():
    print("\n=== 2. SYMMETRIC GROUP GENERATION (THEOREM 2) ===")
    n_bits = 3
    m = 1 << n_bits
    mask = m - 1
    t_perm = tuple((x + 1) & mask for x in range(m))
    j_perm = tuple(j_mirror(x, n_bits) for x in range(m))
    id_p = tuple(range(m))
    seen = {id_p}
    dq = deque([id_p])
    while dq:
        cur = dq.popleft()
        for g in (t_perm, j_perm):
            nxt = tuple(g[cur[i]] for i in range(m))
            if nxt not in seen:
                seen.add(nxt)
                dq.append(nxt)
    assert len(seen) == math.factorial(m)
    print(f"  [Theorem 2 OK] N=3 (M=8): |<T, J_3>| = {len(seen):,} == 8! = |S_8| (exact full symmetric group).")

def verify_quantum_spectra():
    print("\n=== 3. EXACT 10-QUBIT QFT (SHOR), WHT (SIMON) & PRO-2 BREAKOUT (THEOREM 4) ===")
    n_bits = 10
    m = 1 << n_bits
    mask = m - 1

    facts = [1]
    for n in range(1, 14):
        facts.append((facts[-1] * n) & mask)

    def make_euler_coeffs(seed):
        r = random.Random(seed)
        c = [r.randrange(m), r.randrange(m) | 1]
        for n in range(2, 13):
            c.append(((r.randrange(m) | 1) * facts[n]) & mask)
        return c

    def eval_euler(x, coeffs):
        acc = coeffs[0]
        xp = 1
        for n in range(1, len(coeffs)):
            xp = (xp * x) & mask
            acc = (acc + coeffs[n] * xp) & mask
        return acc

    cA, cB, cC, cD = (make_euler_coeffs(s) for s in (101, 202, 303, 404))
    f_pure = lambda x: eval_euler(x, cA)
    f_aeon = lambda x: eval_euler(j_mirror(eval_euler(x, cA), n_bits), cB)

    def f_owf(x):
        def rnd(v, c1, c2):
            vr = j_mirror(v, n_bits)
            return (eval_euler(v, c1) + eval_euler(vr, c2) + v + vr + ((2 * v + 1) * (2 * vr + 3))) & mask
        return (rnd(rnd(x, cA, cB), cC, cD) + x) & mask

    def pro2_rate(func, k=5):
        mk = (1 << k) - 1
        return sum(((func(x) & mk) == (func(x ^ (1 << (n_bits - 1))) & mk)) for x in range(m)) / m

    print(f"  [Pro-2 mod 2^5 preservation on MSB flip] Pure Euler: {pro2_rate(f_pure)*100:.2f}% -> Euler+J_10: {pro2_rate(f_aeon)*100:.2f}% | OWF: {pro2_rate(f_owf)*100:.2f}%")

    def cycle_order(bij):
        vis = [False] * m
        ord_val = 1
        for x in range(m):
            if not vis[x]:
                cur = x
                cnt = 0
                while not vis[cur]:
                    vis[cur] = True
                    cur = bij(cur)
                    cnt += 1
                ord_val = math.lcm(ord_val, cnt)
        odd_part = ord_val >> ((ord_val & -ord_val).bit_length() - 1)
        return ord_val, odd_part

    o_p, odd_p = cycle_order(f_pure)
    o_a, odd_a = cycle_order(f_aeon)
    print(f"  [Sylow-2 breakout] Pure Euler order={o_p} (odd part={odd_p}) -> Euler+J_10 order={o_a:,} (odd part={odd_a:,})")

    def qft_metrics(func):
        buckets = {}
        for x in range(m):
            buckets.setdefault(func(x), []).append(x)
        probs = [0.0] * m
        scale = 2.0 * math.pi / m
        for k in range(m):
            acc = 0.0
            for xs in buckets.values():
                re = sum(math.cos(scale * ((k * x) & mask)) for x in xs)
                im = sum(math.sin(scale * ((k * x) & mask)) for x in xs)
                acc += re * re + im * im
            probs[k] = acc / (m * m)
        ent = -sum(p * math.log2(p) for p in probs if p > 1e-15)
        return max(probs[1:]) * m, ent

    def wht_metrics(func):
        buckets = {}
        for x in range(m):
            buckets.setdefault(func(x), []).append(x)
        probs = [0.0] * m
        for u in range(m):
            acc = 0.0
            for xs in buckets.values():
                s = sum(-1 if ((u & x).bit_count() & 1) else 1 for x in xs)
                acc += s * s
            probs[u] = acc / (m * m)
        ent = -sum(p * math.log2(p) for p in probs if p > 1e-15)
        return max(probs[1:]) * m, ent

    shor_r, shor_h = qft_metrics(lambda x: pow(2, x, 109))
    aeon_qr, aeon_qh = qft_metrics(f_aeon)
    owf_qr, owf_qh = qft_metrics(f_owf)
    print(f"  [10-Qubit QFT (Shor)]  2^x mod 109: {shor_r:5.2f}x peak (H={shor_h:.3f}b) | Euler+J_10: {aeon_qr:.2f}x (H={aeon_qh:.3f}b) | OWF: {owf_qr:.2f}x (H={owf_qh:.3f}b)")

    s_shift = 0b1011010011
    sim_r, sim_h = wht_metrics(lambda x: min(x, x ^ s_shift))
    aeon_wr, aeon_wh = wht_metrics(f_aeon)
    owf_wr, owf_wh = wht_metrics(f_owf)
    print(f"  [10-Qubit WHT (Simon)] f(x^s):      {sim_r:5.2f}x peak (H={sim_h:.3f}b) | Euler+J_10: {aeon_wr:.2f}x (H={aeon_wh:.3f}b) | OWF: {owf_wr:.2f}x (H={owf_wh:.3f}b)")

if __name__ == "__main__":
    verify_reduction()
    verify_group_generation()
    verify_quantum_spectra()
