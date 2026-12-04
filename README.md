# `aeon-crypto`

> [!WARNING]
> **Research & Experimental Software**: 본 라이브러리는 $2$-진 정수환($\mathbb{Z}_2$) 초월 해석학과 아이젠슈타인 국소환 기반의 **실험적 암호학 연구 프로젝트**입니다. 제3자 공개 암호해독 감사나 표준화를 거치지 않았으므로 **프로덕션 환경이나 실제 민감 데이터 보호 용도로 사용하지 마세요.** 암호해독·공격 시도 및 피드백은 언제든 환영합니다 ([SECURITY.md](SECURITY.md)).

2-진 정수환($\mathbb{Z}_2$) 위의 초월 멱급수(오일러 팩토리얼 급수, 말러 스케일 급수)와 $2$-진 아이젠슈타인 국소환($(\mathbb{Z}/2^{16}\mathbb{Z})[X]/(X^{1024}+1)$)을 기반으로 밑바닥부터 설계·구현한 풀스택 실험적 암호 Rust 라이브러리입니다.

유한체($\mathbb{F}_{2^n}$), S-Box 룩업 테이블, 유한군 이산로그(RSA/ECC), 외부 표준 해시(SHA/GHASH)를 사용하지 않으며, 모든 핵심 연산이 **부동소수점(`f32`/`f64`) 0줄**로 결정론적·상수 시간으로 동작합니다.

---

## 주요 모듈

| 모듈 | 파일 | 핵심 원리 및 스펙 |
| :--- | :--- | :--- |
| **2-진 산술 & 급수 엔진** | `src/padic/u256.rs`, `series.rs` | 상수 시간 $\bmod\ 2^{256}$ 산술, $\mathcal{J}_{256}$ 상반 반전, 258항 오일러 $n!$ 급수, 8단계 동적 정밀도 뉴턴 역전 |
| **AEON-256 & AeonSponge** | `src/symmetric/aeon256.rs` | 10라운드 무(無) S-Box 블록/스트림 암호, 768비트(rate 256 + capacity 512) 정석 스펀지 XOF |
| **AEON-Lacunary Seal** | `src/symmetric/lacunary.rs` | 리우빌 공극 초월수 3중 층위 자가 검증 AEAD (Sponge-KDF 블록 분리, 상수 시간 192비트 나눗셈) |
| **FULCRUM-∞** | `src/integrity/fulcrum.rs` | 255비트 엔트로피 말러 초월수 지연 평가 + Sponge-PRF 동적 줌인 무결성 오라클 |
| **AEON-ZK Sign** | `src/asymmetric/zk_sign.rs` | **2라운드** Dual-Mirror 초월 OWF (`PK = 32 B`) + 219라운드(128-bit soundness) $\mathbb{Z}/2^{256}\mathbb{Z}$ MPC-in-the-Head 전자서명 |
| **MF-KEM-256** | `src/asymmetric/mf_kem.rs` | $n=640$, $q=2^{19}-1$ 이종 진법 KEM (DFR 0%, 상수 시간 FO-CCA2) |
| **EBAST-KEM v2** | `src/asymmetric/ebast.rs` | $(\mathbb{Z}/2^{16}\mathbb{Z})[X]/(X^{1024}+1)$ 비선형 오일러 결합 + 순수 정수 바나흐 수축 KEM (`PK = 6,176 B`, `CT = 1,664 B`) |

---

## 디렉토리 구조

```text
aeon-crypto/
├── docs/
│   └── SPECIFICATION.md          # 전체 수학·이론 규격서
├── src/
│   ├── lib.rs                    # 공개 API 익스포트
│   ├── error.rs                  # 통합 오류 타입 (CryptoError)
│   ├── rng.rs                    # OS 엔트로피 래퍼 및 초월 스펀지 CSPRNG
│   ├── padic/                    # U256 상수 시간 산술, 오일러/말러 2-진 급수
│   ├── symmetric/                # AEON-256, AeonSponge, AEON-Lacunary Seal
│   ├── integrity/                # FULCRUM-∞ 동적 줌인 오라클
│   └── asymmetric/               # AEON-ZK Sign, MF-KEM-256, EBAST-KEM v2
├── tests/
│   ├── suite_verification.rs     # 6대 모듈 수학적 항등식, 눈사태(SAC), 무결성 검증
│   ├── audit_regression.rs       # 보안 감사 회귀 테스트 (8종)
│   └── e2e_protocol.rs           # 종단간 하이브리드 프로토콜 시나리오 테스트
└── examples/
    └── full_suite_demo.rs        # 전 모듈 실행 데모 및 실측 성능 벤치마크
```

---

## 빌드 및 검증 실행

```bash
# 전체 통합 및 보안 회귀 테스트 실행 (릴리스 최적화 권장)
cargo test --release

# 6종 풀스택 벤치마크 데모 실행
cargo run --release --example full_suite_demo
```

---

## 관련 선행연구 (Related Work)

본 프로젝트는 다음 선행연구 계보 위에서 독자적 조합을 탐구합니다.
- **2-진 암호학 & T-함수**: A. Klimov & A. Shamir (*T-functions*, 2002–2005), V. Anashin (*p-adic Dynamical Systems & Ergodic Cryptography*), A. Klapper & M. Goresky (*2-adic Complexity / FCSR*, 1997)
- **$\mathbb{Z}_{2^k}$ 환 위 MPC-in-the-Head 서명**: I. Giacomelli et al. (*ZKBoo*, 2016), R. Cramer et al. (*SPD$\mathbb{Z}_{2^k}$*, 2018), L. Braun et al. (*ZK-for-$\mathbb{Z}_{2^k}$*)

## 라이선스

[MIT License](LICENSE)
