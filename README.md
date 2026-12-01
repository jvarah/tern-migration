# tern-migration

A deliberately bare-bones prototype of **Tern**: the [PEReDi](https://eprint.iacr.org/2022/974) privacy-preserving, regulated CBDC, extended with **BBS#** anonymous credentials (Desmoulins et al., *Making BBS Anonymous Credentials eIDAS 2.0 Compliant*), where the credential holder's key lives in the **Apple Secure Enclave**.

This code has two goals:

1. Show that the pieces fit together: government-issued credential → one CBDC account per identity → issuance → payment → KYC at a bank deposit.
2. Measure the **before/after cost** of adding BBS# identity proofs on top of PEReDi.

This is research code for a course project. It is not production cryptography. It has not been audited, it is not constant-time everywhere, and it has a trusted-dealer setup.

## What is implemented

| Component | Paper reference | Where |
|---|---|---|
| Threshold blind signatures (Coconut-style PS sigs on BLS12-381): KeyGen, PrepareBlindSign, BlindSign, Unblind, Agg, ProveSig, VerifySig | PEReDi Def. 4 | `src/tbs.rs` |
| User registration (Shamir-shared tracing key, registration NIZK) | PEReDi §4.2.2, Figs. 3–5 | `src/peredi.rs` |
| Currency issuance (threshold-ElGamal ψ, tag T = g^{a^{x+1}}, product argument, range proofs) | PEReDi §4.2.3, Figs. 7–10 | `src/peredi.rs` |
| Payment (sender + receiver TIs, SoK on the counterparty ciphertext, double-spend tags) | PEReDi §4.2.4, Figs. 12–16 | `src/peredi.rs` |
| Fiat–Shamir Σ-protocols for conjunctions of linear relations (mixed G1/G2) | PEReDi App. A | `src/sigma.rs` |
| Range proofs for B, S, R ≤ 2^n − 1 and 0 ≤ v ≤ V_max | PEReDi §6 | `src/range.rs` |
| MAC_BBS credentials over P-256, Obtain/Issue, Show/Verify | BBS# §2.6, §3 | `src/bbs.rs` |
| Holder binding via raw ECDSA in the Secure Enclave, multiplicative key blinding | BBS# §5.3, Fig. 1 | `src/se.rs`, `src/bbs.rs` |
| Public verification with the issuer's help (Chaum–Pedersen DLEQ) | BBS# §4.1 (Option 1) | `src/bbs.rs` |

**Tern changes to PEReDi** (enabled with `Config { tern: true, .. }`):

* Accounts carry a 7th attribute, the banking identifier `I_U` from the government credential.
* Registration carries a BBS# presentation that discloses only `I_U`. The presentation nonce is bound to the blinded account and `pk_U`. Each maintainer verifies it, asks the issuer to confirm the MAC (Option 1), and rejects any `I_U` that already has an account.
* The registration NIZK additionally proves that the blinded account commits to that `I_U`. Issuance and payment proofs carry `I_U` as a hidden attribute.
* Cash deposit KYC: the bank verifies a fresh BBS# presentation of `I_U` before paying out CBDC.

**Secure Enclave use.** `SecKeyCreateRandomKey` with `kSecAttrTokenIDSecureEnclave` generates the P-256 holder key, so the private key never leaves the hardware. `kSecKeyAlgorithmECDSASignatureDigestX962SHA256` then gives the *raw* ECDSA signature on the wallet-chosen value `M = r⁻¹·H(nonce, pk_Blind)` that BBS# needs. The wallet turns this into an ECDSA signature under `pk_Blind = pk^r`, which any standard ECDSA verifier accepts.

### Deliberate simplifications

* **No abort transactions and no auditing.** Privacy revocation and tracing are not implemented. Threshold-ElGamal key shares are generated but never used to decrypt.
* **Trusted-dealer key generation** for the threshold keys, as in the paper's initialization (no DKG).
* **"Network" = global variables.** Every ideal channel (F_Ch, F_BC, F_KR) is a global mailbox in `src/net.rs`. Parties are plain structs whose step functions are called one after another in a single process. Maintainers therefore run *sequentially*; in a deployment they would run in parallel.
* **Range proofs** use bit decomposition with CDS OR-proofs rather than Bulletproofs. Both prove the same relation, with similar computation (~4n exponentiations) but O(n) proof size.
* Parameters: t = 1, so D = 5t+1 = 6 maintainers, signing threshold α = 4t+1 = 5, and sharing threshold β = t+1 = 2. Limits are 32-bit (B_max = S_max = R_max = V_max = 2³²−1).

## Running

Requires macOS on Apple Silicon (or an Intel Mac with a T2 chip) for the Secure Enclave, plus Rust ≥ 1.88.

```sh
cargo run --release -- demo        # baseline and Tern walk-through of every protocol
cargo test                          # end-to-end + rejection tests (duplicate identity, double spend,
                                    # replayed/forged presentations, bad range proofs)
cargo run --release -- bench 50     # before/after benchmark -> results/raw.csv, results/summary.csv
python3 scripts/make_figures.py     # -> results/figures/{bench-roles.tex, table-*.tex, roles.csv}
```

Tests run at `opt-level = 3` with debug assertions on. Every Σ-protocol equation is asserted to hold before it is proven.

The benchmark runs the baseline and the Tern system side by side. It alternates between them every iteration, so slow drift such as thermal throttling or background load affects both equally. It times each party's computation separately. "maintainer" rows are the total over all D maintainers divided by D.

## Results

See [`results/summary.csv`](results/summary.csv) and [`results/figures/`](results/figures/).

Results are from a MacBook Pro M1 Pro (16 GiB), 50 runs per cell after 2 warm-up runs. All numbers are per-party computation only, with no network latency.

![Per-party time, PEReDi vs Tern](results/figures/bench-roles.png)

| Party (median) | PEReDi (ms) | Tern (ms) | Δ |
|---|---:|---:|---:|
| Registration: user | 50.4 | 67.9 | +17.5 (+35%) |
| Registration: maintainer | 14.2 | 19.4 | +5.2 (+37%) |
| Issuance: user | 117.7 | 126.2 | +8.5 (+7%) |
| Issuance: maintainer | 79.5 | 81.1 | +1.6 (+2%) |
| Payment: sender | 148.7 | 155.7 | +7.0 (+5%) |
| Payment: receiver | 118.6 | 127.1 | +8.5 (+7%) |
| Payment: maintainer | 189.0 | 191.6 | +2.6 (+1%) |
| Registration: issuer (all D) | – | 4.58 | new |

| BBS# operation (mean ± sd) | ms |
|---|---:|
| Credential issuance (one-time) | 17.7 ± 0.70 |
| ↳ Secure Enclave key generation | 5.57 ± 0.14 |
| Deposit KYC: user Show | 11.5 ± 0.13 |
| ↳ Secure Enclave raw-ECDSA signature | 6.86 ± 0.10 |
| Deposit KYC: bank Verify | 3.95 ± 0.04 |
| Deposit KYC: issuer check + DLEQ | 0.75 ± 0.01 |

**Takeaway.** The BBS# cost falls on the one-time account registration (about +18 ms for the user and +5 ms per maintainer) and on deposit KYC. About 60% of the user's side of a presentation is the Secure Enclave signature. Issuance and payment pay only for the extra hidden attribute, at 1–7% per party.
