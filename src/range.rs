//! Range proofs: { (C; v, gamma) : C = G*gamma + H*v  and  0 <= v < 2^n }.
//!
//! PEReDi uses Bulletproofs for this relation (paper Sec. 6). To keep this prototype small we
//! use the textbook bit-decomposition proof instead: commit to every bit, prove each bit
//! commitment opens to 0 or 1 with a CDS OR-proof, and check the bits recombine to C. It
//! proves exactly the same relation (computational cost ~4n exponentiations for both prover
//! and verifier vs. Bulletproofs' ~8n / ~4n), but proofs are O(n) instead of O(log n) in size.

use bls12_381::{G1Affine, G1Projective, Scalar as Fr};
use ff::Field;
use sha2::{Digest, Sha256};

use crate::rng;
use crate::sigma::fr_from_hash;

#[derive(Clone, Debug)]
pub struct RangeProof {
    bits: Vec<G1Projective>,
    c0: Vec<Fr>,
    z0: Vec<Fr>,
    z1: Vec<Fr>,
    c: Fr,
}

fn absorb(h: &mut Sha256, p: &G1Projective) {
    h.update(G1Affine::from(p).to_compressed());
}

fn challenge(
    g: &G1Projective,
    hh: &G1Projective,
    com: &G1Projective,
    bits: &[G1Projective],
    t0: &[G1Projective],
    t1: &[G1Projective],
    msg: &[u8],
) -> Fr {
    let mut h = Sha256::new();
    h.update(b"tern/range");
    h.update(msg);
    for p in [g, hh, com].into_iter().chain(bits).chain(t0).chain(t1) {
        absorb(&mut h, p);
    }
    fr_from_hash(&h.finalize())
}

/// Prove that `com = g*gamma + h*v` commits to `v < 2^n`.
pub fn prove(g: &G1Projective, h: &G1Projective, com: &G1Projective, v: u64, gamma: Fr, n: usize, msg: &[u8]) -> RangeProof {
    assert!(n <= 64 && (n == 64 || v < (1u64 << n)), "value out of range");
    // Bit blinding factors with sum_i 2^i * gamma_i = gamma.
    let mut gammas: Vec<Fr> = (0..n - 1).map(|_| rng::rand()).collect();
    let mut acc = Fr::ZERO;
    let mut pow = Fr::ONE;
    for gi in &gammas {
        acc += pow * gi;
        pow = pow.double();
    }
    gammas.push((gamma - acc) * pow.invert().unwrap()); // pow = 2^(n-1)

    let mut bits = Vec::with_capacity(n);
    let (mut t0, mut t1) = (Vec::with_capacity(n), Vec::with_capacity(n));
    let (mut c0, mut z0, mut z1, mut k_real, mut c_sim) = (vec![], vec![], vec![], vec![], vec![]);
    for i in 0..n {
        let b = (v >> i) & 1;
        let ci = g * gammas[i] + if b == 1 { *h } else { G1Projective::identity() };
        // Y0 = Ci (bit 0 branch), Y1 = Ci - H (bit 1 branch); real branch knows gamma_i.
        let (y0, y1) = (ci, ci - h);
        let k: Fr = rng::rand();
        let (cs, zs): (Fr, Fr) = (rng::rand(), rng::rand());
        if b == 0 {
            t0.push(g * k);
            t1.push(g * zs + y1 * cs);
            z1.push(zs);
            z0.push(Fr::ZERO);
        } else {
            t0.push(g * zs + y0 * cs);
            t1.push(g * k);
            z0.push(zs);
            z1.push(Fr::ZERO);
        }
        k_real.push(k);
        c_sim.push(cs);
        bits.push(ci);
    }
    let c = challenge(g, h, com, &bits, &t0, &t1, msg);
    for i in 0..n {
        let b = (v >> i) & 1;
        if b == 0 {
            let ci0 = c - c_sim[i];
            c0.push(ci0);
            z0[i] = k_real[i] - ci0 * gammas[i];
        } else {
            let ci1 = c - c_sim[i];
            c0.push(c_sim[i]);
            z1[i] = k_real[i] - ci1 * gammas[i];
        }
    }
    RangeProof { bits, c0, z0, z1, c }
}

pub fn verify(g: &G1Projective, h: &G1Projective, com: &G1Projective, n: usize, proof: &RangeProof, msg: &[u8]) -> bool {
    if proof.bits.len() != n || proof.c0.len() != n || proof.z0.len() != n || proof.z1.len() != n {
        return false;
    }
    // Bits must recombine to the commitment: sum 2^i C_i == C (Horner, doublings only).
    let mut recombined = G1Projective::identity();
    for ci in proof.bits.iter().rev() {
        recombined = recombined.double() + ci;
    }
    if recombined != *com {
        return false;
    }
    let mut t0 = Vec::with_capacity(n);
    let mut t1 = Vec::with_capacity(n);
    for i in 0..n {
        let ci = proof.bits[i];
        let c0 = proof.c0[i];
        let c1 = proof.c - c0;
        t0.push(g * proof.z0[i] + ci * c0);
        t1.push(g * proof.z1[i] + (ci - h) * c1);
    }
    challenge(g, h, com, &proof.bits, &t0, &t1, msg) == proof.c
}
