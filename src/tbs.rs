//! Threshold blind signature TBS (PEReDi Definition 4): Coconut-style threshold
//! Pointcheval–Sanders signatures over BLS12-381.
//!
//! As in PEReDi, PrepareBlindSign / BlindSign do not carry their own proofs here; the
//! well-formedness proofs are merged into the user-registration / transaction NIZKs.

use bls12_381::{
    G1Affine, G1Projective, G2Affine, G2Prepared, G2Projective, Gt, Scalar as Fr, multi_miller_loop,
};
use bls12_381::hash_to_curve::{ExpandMsgXmd, HashToCurve};
use ff::Field;

use crate::rng;

/// Public parameters shared by all parties (one instance per system configuration).
#[derive(Clone)]
pub struct Params {
    /// q: number of signed attributes (6 for PEReDi accounts, 7 with the Tern banking id).
    pub q: usize,
    /// D maintainers, threshold alpha for signing.
    pub d: usize,
    pub alpha: usize,
    pub g: G1Projective,
    pub g2: G2Projective,
    pub g2_prep: G2Prepared,
    /// h_1..h_q (index 0 = h_1).
    pub h: Vec<G1Projective>,
}

impl Params {
    pub fn new(q: usize, d: usize, alpha: usize) -> Self {
        let h = (1..=q)
            .map(|i| hash_to_g1(format!("tern/tbs/h{i}").as_bytes()))
            .collect();
        Params {
            q,
            d,
            alpha,
            g: G1Projective::generator(),
            g2: G2Projective::generator(),
            g2_prep: G2Prepared::from(G2Affine::generator()),
            h,
        }
    }
}

pub fn hash_to_g1(msg: &[u8]) -> G1Projective {
    <G1Projective as HashToCurve<ExpandMsgXmd<sha2_10::Sha256>>>::hash_to_curve([msg], b"TERN-V01-CS02-with-BLS12381G1_XMD:SHA-256_SSWU_RO_")
}

/// Shamir sharing helper: evaluate a polynomial with coefficients `coeffs` (constant first) at x.
pub fn poly_eval(coeffs: &[Fr], x: u64) -> Fr {
    let x = Fr::from(x);
    coeffs.iter().rev().fold(Fr::ZERO, |acc, c| acc * x + c)
}

/// Lagrange basis polynomial for index j over the set `set`, evaluated at 0.
pub fn lagrange_at_zero(set: &[u64], j: u64) -> Fr {
    let mut num = Fr::ONE;
    let mut den = Fr::ONE;
    for &i in set {
        if i != j {
            num *= Fr::from(i);
            den *= Fr::from(i) - Fr::from(j);
        }
    }
    num * den.invert().unwrap()
}

#[derive(Clone)]
pub struct SecretKeyShare {
    pub x: Fr,
    pub y: Vec<Fr>,
}

#[derive(Clone)]
pub struct VerifyKeyShare {
    pub alpha2: G2Projective,
    pub beta1: Vec<G1Projective>,
    pub beta2: Vec<G2Projective>,
}

#[derive(Clone)]
#[allow(dead_code)] // beta1 (aggregate G1 key) is part of the TBS key but unused here
pub struct VerifyKey {
    pub alpha2: G2Projective,
    pub beta1: Vec<G1Projective>,
    pub beta2: Vec<G2Projective>,
}

/// TBS.KeyGen (trusted dealer, as in the paper; could be replaced with a DKG).
pub fn keygen(pp: &Params) -> (Vec<SecretKeyShare>, Vec<VerifyKeyShare>, VerifyKey) {
    let deg = pp.alpha; // alpha coefficients => degree alpha-1
    let v: Vec<Fr> = (0..deg).map(|_| rng::rand()).collect();
    let w: Vec<Vec<Fr>> = (0..pp.q).map(|_| (0..deg).map(|_| rng::rand()).collect()).collect();
    let mut sks = Vec::new();
    let mut vks = Vec::new();
    for j in 1..=pp.d as u64 {
        let x = poly_eval(&v, j);
        let y: Vec<Fr> = w.iter().map(|wt| poly_eval(wt, j)).collect();
        vks.push(VerifyKeyShare {
            alpha2: pp.g2 * x,
            beta1: y.iter().map(|yt| pp.g * yt).collect(),
            beta2: y.iter().map(|yt| pp.g2 * yt).collect(),
        });
        sks.push(SecretKeyShare { x, y });
    }
    let vk = VerifyKey {
        alpha2: pp.g2 * v[0],
        beta1: w.iter().map(|wt| pp.g * wt[0]).collect(),
        beta2: w.iter().map(|wt| pp.g2 * wt[0]).collect(),
    };
    (sks, vks, vk)
}

/// acc^B = (com, {com_tau}, h)
#[derive(Clone, Debug)]
pub struct BlindedAccount {
    pub com: G1Projective,
    pub coms: Vec<G1Projective>,
    pub h: G1Projective,
}

/// Openings the user keeps to unblind and to build proofs.
#[derive(Clone)]
pub struct BlindingOpening {
    pub o: Fr,
    pub o_tau: Vec<Fr>,
}

/// PrepareBlindSign(acc): com = g^o prod h_tau^{m_tau}, h = H(com), com_tau = g^{o_tau} h^{m_tau}.
pub fn prepare_blind_sign(pp: &Params, m: &[Fr]) -> (BlindedAccount, BlindingOpening) {
    assert_eq!(m.len(), pp.q);
    let o: Fr = rng::rand();
    let mut com = pp.g * o;
    for (ht, mt) in pp.h.iter().zip(m) {
        com += ht * mt;
    }
    let h = hash_com(&com);
    let o_tau: Vec<Fr> = (0..pp.q).map(|_| rng::rand()).collect();
    let coms = o_tau.iter().zip(m).map(|(ot, mt)| pp.g * ot + h * mt).collect();
    (BlindedAccount { com, coms, h }, BlindingOpening { o, o_tau })
}

pub fn hash_com(com: &G1Projective) -> G1Projective {
    hash_to_g1(&G1Affine::from(com).to_compressed())
}

/// BlindSign_j: check h = H(com), then c_j = h^{x_j} prod com_tau^{y_{j,tau}}.
pub fn blind_sign(sk: &SecretKeyShare, acc_b: &BlindedAccount) -> Option<(G1Projective, G1Projective)> {
    if hash_com(&acc_b.com) != acc_b.h {
        return None;
    }
    let mut c = acc_b.h * sk.x;
    for (ct, yt) in acc_b.coms.iter().zip(&sk.y) {
        c += ct * yt;
    }
    Some((acc_b.h, c))
}

/// e(a1, b1) == e(a2, b2) via one multi-Miller loop.
pub fn pairing_eq(a1: &G1Projective, b1: &G2Projective, a2: &G1Projective, pp: &Params) -> bool {
    let a1 = G1Affine::from(a1);
    let na2 = G1Affine::from(-a2);
    let b1p = G2Prepared::from(G2Affine::from(b1));
    multi_miller_loop(&[(&a1, &b1p), (&na2, &pp.g2_prep)]).final_exponentiation() == Gt::identity()
}

fn kappa_of(alpha2: &G2Projective, beta2: &[G2Projective], m: &[Fr]) -> G2Projective {
    let mut k = *alpha2;
    for (b, mt) in beta2.iter().zip(m) {
        k += b * mt;
    }
    k
}

/// Unblind_j: s_j = c_j prod beta_{j,tau}^{-o_tau}; abort unless e(h, alpha_j prod beta~^m) = e(s_j, g~).
pub fn unblind(pp: &Params, vk: &VerifyKeyShare, op: &BlindingOpening, m: &[Fr], share: (G1Projective, G1Projective), h: &G1Projective) -> Option<G1Projective> {
    let (h2, c) = share;
    if h2 != *h {
        return None;
    }
    let mut s = c;
    for (b, ot) in vk.beta1.iter().zip(&op.o_tau) {
        s -= b * ot;
    }
    pairing_eq(h, &kappa_of(&vk.alpha2, &vk.beta2, m), &s, pp).then_some(s)
}

/// TBS.Agg over the first alpha shares (indices 1-based).
pub fn aggregate(pp: &Params, vk: &VerifyKey, m: &[Fr], h: &G1Projective, shares: &[(u64, G1Projective)]) -> Option<(G1Projective, G1Projective)> {
    let use_shares = &shares[..pp.alpha];
    let set: Vec<u64> = use_shares.iter().map(|(j, _)| *j).collect();
    let mut s = G1Projective::identity();
    for (j, sj) in use_shares {
        s += sj * lagrange_at_zero(&set, *j);
    }
    pairing_eq(h, &kappa_of(&vk.alpha2, &vk.beta2, m), &s, pp).then_some((*h, s))
}

/// sigma^Rnd = ((h', s'), kappa): output of ProveSig (the NIZK for kappa is part of the tx proof).
#[derive(Clone, Debug)]
pub struct RandomizedSig {
    pub h: G1Projective,
    pub s: G1Projective,
    pub kappa: G2Projective,
}

/// ProveSig: re-randomize sigma = (h, s) and compute kappa = alpha~ prod beta~^m g~^r.
pub fn prove_sig(pp: &Params, vk: &VerifyKey, sig: &(G1Projective, G1Projective), m: &[Fr]) -> (RandomizedSig, Fr) {
    let (r, rp): (Fr, Fr) = (rng::rand(), rng::rand());
    let h = sig.0 * rp;
    let s = sig.1 * rp + h * r;
    let kappa = kappa_of(&vk.alpha2, &vk.beta2, m) + pp.g2 * r;
    (RandomizedSig { h, s, kappa }, r)
}

/// VerifySig (pairing part): h' != 1 and e(h', kappa) = e(s', g~).
pub fn verify_sig(pp: &Params, sig: &RandomizedSig) -> bool {
    !bool::from(sig.h.is_identity()) && pairing_eq(&sig.h, &sig.kappa, &sig.s, pp)
}
