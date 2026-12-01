//! Generic non-interactive Sigma protocol (Fiat–Shamir, "strong" variant: the whole statement
//! is hashed) for conjunctions of linear relations over discrete logs:
//!
//!   for every equation e:   lhs_e = sum_k  base_{e,k} * w[idx_{e,k}]      (additive notation)
//!
//! Witnesses are shared across equations, which is how the PEReDi relations (Figs. 3, 7, 12 of
//! the paper) tie together the ElGamal ciphertext, the blinded account commitments, the
//! re-randomized signature and the tracing tag. Equations may mix groups (BLS12-381 G1 and G2
//! share the scalar field), see [`Pt`]. The same engine instantiated over P-256 is used for the
//! BBS# proofs.

use bls12_381::{G1Affine, G1Projective, G2Affine, G2Projective, Scalar as Fr};
use ff::Field;
use group::GroupEncoding;
use p256::elliptic_curve::ops::Reduce;
use sha2::{Digest, Sha256, Sha512};

use crate::rng;

pub trait Elem: Clone {
    type S: Field;
    fn zero(&self) -> Self;
    fn add(&self, o: &Self) -> Self;
    fn mul(&self, s: &Self::S) -> Self;
    fn absorb(&self, h: &mut Sha256);
    fn challenge(h: Sha256) -> Self::S;
    fn equals(&self, o: &Self) -> bool;
}

/// A BLS12-381 group element in either source group.
#[derive(Clone, Debug)]
pub enum Pt {
    G1(G1Projective),
    G2(G2Projective),
}

impl Elem for Pt {
    type S = Fr;
    fn zero(&self) -> Self {
        match self {
            Pt::G1(_) => Pt::G1(G1Projective::identity()),
            Pt::G2(_) => Pt::G2(G2Projective::identity()),
        }
    }
    fn add(&self, o: &Self) -> Self {
        match (self, o) {
            (Pt::G1(a), Pt::G1(b)) => Pt::G1(a + b),
            (Pt::G2(a), Pt::G2(b)) => Pt::G2(a + b),
            _ => panic!("mixed-group addition"),
        }
    }
    fn mul(&self, s: &Fr) -> Self {
        match self {
            Pt::G1(a) => Pt::G1(a * s),
            Pt::G2(a) => Pt::G2(a * s),
        }
    }
    fn absorb(&self, h: &mut Sha256) {
        match self {
            Pt::G1(a) => h.update(G1Affine::from(a).to_compressed()),
            Pt::G2(a) => h.update(G2Affine::from(a).to_compressed()),
        }
    }
    fn challenge(h: Sha256) -> Fr {
        fr_from_hash(&h.finalize())
    }
    fn equals(&self, o: &Self) -> bool {
        match (self, o) {
            (Pt::G1(a), Pt::G1(b)) => a == b,
            (Pt::G2(a), Pt::G2(b)) => a == b,
            _ => false,
        }
    }
}

impl Elem for p256::ProjectivePoint {
    type S = p256::Scalar;
    fn zero(&self) -> Self {
        p256::ProjectivePoint::IDENTITY
    }
    fn add(&self, o: &Self) -> Self {
        self + o
    }
    fn mul(&self, s: &p256::Scalar) -> Self {
        self * s
    }
    fn absorb(&self, h: &mut Sha256) {
        h.update(self.to_bytes());
    }
    fn challenge(h: Sha256) -> p256::Scalar {
        p256_from_hash(&h.finalize())
    }
    fn equals(&self, o: &Self) -> bool {
        self == o
    }
}

/// Hash 32 bytes to a BLS12-381 scalar (wide reduction of SHA-512 output, no bias).
pub fn fr_from_hash(bytes: &[u8]) -> Fr {
    let wide: [u8; 64] = Sha512::digest(bytes).into();
    Fr::from_bytes_wide(&wide)
}

/// Reduce a 32-byte hash into a P-256 scalar exactly as ECDSA does (bits2int mod n).
pub fn p256_from_hash(bytes: &[u8]) -> p256::Scalar {
    let fb = p256::FieldBytes::try_from(&bytes[..32]).expect("32 bytes");
    <p256::Scalar as Reduce<p256::FieldBytes>>::reduce(&fb)
}

#[derive(Clone)]
pub struct Equation<E: Elem> {
    pub lhs: E,
    pub terms: Vec<(E, usize)>,
}

impl<E: Elem> Equation<E> {
    pub fn new(lhs: E, terms: Vec<(E, usize)>) -> Self {
        Self { lhs, terms }
    }
    fn eval(&self, w: &[E::S]) -> E {
        let mut acc = self.lhs.zero();
        for (base, i) in &self.terms {
            acc = acc.add(&base.mul(&w[*i]));
        }
        acc
    }
}

#[derive(Clone, Debug)]
pub struct Proof<S> {
    pub c: S,
    pub z: Vec<S>,
}

fn transcript<E: Elem>(label: &[u8], msg: &[u8], eqs: &[Equation<E>], commits: &[E]) -> E::S {
    let mut h = Sha256::new();
    h.update((label.len() as u64).to_le_bytes());
    h.update(label);
    h.update((msg.len() as u64).to_le_bytes());
    h.update(msg);
    for eq in eqs {
        eq.lhs.absorb(&mut h);
        for (base, i) in &eq.terms {
            base.absorb(&mut h);
            h.update((*i as u32).to_le_bytes());
        }
    }
    for t in commits {
        t.absorb(&mut h);
    }
    E::challenge(h)
}

pub fn prove<E: Elem>(label: &[u8], eqs: &[Equation<E>], w: &[E::S], msg: &[u8]) -> Proof<E::S> {
    if cfg!(debug_assertions) {
        for (k, eq) in eqs.iter().enumerate() {
            assert!(eq.eval(w).equals(&eq.lhs), "{}: equation {k} does not hold", String::from_utf8_lossy(label));
        }
    }
    let nonces: Vec<E::S> = (0..w.len()).map(|_| rng::rand()).collect();
    let commits: Vec<E> = eqs.iter().map(|eq| eq.eval(&nonces)).collect();
    let c = transcript(label, msg, eqs, &commits);
    let z = nonces.iter().zip(w).map(|(k, wi)| *k - c * wi).collect();
    Proof { c, z }
}

pub fn verify<E: Elem>(label: &[u8], eqs: &[Equation<E>], proof: &Proof<E::S>, msg: &[u8]) -> bool {
    if eqs.iter().flat_map(|e| &e.terms).any(|(_, i)| *i >= proof.z.len()) {
        return false;
    }
    let commits: Vec<E> = eqs
        .iter()
        .map(|eq| eq.eval(&proof.z).add(&eq.lhs.mul(&proof.c)))
        .collect();
    transcript(label, msg, eqs, &commits) == proof.c
}

/// Helper that hands out witness indices so relations can be written with named variables.
pub struct Witness<S> {
    pub values: Vec<S>,
}

impl<S: Copy> Witness<S> {
    pub fn new() -> Self {
        Self { values: Vec::new() }
    }
    pub fn push(&mut self, v: S) -> usize {
        self.values.push(v);
        self.values.len() - 1
    }
}
