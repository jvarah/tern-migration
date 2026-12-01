//! BBS# (Desmoulins et al., "Making BBS Anonymous Credentials eIDAS 2.0 Compliant").
//!
//! * MAC_BBS keyed-verification credentials over P-256 (no pairings), Sec. 2.6 / 3.
//! * Holder binding with the ECDSA split of Sec. 5.3 / Fig. 1: the Secure Enclave produces a
//!   raw ECDSA signature on M = r^{-1} H(nonce, pk_Blind) and the wallet turns it into a
//!   signature under the multiplicatively blinded key pk_Blind = pk^r.
//! * Public verifiability via "Option 1" (Sec. 4.1): the verifier asks the issuer whether
//!   B̄ = Ā^{sk_I}; the issuer answers with a Chaum–Pedersen DLEQ proof that anyone can check.

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use p256::ecdsa::{Signature, VerifyingKey};
use p256::elliptic_curve::PrimeField;
use p256::{NistP256, ProjectivePoint as P, Scalar as S};
use group::GroupEncoding;
use p256::hash2curve::ExpandMsgXmd;
use sha2::{Digest, Sha256};

use crate::rng;
use crate::se::SecureEnclaveKey;
use crate::sigma::{self, Equation, Proof, p256_from_hash};

const DST: &[u8] = b"TERN-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_";

fn hash_to_p256(msg: &[u8]) -> P {
    p256::hash2curve::hash_from_bytes::<NistP256, ExpandMsgXmd<Sha256>>(&[msg], &[DST]).expect("hash to curve")
}

/// Attribute index of the Tern banking identifier I_U inside the credential.
pub const BANKING_ID: usize = 4;
pub const N_ATTRS: usize = 5;

/// pp = (G, p, g, g~, g0, g1..gn)
pub struct Params {
    #[allow(dead_code)] // documents that pk = g^sk uses the standard generator
    pub g: P,
    pub gt: P,
    pub g0: P,
    pub gi: Vec<P>,
}

impl Params {
    pub fn new(n: usize) -> Self {
        Params {
            g: P::GENERATOR, // must be the standard generator: the SE computes pk = g^sk
            gt: hash_to_p256(b"tern/bbs/g~"),
            g0: hash_to_p256(b"tern/bbs/g0"),
            gi: (1..=n).map(|i| hash_to_p256(format!("tern/bbs/g{i}").as_bytes())).collect(),
        }
    }
}

/// Government identity document attributes, encoded as P-256 scalars.
#[derive(Clone)]
pub struct Identity {
    pub name: String,
    pub birthdate: String,
    pub nationality: String,
    pub national_id: String,
    /// I_U: banking-only unique identifier (also embedded in the PEReDi account).
    pub banking_id: u128,
}

impl Identity {
    pub fn attributes(&self) -> Vec<S> {
        let h = |s: &str| p256_from_hash(&Sha256::digest(s.as_bytes()));
        vec![
            h(&self.name),
            h(&self.birthdate),
            h(&self.nationality),
            h(&self.national_id),
            S::from_u128(self.banking_id),
        ]
    }
}

pub struct IssuerKey {
    pub sk: S,
    pub pk: P,
}

pub fn issuer_keygen(pp: &Params) -> IssuerKey {
    let sk: S = rng::rand();
    IssuerKey { sk, pk: pp.gt * sk }
}

/// C_m = g0 * pk * prod g_i^{m_i}
fn c_m(pp: &Params, pk: &P, m: &[S]) -> P {
    let mut c = pp.g0 + pk;
    for (gi, mi) in pp.gi.iter().zip(m) {
        c += gi * mi;
    }
    c
}

fn dleq_eqs(pp: &Params, base: &P, img: &P, pk_i: &P) -> Vec<Equation<P>> {
    vec![Equation::new(*img, vec![(*base, 0)]), Equation::new(*pk_i, vec![(pp.gt, 0)])]
}

/// pi_DLEQ = PoK{ a : img = base^a  AND  pk_I = g~^a }
pub fn dleq_prove(pp: &Params, isk: &IssuerKey, base: &P, img: &P) -> Proof<S> {
    sigma::prove(b"bbs#/dleq", &dleq_eqs(pp, base, img, &isk.pk), &[isk.sk], b"")
}

pub fn dleq_verify(pp: &Params, pk_i: &P, base: &P, img: &P, pi: &Proof<S>) -> bool {
    sigma::verify(b"bbs#/dleq", &dleq_eqs(pp, base, img, pk_i), pi, b"")
}

// ---------------------------------------------------------------- issuance (Obtain / Issue)

/// What the user sends the issuer in Obtain: pk and an SE signature on the challenge.
pub struct ObtainRequest {
    pub pk: P,
    pub pi_u: Vec<u8>,
    pub attrs: Vec<S>,
}

pub fn obtain_request(sek: &SecureEnclaveKey, ch: &[u8; 32], attrs: Vec<S>) -> ObtainRequest {
    ObtainRequest { pk: sek.public, pi_u: sek.sign_message(ch), attrs }
}

pub struct IssueResponse {
    pub a: P,
    pub e: S,
    pub pi: Proof<S>,
}

/// Issue: check pi_U, pick e, A = C_m^{1/(sk_I+e)}, prove B = C_m A^{-e} = A^{sk_I}.
pub fn issue(pp: &Params, isk: &IssuerKey, ch: &[u8; 32], req: &ObtainRequest) -> Option<IssueResponse> {
    let vk = VerifyingKey::from_affine(req.pk.to_affine()).ok()?;
    let sig = Signature::from_der(&req.pi_u).ok()?;
    vk.verify(ch, &sig).ok()?;
    let e: S = rng::rand();
    let cm = c_m(pp, &req.pk, &req.attrs);
    let a = cm * Option::<S>::from((isk.sk + e).invert())?;
    let b = cm - a * e;
    let pi = dleq_prove(pp, isk, &a, &b);
    Some(IssueResponse { a, e, pi })
}

#[derive(Clone)]
pub struct Credential {
    pub a: P,
    pub e: S,
    pub attrs: Vec<S>,
    pub pk: P,
}

pub fn obtain_finish(pp: &Params, pk_i: &P, req: &ObtainRequest, resp: IssueResponse) -> Option<Credential> {
    let cm = c_m(pp, &req.pk, &req.attrs);
    let b = cm - resp.a * resp.e;
    dleq_verify(pp, pk_i, &resp.a, &b, &resp.pi).then(|| Credential { a: resp.a, e: resp.e, attrs: req.attrs.clone(), pk: req.pk })
}

// ---------------------------------------------------------------- presentation (Show / Verify)

#[derive(Clone)]
pub struct Presentation {
    pub disclosed: Vec<(usize, S)>,
    /// I_U as an integer, so it can be re-embedded in the BLS12-381 scalar field by PEReDi.
    pub banking_id: u128,
    pub pk_blind: P,
    /// pi_HB: ECDSA signature (x, rho_Blind) on H(nonce, pk_Blind) under pk_Blind.
    pub pi_hb: (S, S),
    pub a_bar: P,
    pub b_bar: P,
    pub d: P,
    pub pi_validity: Proof<S>,
}

fn hb_hash(nonce: &[u8], pk_blind: &P) -> S {
    p256_from_hash(&hb_digest(nonce, pk_blind))
}

fn hb_digest(nonce: &[u8], pk_blind: &P) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(nonce);
    h.update(pk_blind.to_bytes());
    h.finalize().into()
}

/// F = g0 prod_{i in D} g_i^{m_i}
fn f_point(pp: &Params, disclosed: &[(usize, S)]) -> P {
    let mut f = pp.g0;
    for (i, mi) in disclosed {
        f += pp.gi[*i] * mi;
    }
    f
}

/// pi_validity (ECDSA variant, Sec. 5.3):
/// PoK{ e, r1, r~, r3, {m_i}_{i not in D} :  B̄ = Ā^{-e} D^{r1}  AND  F = pk_Blind^{r~} D^{r3} prod_{i not in D} g_i^{-m_i} }
fn validity_eqs(pp: &Params, vp_pk_blind: &P, a_bar: &P, b_bar: &P, d: &P, disclosed: &[(usize, S)]) -> Vec<Equation<P>> {
    let hidden: Vec<usize> = (0..pp.gi.len()).filter(|i| !disclosed.iter().any(|(j, _)| j == i)).collect();
    let mut f_terms = vec![(*vp_pk_blind, 2), (*d, 3)];
    for (k, i) in hidden.iter().enumerate() {
        f_terms.push((-pp.gi[*i], 4 + k));
    }
    vec![
        Equation::new(*b_bar, vec![(-*a_bar, 0), (*d, 1)]),
        Equation::new(f_point(pp, disclosed), f_terms),
    ]
}

/// Show(pk_I, sk, {m_i}, D, sigma) with the SE/wallet split of Fig. 1.
pub fn show(pp: &Params, sek: &SecureEnclaveKey, cred: &Credential, disclose: &[usize], banking_id: u128, nonce: &[u8]) -> Presentation {
    // 1. Wallet randomizes the public key: pk_Blind = pk^r.
    let r: S = rng::rand();
    let pk_blind = cred.pk * r;
    // 2. M = r^{-1} H(nonce, pk_Blind); the SE signs M with raw ECDSA.
    let r_inv = r.invert().unwrap();
    let m = r_inv * hb_hash(nonce, &pk_blind);
    let (x, rho) = sek.sign_raw(&m.to_repr().into());
    // 3. rho_Blind = r * rho is an ECDSA signature on H(nonce, pk_Blind) under sk_Blind = r*sk.
    let pi_hb = (x, r * rho);

    // Randomize the MAC: Ā = A^{r1 r2}, D = C_m^{r2}, B̄ = Ā^{-e} D^{r1} (= Ā^{sk_I}).
    let (r1, r2): (S, S) = (rng::rand(), rng::rand());
    let cm = c_m(pp, &cred.pk, &cred.attrs);
    let a_bar = cred.a * (r1 * r2);
    let d = cm * r2;
    let b_bar = d * r1 - a_bar * cred.e;
    let r3 = r2.invert().unwrap();
    let r_tilde = -r_inv;

    let disclosed: Vec<(usize, S)> = disclose.iter().map(|&i| (i, cred.attrs[i])).collect();
    let mut w = vec![cred.e, r1, r_tilde, r3];
    for i in 0..pp.gi.len() {
        if !disclose.contains(&i) {
            w.push(cred.attrs[i]);
        }
    }
    let eqs = validity_eqs(pp, &pk_blind, &a_bar, &b_bar, &d, &disclosed);
    let pi_validity = sigma::prove(b"bbs#/validity", &eqs, &w, nonce);
    Presentation { disclosed, banking_id, pk_blind, pi_hb, a_bar, b_bar, d, pi_validity }
}

/// The verifier's local checks (everything except B̄ = Ā^{sk_I}).
pub fn verify_local(pp: &Params, vp: &Presentation, nonce: &[u8]) -> bool {
    if bool::from(vp.a_bar.is_identity()) {
        return false;
    }
    // Disclosed banking id must match the integer carried alongside it.
    if !vp.disclosed.iter().any(|(i, m)| *i == BANKING_ID && *m == S::from_u128(vp.banking_id)) {
        return false;
    }
    // pi_HB: plain ECDSA verification under pk_Blind.
    let Ok(vk) = VerifyingKey::from_affine(vp.pk_blind.to_affine()) else { return false };
    let Ok(sig) = Signature::from_scalars(vp.pi_hb.0.to_repr(), vp.pi_hb.1.to_repr()) else { return false };
    let sig = sig.normalize_s();
    if vk.verify_prehash(&hb_digest(nonce, &vp.pk_blind), &sig).is_err() {
        return false;
    }
    let eqs = validity_eqs(pp, &vp.pk_blind, &vp.a_bar, &vp.b_bar, &vp.d, &vp.disclosed);
    sigma::verify(b"bbs#/validity", &eqs, &vp.pi_validity, nonce)
}

/// Option 1, issuer side: check B̄ = Ā^{sk_I} and answer with a publicly verifiable DLEQ proof.
pub fn issuer_check(pp: &Params, isk: &IssuerKey, a_bar: &P, b_bar: &P) -> Option<Proof<S>> {
    (*a_bar * isk.sk == *b_bar).then(|| dleq_prove(pp, isk, a_bar, b_bar))
}

use group::Group;
