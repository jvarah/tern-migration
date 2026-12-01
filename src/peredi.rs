//! A minimal subset of PEReDi (Kiayias, Kohlweiss, Sarencheh): setup, user registration,
//! currency issuance and payment. Abort transactions and auditing (privacy revocation /
//! tracing) are not implemented.
//!
//! With `tern = true`, the Tern modifications from the report are switched on:
//!   * accounts carry a 7th attribute, the banking identifier I_U from the BBS# credential;
//!   * user registration additionally carries a BBS# presentation that discloses I_U, which
//!     every maintainer verifies (with the issuer's help, BBS# Option 1) and checks for
//!     uniqueness (one CBDC account per identity);
//!   * the registration NIZK proves that the blinded account commits to that same I_U.
//!
//! Parties are plain structs; every message between them goes through the global mailboxes
//! in [`crate::net`]. The driver calls each party's step function in turn.

use std::collections::HashSet;

use bls12_381::{G1Affine, G1Projective, G2Projective, Scalar as Fr};
use ff::{Field, PrimeField};

use crate::bbs;
use crate::net;
use crate::range::{self, RangeProof};
use crate::rng;
use crate::se::SecureEnclaveKey;
use crate::sigma::{self, Equation, Proof, Pt, Witness};
use crate::tbs::{self, BlindedAccount, BlindingOpening, RandomizedSig, SecretKeyShare, VerifyKey, VerifyKeyShare};
use crate::timing::timed;

// ------------------------------------------------------------------------------------ setup

#[derive(Clone, Copy, Debug)]
pub struct Config {
    pub tern: bool,
    /// t: corruption threshold. D = 5t+1 maintainers, alpha = 4t+1, beta = t+1 (paper Sec. 4.1).
    pub t: usize,
    /// Range-proof bit length for B, S, R and v (B_max = S_max = R_max = V_max = 2^n - 1).
    pub n_bits: usize,
}

impl Config {
    pub fn d(&self) -> usize {
        5 * self.t + 1
    }
    pub fn alpha(&self) -> usize {
        4 * self.t + 1
    }
    pub fn beta(&self) -> usize {
        self.t + 1
    }
    pub fn q(&self) -> usize {
        if self.tern { 7 } else { 6 }
    }
}

pub struct System {
    pub cfg: Config,
    pub pp: tbs::Params,
    pub vk: VerifyKey,
    pub vk_shares: Vec<VerifyKeyShare>,
    /// Threshold ElGamal public keys pk_{1,M}, pk_{2,M} (secret shares stay with maintainers).
    pub pk1: G1Projective,
    pub pk2: G1Projective,
    pub bbs: bbs::Params,
    pub issuer_pk: Option<p256::ProjectivePoint>,
}

pub fn maintainer_name(j: u64) -> String {
    format!("M{j}")
}

pub struct Maintainer {
    pub j: u64,
    sk: SecretKeyShare,
    /// Threshold ElGamal key shares (only needed for auditing, which is not implemented).
    _elgamal_shares: (Fr, Fr),
    pub ledger: Ledger,
}

#[derive(Default)]
pub struct Ledger {
    pub user_records: Vec<UserRecord>,
    pub registered_pks: HashSet<[u8; 48]>,
    pub banking_ids: HashSet<u128>,
    pub tags: HashSet<[u8; 48]>,
    pub transactions: Vec<TxRecord>,
}

#[allow(dead_code)] // read by the auditing protocol, which is not implemented
pub struct UserRecord {
    pub a_j: Fr,
    pub r_j: Fr,
    pub com_m: Vec<G1Projective>,
    pub user: String,
    pub banking_id: Option<u128>,
}

#[allow(dead_code)] // read by the auditing protocol, which is not implemented
pub struct TxRecord {
    pub tags: Vec<[u8; 48]>,
}

fn enc(p: &G1Projective) -> [u8; 48] {
    G1Affine::from(p).to_compressed()
}

fn fr_u128(x: u128) -> Fr {
    Fr::from_u128(x)
}

/// Generate all keys (trusted setup, as in the paper's Initialization) and the maintainers.
pub fn setup(cfg: Config, issuer_pk: Option<p256::ProjectivePoint>) -> (System, Vec<Maintainer>) {
    net::reset();
    let pp = tbs::Params::new(cfg.q(), cfg.d(), cfg.alpha());
    let (sks, vk_shares, vk) = tbs::keygen(&pp);
    // Threshold ElGamal keys, Shamir-shared with threshold beta = t+1.
    let mut elgamal = Vec::new();
    let mut pks = Vec::new();
    for _ in 0..2 {
        let coeffs: Vec<Fr> = (0..cfg.beta()).map(|_| rng::rand()).collect();
        pks.push(pp.g * coeffs[0]);
        elgamal.push((1..=cfg.d() as u64).map(|j| tbs::poly_eval(&coeffs, j)).collect::<Vec<_>>());
    }
    let maintainers = sks
        .into_iter()
        .enumerate()
        .map(|(i, sk)| Maintainer {
            j: i as u64 + 1,
            sk,
            _elgamal_shares: (elgamal[0][i], elgamal[1][i]),
            ledger: Ledger::default(),
        })
        .collect();
    let sys = System { cfg, pp, vk, vk_shares, pk1: pks[0], pk2: pks[1], bbs: bbs::Params::new(bbs::N_ATTRS), issuer_pk };
    (sys, maintainers)
}

// ------------------------------------------------------------------------------------ users

/// acc = (B, S, R, sk_U, a^x, a [, I_U])
#[derive(Clone, Debug)]
pub struct Account {
    pub b: u64,
    pub s: u64,
    pub r: u64,
    pub sk: Fr,
    pub phi: Fr,
    pub a: Fr,
    pub id: Option<u128>,
}

impl Account {
    pub fn attrs(&self) -> Vec<Fr> {
        let mut v = vec![Fr::from(self.b), Fr::from(self.s), Fr::from(self.r), self.sk, self.phi, self.a];
        if let Some(i) = self.id {
            v.push(fr_u128(i));
        }
        v
    }
}

/// The holder's government credential and Secure Enclave key (Tern only).
pub struct Wallet {
    pub se: SecureEnclaveKey,
    pub cred: bbs::Credential,
    pub identity: bbs::Identity,
}

pub struct User {
    pub name: String,
    pub pk: G1Projective,
    pub acc: Account,
    pub sig: Option<(G1Projective, G1Projective)>,
    pub wallet: Option<Wallet>,
    pending: Option<Pending>,
}

struct Pending {
    acc: Account,
    acc_b: BlindedAccount,
    open: BlindingOpening,
}

impl User {
    /// Key generation for PEReDi (sk_U, a) and key registration with F_KR.
    pub fn new(sys: &System, name: &str, wallet: Option<Wallet>) -> User {
        let sk: Fr = rng::rand();
        let pk = sys.pp.g * sk;
        net::register_key(name, enc(&pk).to_vec());
        let id = wallet.as_ref().map(|w| w.identity.banking_id);
        assert_eq!(id.is_some(), sys.cfg.tern, "Tern mode needs a wallet and vice versa");
        let acc = Account { b: 0, s: 0, r: 0, sk, phi: Fr::ONE, a: rng::rand(), id };
        User { name: name.into(), pk, acc, sig: None, wallet, pending: None }
    }

    pub fn balance(&self) -> u64 {
        self.acc.b
    }
}

fn pk_from_directory(name: &str) -> G1Projective {
    let bytes: [u8; 48] = net::retrieve_key(name).expect("unknown party").try_into().unwrap();
    G1Projective::from(G1Affine::from_compressed(&bytes).unwrap())
}

/// Unblind + aggregate the maintainers' blind signature shares (user's 2nd phase).
fn collect_signature(sys: &System, user: &mut User, kind: &'static str) -> bool {
    let p = user.pending.take().expect("no pending account");
    let shares: Vec<(u64, (G1Projective, G1Projective))> = net::recv_all(&user.name, kind);
    let m = p.acc.attrs();
    let mut unblinded = Vec::new();
    for (j, share) in shares {
        if let Some(s) = tbs::unblind(&sys.pp, &sys.vk_shares[j as usize - 1], &p.open, &m, share, &p.acc_b.h) {
            unblinded.push((j, s));
        }
        if unblinded.len() == sys.cfg.alpha() {
            break;
        }
    }
    if unblinded.len() < sys.cfg.alpha() {
        return false;
    }
    match tbs::aggregate(&sys.pp, &sys.vk, &m, &p.acc_b.h, &unblinded) {
        Some(sig) => {
            user.sig = Some(sig);
            user.acc = p.acc;
            true
        }
        None => false,
    }
}

// ---------------------------------------------------------------------- user registration

#[derive(Clone)]
pub struct RegistrationInfo {
    pub acc_b: BlindedAccount,
    pub a_j: Fr,
    pub r_j: Fr,
    pub com_m: Vec<G1Projective>,
    pub pk: G1Projective,
    pub pi: Proof<Fr>,
    /// Tern: BBS# presentation disclosing the banking identifier I_U.
    pub vp: Option<bbs::Presentation>,
}

/// Registration NIZK relation (paper Fig. 3, plus the Tern I_U binding).
fn registration_relation(
    sys: &System,
    acc_b: &BlindedAccount,
    com_m: &[G1Projective],
    pk: &G1Projective,
    banking_id: Option<u128>,
    wit: Option<(&Account, &BlindingOpening, Fr, &[Fr])>, // (acc, opening, coe, r_j)
) -> (Vec<Equation<Pt>>, Vec<Fr>) {
    let pp = &sys.pp;
    let (g, h) = (pp.g, acc_b.h);
    let val = |f: &dyn Fn(&(&Account, &BlindingOpening, Fr, &[Fr])) -> Fr| wit.as_ref().map(f).unwrap_or(Fr::ZERO);
    let mut w = Witness::new();
    let i_sk = w.push(val(&|x| x.0.sk));
    let i_a = w.push(val(&|x| x.0.a));
    let i_o = w.push(val(&|x| x.1.o));
    let i_ot: Vec<usize> = (0..pp.q).map(|t| w.push(val(&|x| x.1.o_tau[t]))).collect();
    let i_coe = w.push(val(&|x| x.2));
    let i_r: Vec<usize> = (0..sys.cfg.d()).map(|j| w.push(val(&|x| x.3[j]))).collect();

    let p1 = |p: G1Projective| Pt::G1(p);
    // com = g^o h4^sk h5^1 h6^a [h7^{I_U}]  (B = S = R = 0, a^x = a^0 = 1)
    let mut com_lhs = acc_b.com - pp.h[4];
    let mut eqs = vec![];
    if let Some(id) = banking_id {
        com_lhs -= pp.h[6] * fr_u128(id);
    }
    eqs.push(Equation::new(p1(com_lhs), vec![(p1(g), i_o), (p1(pp.h[3]), i_sk), (p1(pp.h[5]), i_a)]));
    // com_1..3 = g^{o_tau} (zero balance / sums), com_4 = g^o4 h^sk, com_5 = g^o5 h, com_6 = g^o6 h^a
    for t in 0..3 {
        eqs.push(Equation::new(p1(acc_b.coms[t]), vec![(p1(g), i_ot[t])]));
    }
    eqs.push(Equation::new(p1(acc_b.coms[3]), vec![(p1(g), i_ot[3]), (p1(h), i_sk)]));
    eqs.push(Equation::new(p1(acc_b.coms[4] - h), vec![(p1(g), i_ot[4])]));
    eqs.push(Equation::new(p1(acc_b.coms[5]), vec![(p1(g), i_ot[5]), (p1(h), i_a)]));
    if let Some(id) = banking_id {
        // Tern: com_7 = g^o7 h^{I_U} with I_U the identifier disclosed by the BBS# presentation.
        eqs.push(Equation::new(p1(acc_b.coms[6] - h * fr_u128(id)), vec![(p1(g), i_ot[6])]));
    }
    // pk_U = g^sk
    eqs.push(Equation::new(p1(*pk), vec![(p1(g), i_sk)]));
    // com~_j = g^{a + coe*j} h^{r_j}  (Shamir share of a with threshold beta = 2 => one coefficient)
    assert_eq!(sys.cfg.beta(), 2, "registration relation written for beta = t+1 = 2");
    for (j, cj) in com_m.iter().enumerate() {
        let jj = Fr::from(j as u64 + 1);
        eqs.push(Equation::new(p1(*cj), vec![(p1(g), i_a), (p1(g * jj), i_coe), (p1(h), i_r[j])]));
    }
    (eqs, w.values)
}

fn registration_nonce(acc_b: &BlindedAccount, pk: &G1Projective) -> Vec<u8> {
    let mut n = b"tern/registration".to_vec();
    n.extend_from_slice(&enc(&acc_b.com));
    n.extend_from_slice(&enc(pk));
    n
}

/// User registration, U 1st phase (Fig. 3).
pub fn user_register_start(sys: &System, user: &mut User) {
    let acc = user.acc.clone();
    let (acc_b, open) = tbs::prepare_blind_sign(&sys.pp, &acc.attrs());
    // SSH.Share(a): a_j = a + coe * j, com~_j = g^{a_j} h^{r_j}
    let coe: Fr = rng::rand();
    let d = sys.cfg.d();
    let a_shares: Vec<Fr> = (1..=d as u64).map(|j| acc.a + coe * Fr::from(j)).collect();
    let r_shares: Vec<Fr> = (0..d).map(|_| rng::rand()).collect();
    let com_m: Vec<G1Projective> = a_shares.iter().zip(&r_shares).map(|(aj, rj)| sys.pp.g * aj + acc_b.h * rj).collect();

    // Tern: present the BBS# credential, disclosing only I_U, bound to this registration.
    let vp = user.wallet.as_ref().map(|wl| {
        bbs::show(&sys.bbs, &wl.se, &wl.cred, &[bbs::BANKING_ID], wl.identity.banking_id, &registration_nonce(&acc_b, &user.pk))
    });

    let (eqs, w) = registration_relation(sys, &acc_b, &com_m, &user.pk, acc.id, Some((&acc, &open, coe, &r_shares)));
    let pi = sigma::prove(b"peredi/registration", &eqs, &w, b"");
    for j in 0..d {
        let ri = RegistrationInfo { acc_b: acc_b.clone(), a_j: a_shares[j], r_j: r_shares[j], com_m: com_m.clone(), pk: user.pk, pi: pi.clone(), vp: vp.clone() };
        net::send(&maintainer_name(j as u64 + 1), "reg", (user.name.clone(), ri));
    }
    user.pending = Some(Pending { acc, acc_b, open });
}

/// Maintainer M_j (Fig. 4), first half: all local checks. In Tern mode it then asks the
/// credential issuer to confirm the BBS# MAC (Option 1) and finishes in `maintainer_register_finish`.
pub fn maintainer_register_check(sys: &System, m: &mut Maintainer) {
    let me = maintainer_name(m.j);
    let (who, ri): (String, RegistrationInfo) = net::recv(&me, "reg");
    let ok = (|| {
        let a_j_ok = sys.pp.g * ri.a_j + ri.acc_b.h * ri.r_j == ri.com_m[m.j as usize - 1];
        let pk_ok = pk_from_directory(&who) == ri.pk && !m.ledger.registered_pks.contains(&enc(&ri.pk));
        if !(a_j_ok && pk_ok) {
            return false;
        }
        let banking_id = match (&ri.vp, sys.cfg.tern) {
            (Some(vp), true) => {
                if m.ledger.banking_ids.contains(&vp.banking_id) {
                    return false; // this identity already has a CBDC account
                }
                if !bbs::verify_local(&sys.bbs, vp, &registration_nonce(&ri.acc_b, &ri.pk)) {
                    return false;
                }
                Some(vp.banking_id)
            }
            (None, false) => None,
            _ => return false,
        };
        let (eqs, _) = registration_relation(sys, &ri.acc_b, &ri.com_m, &ri.pk, banking_id, None);
        sigma::verify(b"peredi/registration", &eqs, &ri.pi, b"")
    })();
    if ok && let Some(vp) = &ri.vp {
        net::send("GOV", "verify-mac", (me.clone(), vp.a_bar, vp.b_bar));
    }
    net::send(&me, "reg-checked", (who, ri, ok));
}

/// Maintainer M_j (Fig. 4), second half: issuer's answer (Tern), record UR, BlindSign.
pub fn maintainer_register_finish(sys: &System, m: &mut Maintainer) {
    let me = maintainer_name(m.j);
    let (who, ri, mut ok): (String, RegistrationInfo, bool) = net::recv(&me, "reg-checked");
    if ok && let Some(vp) = &ri.vp {
        let answer: Option<Proof<p256::Scalar>> = net::recv(&me, "mac-verdict");
        ok = answer.is_some_and(|pi| bbs::dleq_verify(&sys.bbs, sys.issuer_pk.as_ref().unwrap(), &vp.a_bar, &vp.b_bar, &pi));
    }
    if !ok {
        return;
    }
    let banking_id = ri.vp.as_ref().map(|vp| vp.banking_id);
    m.ledger.registered_pks.insert(enc(&ri.pk));
    if let Some(id) = banking_id {
        m.ledger.banking_ids.insert(id);
    }
    m.ledger.user_records.push(UserRecord { a_j: ri.a_j, r_j: ri.r_j, com_m: ri.com_m.clone(), user: who.clone(), banking_id });
    if let Some(share) = tbs::blind_sign(&m.sk, &ri.acc_b) {
        net::send(&who, "reg-share", (m.j, share));
    }
}

/// User registration, U 2nd phase (Fig. 5).
pub fn user_register_finish(sys: &System, user: &mut User) -> bool {
    collect_signature(sys, user, "reg-share")
}

// ------------------------------------------------------------------- transaction relation

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Role {
    /// Currency issuance receiver: B += v, R += v.
    Issuance,
    /// Payment sender: B -= v, S += v, and 0 <= v <= V_max.
    Send,
    /// Payment receiver: B += v, R += v.
    Receive,
}

impl Role {
    fn deltas(self) -> (i8, i8, i8) {
        match self {
            Role::Issuance | Role::Receive => (1, 0, 1),
            Role::Send => (-1, 1, 0),
        }
    }
    fn label(self) -> &'static [u8] {
        match self {
            Role::Issuance => b"peredi/issuance",
            Role::Send => b"peredi/payment-sender",
            Role::Receive => b"peredi/payment-receiver",
        }
    }
}

/// Transaction information TI_U / TI_s / TI_r.
#[derive(Clone)]
pub struct TxInfo {
    pub role: Role,
    /// (psi_1, psi_2) = (g^rho, pk1^rho pk_U): encryption of the user's own public key.
    pub psi_pk: (G1Projective, G1Projective),
    /// psi_3 = pk2^rho g^v: encryption of the value (receiver: the sender's psi_{s,3}).
    pub psi_v: G1Projective,
    pub acc_b: BlindedAccount,
    pub sig: RandomizedSig,
    pub tag: G1Projective,
    pub n_point: G1Projective,
    pub pi: Proof<Fr>,
    pub ranges: Vec<RangeProof>,
    /// SoK message: the counterparty's ciphertext (payments only).
    pub msg: Vec<u8>,
}

struct TxWitness<'a> {
    old: &'a Account,
    rho: Fr,
    rho_v: Fr,
    v: u64,
    open: &'a BlindingOpening,
    r: Fr,
    r1: Fr,
    r2p: Fr,
}

/// Issuance / payment NIZK relation (paper Figs. 7 and 12; receiver as in Fig. 13).
fn tx_relation(sys: &System, ti: &TxInfo, wit: Option<&TxWitness>) -> (Vec<Equation<Pt>>, Vec<Fr>) {
    let pp = &sys.pp;
    let (g, h) = (pp.g, ti.acc_b.h);
    let (db, ds, dr) = ti.role.deltas();
    let val = |f: &dyn Fn(&TxWitness) -> Fr| wit.map(f).unwrap_or(Fr::ZERO);
    let mut w = Witness::new();
    let i_b = w.push(val(&|x| Fr::from(x.old.b)));
    let i_s = w.push(val(&|x| Fr::from(x.old.s)));
    let i_r = w.push(val(&|x| Fr::from(x.old.r)));
    let i_sk = w.push(val(&|x| x.old.sk));
    let i_phi = w.push(val(&|x| x.old.phi));
    let i_a = w.push(val(&|x| x.old.a));
    let i_phia = w.push(val(&|x| x.old.phi * x.old.a));
    let i_rho = w.push(val(&|x| x.rho));
    let i_rhov = if ti.role == Role::Receive { w.push(val(&|x| x.rho_v)) } else { i_rho };
    let i_v = w.push(val(&|x| Fr::from(x.v)));
    let i_o = w.push(val(&|x| x.open.o));
    let i_ot: Vec<usize> = (0..pp.q).map(|t| w.push(val(&|x| x.open.o_tau[t]))).collect();
    let i_rsig = w.push(val(&|x| x.r));
    let i_r1 = w.push(val(&|x| x.r1));
    let i_r2p = w.push(val(&|x| x.r2p));
    let i_id = if sys.cfg.tern { Some(w.push(val(&|x| fr_u128(x.old.id.unwrap())))) } else { None };

    let p1 = |p: G1Projective| Pt::G1(p);
    let p2 = |p: G2Projective| Pt::G2(p);
    let signed = |base: G1Projective, d: i8| if d < 0 { -base } else { base };
    // base^{old + d*v}: terms (base, old), (±base, v) when d != 0
    let with_delta = |terms: &mut Vec<(Pt, usize)>, base: G1Projective, i_old: usize, d: i8| {
        terms.push((p1(base), i_old));
        if d != 0 {
            terms.push((p1(signed(base, d)), i_v));
        }
    };

    let mut eqs = vec![
        Equation::new(p1(ti.psi_pk.0), vec![(p1(g), i_rho)]),
        Equation::new(p1(ti.psi_pk.1), vec![(p1(sys.pk1), i_rho), (p1(g), i_sk)]),
        Equation::new(p1(ti.psi_v), vec![(p1(sys.pk2), i_rhov), (p1(g), i_v)]),
    ];
    // com = g^o h1^{B'} h2^{S'} h3^{R'} h4^sk h5^{phi a} h6^a [h7^{I_U}]
    let mut t = vec![(p1(g), i_o)];
    with_delta(&mut t, pp.h[0], i_b, db);
    with_delta(&mut t, pp.h[1], i_s, ds);
    with_delta(&mut t, pp.h[2], i_r, dr);
    t.extend([(p1(pp.h[3]), i_sk), (p1(pp.h[4]), i_phia), (p1(pp.h[5]), i_a)]);
    if let Some(i) = i_id {
        t.push((p1(pp.h[6]), i));
    }
    eqs.push(Equation::new(p1(ti.acc_b.com), t));
    // com_tau = g^{o_tau} h^{m_tau}
    for (k, (i_old, d)) in [(i_b, db), (i_s, ds), (i_r, dr)].into_iter().enumerate() {
        let mut t = vec![(p1(g), i_ot[k])];
        with_delta(&mut t, h, i_old, d);
        eqs.push(Equation::new(p1(ti.acc_b.coms[k]), t));
    }
    let mut rest = vec![(3, i_sk), (4, i_phia), (5, i_a)];
    if let Some(i) = i_id {
        rest.push((6, i));
    }
    for (k, i) in rest {
        eqs.push(Equation::new(p1(ti.acc_b.coms[k]), vec![(p1(g), i_ot[k]), (p1(h), i)]));
    }
    // kappa = alpha~ beta~1^B beta~2^S beta~3^R beta~4^sk beta~5^phi beta~6^a [beta~7^I] g~^r  (old account)
    let b2 = &sys.vk.beta2;
    let mut kt = vec![(p2(b2[0]), i_b), (p2(b2[1]), i_s), (p2(b2[2]), i_r), (p2(b2[3]), i_sk), (p2(b2[4]), i_phi), (p2(b2[5]), i_a)];
    if let Some(i) = i_id {
        kt.push((p2(b2[6]), i));
    }
    kt.push((p2(pp.g2), i_rsig));
    eqs.push(Equation::new(p2(ti.sig.kappa - sys.vk.alpha2), kt));
    // T = g^{phi a},  N = g^{r1} h^{phi},  com_5 = N^a g^{r2'}  (product argument for a^{x+1} = a^x * a)
    eqs.push(Equation::new(p1(ti.tag), vec![(p1(g), i_phia)]));
    eqs.push(Equation::new(p1(ti.n_point), vec![(p1(g), i_r1), (p1(h), i_phi)]));
    eqs.push(Equation::new(p1(ti.acc_b.coms[4]), vec![(p1(ti.n_point), i_a), (p1(g), i_r2p)]));
    (eqs, w.values)
}

/// The range statements (blind base, value base, commitment) checked for each role.
fn range_statements(sys: &System, ti: &TxInfo) -> Vec<(G1Projective, G1Projective, G1Projective)> {
    let (g, h, c) = (sys.pp.g, ti.acc_b.h, &ti.acc_b.coms);
    match ti.role {
        // B' <= B_max, R' <= R_max
        Role::Issuance | Role::Receive => vec![(g, h, c[0]), (g, h, c[2])],
        // 0 <= v <= V_max (on psi_{s,3} = pk2^rho g^v), B' >= 0, S' <= S_max
        Role::Send => vec![(sys.pk2, g, ti.psi_v), (g, h, c[0]), (g, h, c[1])],
    }
}

fn ciphertext_bytes(ps: &[G1Projective]) -> Vec<u8> {
    ps.iter().flat_map(|p| enc(p)).collect()
}

/// Build TI for the user's side of an issuance or payment (U 1st phase of Figs. 7, 12, 13).
fn user_make_tx(sys: &System, user: &mut User, role: Role, v: u64, rho: Fr, rho_v: Fr, msg: Vec<u8>) -> TxInfo {
    let pp = &sys.pp;
    let old = user.acc.clone();
    let sig = user.sig.expect("account not registered");
    let psi_pk = (pp.g * rho, sys.pk1 * rho + user.pk);
    let psi_v = sys.pk2 * rho_v + pp.g * Fr::from(v);
    let (rsig, r) = tbs::prove_sig(pp, &sys.vk, &sig, &old.attrs());
    let (db, ds, dr) = role.deltas();
    let apply = |x: u64, d: i8| if d < 0 { x.checked_sub(v).expect("insufficient funds") } else { x + d as u64 * v };
    let new = Account { b: apply(old.b, db), s: apply(old.s, ds), r: apply(old.r, dr), phi: old.phi * old.a, ..old.clone() };
    let (acc_b, open) = tbs::prepare_blind_sign(pp, &new.attrs());
    let tag = pp.g * new.phi;
    let r1: Fr = rng::rand();
    let n_point = pp.g * r1 + acc_b.h * old.phi;
    let r2p = open.o_tau[4] - r1 * old.a;

    let mut ti = TxInfo { role, psi_pk, psi_v, acc_b, sig: rsig, tag, n_point, pi: sigma::Proof { c: Fr::ZERO, z: vec![] }, ranges: vec![], msg };
    let wit = TxWitness { old: &old, rho, rho_v, v, open: &open, r, r1, r2p };
    let (eqs, w) = tx_relation(sys, &ti, Some(&wit));
    ti.pi = sigma::prove(role.label(), &eqs, &w, &ti.msg);
    let n = sys.cfg.n_bits;
    let values: Vec<(u64, Fr)> = match role {
        Role::Issuance | Role::Receive => vec![(new.b, open.o_tau[0]), (new.r, open.o_tau[2])],
        Role::Send => vec![(v, rho), (new.b, open.o_tau[0]), (new.s, open.o_tau[1])],
    };
    ti.ranges = range_statements(sys, &ti)
        .iter()
        .zip(values)
        .map(|((gb, hb, c), (val, blind))| range::prove(gb, hb, c, val, blind, n, &ti.msg))
        .collect();
    user.pending = Some(Pending { acc: new, acc_b: ti.acc_b.clone(), open });
    ti
}

/// Maintainer-side verification of one TI (proof, ranges, VerifySig, fresh tag).
fn maintainer_verify_tx(sys: &System, m: &Maintainer, ti: &TxInfo) -> bool {
    if m.ledger.tags.contains(&enc(&ti.tag)) {
        return false; // double spending of an account state
    }
    if !tbs::verify_sig(&sys.pp, &ti.sig) {
        return false;
    }
    let (eqs, _) = tx_relation(sys, ti, None);
    if !sigma::verify(ti.role.label(), &eqs, &ti.pi, &ti.msg) {
        return false;
    }
    let stmts = range_statements(sys, ti);
    stmts.len() == ti.ranges.len()
        && stmts.iter().zip(&ti.ranges).all(|((g, h, c), rp)| range::verify(g, h, c, sys.cfg.n_bits, rp, &ti.msg))
}

// ---------------------------------------------------------------------- currency issuance

/// B (central bank) starts an issuance of v to `user` (sends v over F_Ch^sra).
pub fn cb_issue_start(user: &str, v: u64) {
    net::send(user, "iss-value", v);
}

/// U replies with fresh randomness rho for psi, then builds and sends TI_U (Fig. 7).
pub fn user_issuance(sys: &System, user: &mut User) {
    let v: u64 = net::recv(&user.name, "iss-value");
    let rho: Fr = rng::rand();
    net::send("CB", "iss-rho", (user.name.clone(), rho, v));
    let ti = user_make_tx(sys, user, Role::Issuance, v, rho, rho, vec![]);
    for j in 1..=sys.cfg.d() as u64 {
        net::send(&maintainer_name(j), "iss-ti-u", ti.clone());
    }
}

/// B computes TI_B = psi = (g^rho, pk1^rho pk_U, pk2^rho g^v) and sends it to M (Fig. 8).
pub fn cb_issuance(sys: &System) {
    let (user, rho, v): (String, Fr, u64) = net::recv("CB", "iss-rho");
    let pk_u = pk_from_directory(&user);
    let psi = (sys.pp.g * rho, sys.pk1 * rho + pk_u, sys.pk2 * rho + sys.pp.g * Fr::from(v));
    for j in 1..=sys.cfg.d() as u64 {
        net::send(&maintainer_name(j), "iss-ti-b", (user.clone(), psi));
    }
}

/// M_j (Fig. 9).
pub fn maintainer_issuance(sys: &System, m: &mut Maintainer) {
    let me = maintainer_name(m.j);
    let ti: TxInfo = net::recv(&me, "iss-ti-u");
    let (user, psi): (String, (G1Projective, G1Projective, G1Projective)) = net::recv(&me, "iss-ti-b");
    let ok = (psi.0, psi.1, psi.2) == (ti.psi_pk.0, ti.psi_pk.1, ti.psi_v) && maintainer_verify_tx(sys, m, &ti);
    if !ok {
        return;
    }
    m.ledger.tags.insert(enc(&ti.tag));
    m.ledger.transactions.push(TxRecord { tags: vec![enc(&ti.tag)] });
    if let Some(share) = tbs::blind_sign(&m.sk, &ti.acc_b) {
        net::send(&user, "tx-share", (m.j, share));
    }
}

/// U 2nd phase (Fig. 10).
pub fn user_tx_finish(sys: &System, user: &mut User) -> bool {
    collect_signature(sys, user, "tx-share")
}

// ------------------------------------------------------------------------------- payment

/// U_s sends (rho_s, v) to U_r.
pub fn payment_start(sender: &User, receiver: &str, v: u64) -> Fr {
    let rho_s: Fr = rng::rand();
    net::send(receiver, "pay-offer", (sender.name.clone(), rho_s, v));
    rho_s
}

/// U_r answers with rho_r.
pub fn payment_accept(receiver: &User) {
    let (sender, rho_s, v): (String, Fr, u64) = net::recv(&receiver.name, "pay-offer");
    let rho_r: Fr = rng::rand();
    net::send(&sender, "pay-accept", (receiver.name.clone(), rho_r));
    net::send(&receiver.name, "pay-state", (sender, rho_s, rho_r, v));
}

fn psi_r_of(sys: &System, rho_r: Fr, pk_r: &G1Projective) -> [G1Projective; 2] {
    [sys.pp.g * rho_r, sys.pk1 * rho_r + pk_r]
}

fn psi_s_of(sys: &System, rho_s: Fr, pk_s: &G1Projective, v: u64) -> [G1Projective; 3] {
    [sys.pp.g * rho_s, sys.pk1 * rho_s + pk_s, sys.pk2 * rho_s + sys.pp.g * Fr::from(v)]
}

/// U_s 1st phase (Fig. 12, 14): TI_s with an SoK on psi_r.
pub fn sender_payment(sys: &System, sender: &mut User, rho_s: Fr, v: u64) {
    let (receiver, rho_r): (String, Fr) = net::recv(&sender.name, "pay-accept");
    let psi_r = psi_r_of(sys, rho_r, &pk_from_directory(&receiver));
    let ti = user_make_tx(sys, sender, Role::Send, v, rho_s, rho_s, ciphertext_bytes(&psi_r));
    for j in 1..=sys.cfg.d() as u64 {
        net::send(&maintainer_name(j), "pay-ti-s", (sender.name.clone(), ti.clone()));
    }
}

/// U_r 1st phase (Fig. 13, 14): TI_r with an SoK on psi_s.
pub fn receiver_payment(sys: &System, receiver: &mut User) {
    let (sender, rho_s, rho_r, v): (String, Fr, Fr, u64) = net::recv(&receiver.name, "pay-state");
    let psi_s = psi_s_of(sys, rho_s, &pk_from_directory(&sender), v);
    let ti = user_make_tx(sys, receiver, Role::Receive, v, rho_r, rho_s, ciphertext_bytes(&psi_s));
    for j in 1..=sys.cfg.d() as u64 {
        net::send(&maintainer_name(j), "pay-ti-r", (receiver.name.clone(), ti.clone()));
    }
}

/// M_j (Fig. 15).
pub fn maintainer_payment(sys: &System, m: &mut Maintainer) {
    let me = maintainer_name(m.j);
    let (s_name, ti_s): (String, TxInfo) = net::recv(&me, "pay-ti-s");
    let (r_name, ti_r): (String, TxInfo) = net::recv(&me, "pay-ti-r");
    // Both sides must refer to the same pair of ciphertexts: TI_s signs psi_r, TI_r signs psi_s.
    let psi_s = ciphertext_bytes(&[ti_s.psi_pk.0, ti_s.psi_pk.1, ti_s.psi_v]);
    let psi_r = ciphertext_bytes(&[ti_r.psi_pk.0, ti_r.psi_pk.1]);
    let consistent = ti_s.msg == psi_r && ti_r.msg == psi_s && ti_r.psi_v == ti_s.psi_v && ti_s.tag != ti_r.tag;
    if !(consistent && maintainer_verify_tx(sys, m, &ti_s) && maintainer_verify_tx(sys, m, &ti_r)) {
        return;
    }
    m.ledger.tags.insert(enc(&ti_s.tag));
    m.ledger.tags.insert(enc(&ti_r.tag));
    m.ledger.transactions.push(TxRecord { tags: vec![enc(&ti_s.tag), enc(&ti_r.tag)] });
    if let (Some(ss), Some(sr)) = (tbs::blind_sign(&m.sk, &ti_s.acc_b), tbs::blind_sign(&m.sk, &ti_r.acc_b)) {
        net::send(&s_name, "tx-share", (m.j, ss));
        net::send(&r_name, "tx-share", (m.j, sr));
    }
}

// -------------------------------------------------------- government credential issuer (Tern)

pub struct GovIssuer {
    pub key: bbs::IssuerKey,
}

/// BBS# Obtain/Issue between a citizen's wallet and the government issuer.
pub fn obtain_credential(bbs_pp: &bbs::Params, gov: &GovIssuer, identity: bbs::Identity) -> Wallet {
    let se = timed("se-keygen", SecureEnclaveKey::generate);
    let ch = rng::rand_bytes();
    let req = bbs::obtain_request(&se, &ch, identity.attributes());
    let resp = bbs::issue(bbs_pp, &gov.key, &ch, &req).expect("issuer rejected request");
    let cred = bbs::obtain_finish(bbs_pp, &gov.key.pk, &req, resp).expect("invalid credential");
    Wallet { se, cred, identity }
}

/// BBS# Option 1: the issuer answers every pending "is B̄ = Ā^{sk_I}?" request.
pub fn gov_serve(bbs_pp: &bbs::Params, gov: &GovIssuer) {
    for (who, a_bar, b_bar) in net::recv_all::<(String, p256::ProjectivePoint, p256::ProjectivePoint)>("GOV", "verify-mac") {
        net::send(&who, "mac-verdict", bbs::issuer_check(bbs_pp, &gov.key, &a_bar, &b_bar));
    }
}

/// Tern cash deposit, KYC step: bank X checks the depositor's credential and banking id.
pub fn bank_kyc_start(depositor: &str) -> [u8; 32] {
    let nonce = rng::rand_bytes();
    net::send(depositor, "kyc-nonce", nonce);
    nonce
}

pub fn user_kyc_present(sys: &System, user: &User, bank: &str) {
    let nonce: [u8; 32] = net::recv(&user.name, "kyc-nonce");
    let wl = user.wallet.as_ref().expect("no wallet");
    let vp = bbs::show(&sys.bbs, &wl.se, &wl.cred, &[bbs::BANKING_ID], wl.identity.banking_id, &nonce);
    net::send(bank, "kyc-vp", vp);
}

/// Bank's local checks of the depositor's presentation; then asks the issuer (Option 1).
pub fn bank_kyc_check(sys: &System, bank: &str, nonce: &[u8; 32]) -> bool {
    let vp: bbs::Presentation = net::recv(bank, "kyc-vp");
    if !bbs::verify_local(&sys.bbs, &vp, nonce) {
        return false;
    }
    net::send("GOV", "verify-mac", (bank.to_string(), vp.a_bar, vp.b_bar));
    net::send(bank, "kyc-pending", vp);
    true
}

pub fn bank_kyc_finish(sys: &System, bank: &str) -> Option<u128> {
    let vp: bbs::Presentation = net::recv(bank, "kyc-pending");
    let pi: Option<Proof<p256::Scalar>> = net::recv(bank, "mac-verdict");
    pi.filter(|pi| bbs::dleq_verify(&sys.bbs, sys.issuer_pk.as_ref().unwrap(), &vp.a_bar, &vp.b_bar, pi))
        .map(|_| vp.banking_id)
}
