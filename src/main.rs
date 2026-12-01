//! Tern prototype: PEReDi (minimal subset) with and without BBS# anonymous credentials whose
//! holder key lives in the Mac's Secure Enclave.
//!
//!   cargo run --release -- bench [iterations]   # before/after benchmark -> results/*.csv
//!   cargo run --release -- demo                  # one walk-through of every protocol

mod bbs;
mod net;
mod peredi;
mod range;
mod rng;
mod se;
mod sigma;
mod tbs;
mod timing;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;

use peredi::{Config, GovIssuer, Maintainer, System, User};
use timing::timed;

const T: usize = 1; // D = 6 maintainers, alpha = 5, beta = 2
const N_BITS: usize = 32;

struct World {
    sys: System,
    maintainers: Vec<Maintainer>,
    gov: Option<GovIssuer>,
    next_id: u128,
}

impl World {
    fn new(tern: bool) -> World {
        let bbs_pp = bbs::Params::new(bbs::N_ATTRS);
        let gov = tern.then(|| GovIssuer { key: bbs::issuer_keygen(&bbs_pp) });
        let cfg = Config { tern, t: T, n_bits: N_BITS };
        let (sys, maintainers) = peredi::setup(cfg, gov.as_ref().map(|g| g.key.pk));
        World { sys, maintainers, gov, next_id: 0x7e57_0000_0000_0000_0000_0000_0000_0000 }
    }

    /// Government issues an identity credential into a fresh Secure Enclave key (Tern only).
    fn citizen(&mut self, name: &str) -> Option<peredi::Wallet> {
        self.next_id += 1;
        let id = self.next_id;
        self.citizen_with_id(name, id)
    }

    fn citizen_with_id(&mut self, name: &str, banking_id: u128) -> Option<peredi::Wallet> {
        let gov = self.gov.as_ref()?;
        let identity = bbs::Identity {
            name: name.to_string(),
            birthdate: "1990-01-01".into(),
            nationality: "US".into(),
            national_id: format!("000-00-{:04}", banking_id % 10_000),
            banking_id,
        };
        Some(timed("credential", || peredi::obtain_credential(&self.sys.bbs, gov, identity)))
    }

    fn serve_issuer(&self) {
        if let Some(gov) = &self.gov {
            timed("issuer", || peredi::gov_serve(&self.sys.bbs, gov));
        }
    }

    fn mode(&self) -> &'static str {
        if self.sys.cfg.tern { "tern" } else { "peredi" }
    }

    fn register(&mut self, name: &str) -> User {
        let wallet = self.citizen(name);
        self.register_with(name, wallet).unwrap_or_else(|| panic!("registration of {name} failed"))
    }

    /// PEReDi user registration (with the BBS# presentation in Tern mode).
    fn register_with(&mut self, name: &str, wallet: Option<peredi::Wallet>) -> Option<User> {
        let mut u = User::new(&self.sys, name, wallet);
        let sys = &self.sys;
        timed("user", || peredi::user_register_start(sys, &mut u));
        for m in self.maintainers.iter_mut() {
            timed("maintainers", || peredi::maintainer_register_check(sys, m));
        }
        self.serve_issuer();
        for m in self.maintainers.iter_mut() {
            timed("maintainers", || peredi::maintainer_register_finish(sys, m));
        }
        let ok = timed("user", || peredi::user_register_finish(sys, &mut u));
        ok.then_some(u)
    }

    fn issue(&mut self, u: &mut User, v: u64) {
        let sys = &self.sys;
        let before = u.balance();
        timed("central-bank", || peredi::cb_issue_start(&u.name, v));
        timed("user", || peredi::user_issuance(sys, u));
        timed("central-bank", || peredi::cb_issuance(sys));
        for m in self.maintainers.iter_mut() {
            timed("maintainers", || peredi::maintainer_issuance(sys, m));
        }
        let ok = timed("user", || peredi::user_tx_finish(sys, u));
        assert!(ok && u.balance() == before + v, "issuance failed");
    }

    fn pay(&mut self, s: &mut User, r: &mut User, v: u64) {
        let sys = &self.sys;
        let (bs, br) = (s.balance(), r.balance());
        let rho_s = timed("sender", || peredi::payment_start(s, &r.name, v));
        timed("receiver", || peredi::payment_accept(r));
        timed("sender", || peredi::sender_payment(sys, s, rho_s, v));
        timed("receiver", || peredi::receiver_payment(sys, r));
        for m in self.maintainers.iter_mut() {
            timed("maintainers", || peredi::maintainer_payment(sys, m));
        }
        let ok_s = timed("sender", || peredi::user_tx_finish(sys, s));
        let ok_r = timed("receiver", || peredi::user_tx_finish(sys, r));
        assert!(ok_s && ok_r && s.balance() == bs - v && r.balance() == br + v, "payment failed");
    }

    /// Tern deposit KYC: bank X verifies the depositor's BBS# presentation of I_U.
    fn kyc(&mut self, u: &User, bank: &str) -> u128 {
        let sys = &self.sys;
        let nonce = timed("bank", || peredi::bank_kyc_start(&u.name));
        timed("user", || peredi::user_kyc_present(sys, u, bank));
        assert!(timed("bank", || peredi::bank_kyc_check(sys, bank, &nonce)));
        self.serve_issuer();
        timed("bank", || peredi::bank_kyc_finish(sys, bank)).expect("KYC failed")
    }
}

// --------------------------------------------------------------------------------- benchmark

struct Samples {
    /// (protocol, mode, role) -> per-iteration ms
    data: BTreeMap<(String, String, String), Vec<f64>>,
}

impl Samples {
    fn record(&mut self, protocol: &str, mode: &str, t: BTreeMap<String, f64>) {
        for (role, ms) in t {
            self.data.entry((protocol.into(), mode.into(), role)).or_default().push(ms);
        }
    }
}

fn stats(v: &[f64]) -> (f64, f64, f64, f64, f64) {
    let n = v.len() as f64;
    let mean = v.iter().sum::<f64>() / n;
    let sd = (v.iter().map(|x| (x - mean).powi(2)).sum::<f64>() / (n - 1.0).max(1.0)).sqrt();
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let med = if s.len() % 2 == 1 { s[s.len() / 2] } else { (s[s.len() / 2 - 1] + s[s.len() / 2]) / 2.0 };
    (mean, med, sd, s[0], s[s.len() - 1])
}

/// Runs the baseline and Tern systems side by side, alternating between them every iteration so
/// that slow drift (thermal throttling, background load) affects both equally.
fn bench(iters: usize) {
    let warmup = 2;
    let mut samples = Samples { data: BTreeMap::new() };
    let mut worlds = [World::new(false), World::new(true)];
    timing::take();
    let rec = |samples: &mut Samples, protocol: &str, mode: &str, i: usize| {
        let t = timing::take();
        if i >= warmup {
            samples.record(protocol, mode, t);
        }
    };

    eprintln!("registration x{iters} (D = {}, q = 6 vs 7)", 5 * T + 1);
    let mut users: [Vec<User>; 2] = [vec![], vec![]];
    for i in 0..iters + warmup {
        for (k, w) in worlds.iter_mut().enumerate() {
            // Both systems share the global channels / key directory, so names are namespaced.
            let name = format!("{}/user{i}", w.mode());
            // One-time BBS# credential issuance by the government (not part of PEReDi).
            let wallet = w.citizen(&name);
            rec(&mut samples, "credential", w.mode(), i);
            let u = w.register_with(&name, wallet).expect("registration failed");
            rec(&mut samples, "registration", w.mode(), i);
            users[k].push(u);
        }
    }
    let mut pairs: Vec<(User, User)> = users
        .iter_mut()
        .map(|us| {
            let alice = us.pop().unwrap();
            (us.pop().unwrap(), alice)
        })
        .collect();

    eprintln!("issuance x{iters}");
    for i in 0..iters + warmup {
        for (w, (bank, _)) in worlds.iter_mut().zip(pairs.iter_mut()) {
            w.issue(bank, 1_000_000);
            rec(&mut samples, "issuance", w.mode(), i);
        }
    }

    eprintln!("payment x{iters}");
    for i in 0..iters + warmup {
        for (w, (bank, alice)) in worlds.iter_mut().zip(pairs.iter_mut()) {
            w.pay(bank, alice, 2_500);
            rec(&mut samples, "payment", w.mode(), i);
        }
    }

    eprintln!("deposit KYC presentation x{iters} (Tern only)");
    for i in 0..iters + warmup {
        worlds[1].kyc(&pairs[1].1, "BANK-X");
        rec(&mut samples, "deposit-kyc", "tern", i);
    }

    fs::create_dir_all("results").unwrap();
    let mut raw = String::from("protocol,mode,role,iter,ms\n");
    let mut summary = String::from("protocol,mode,role,mean_ms,median_ms,std_ms,min_ms,max_ms,n\n");
    let d = (5 * T + 1) as f64;
    for ((p, m, r), v) in &samples.data {
        for (i, x) in v.iter().enumerate() {
            writeln!(raw, "{p},{m},{r},{i},{x:.4}").unwrap();
        }
        let (mean, med, sd, lo, hi) = stats(v);
        writeln!(summary, "{p},{m},{r},{mean:.4},{med:.4},{sd:.4},{lo:.4},{hi:.4},{}", v.len()).unwrap();
        if r == "maintainers" {
            let per: Vec<f64> = v.iter().map(|x| x / d).collect();
            let (mean, med, sd, lo, hi) = stats(&per);
            writeln!(summary, "{p},{m},maintainer-each,{mean:.4},{med:.4},{sd:.4},{lo:.4},{hi:.4},{}", v.len()).unwrap();
        }
    }
    fs::write("results/raw.csv", raw).unwrap();
    fs::write("results/summary.csv", &summary).unwrap();
    print!("{summary}");
    eprintln!("wrote results/raw.csv and results/summary.csv");
}

// -------------------------------------------------------------------------------------- demo

fn demo() {
    for tern in [false, true] {
        let mode = if tern { "Tern (PEReDi + BBS#)" } else { "PEReDi baseline" };
        println!("=== {mode} ===");
        let mut w = World::new(tern);
        let mut bank = w.register("BANK-X");
        let mut alice = w.register("alice");
        println!("registered BANK-X and alice ({} maintainers signed each account)", w.maintainers.len());
        w.issue(&mut bank, 10_000);
        println!("central bank issued 10000 to BANK-X; BANK-X balance = {}", bank.balance());
        if tern {
            let id = w.kyc(&alice, "BANK-X");
            println!("BANK-X verified alice's credential (banking id {id:#x}) via BBS#, SE-bound");
        }
        w.pay(&mut bank, &mut alice, 2_500);
        println!("BANK-X paid alice 2500; balances BANK-X = {}, alice = {}", bank.balance(), alice.balance());
        let m1 = &w.maintainers[0].ledger;
        println!("M1 ledger: {} users, {} transactions, {} spent tags\n", m1.user_records.len(), m1.transactions.len(), m1.tags.len());
    }
    let t = timing::take();
    println!(
        "Secure Enclave: keygen {:.1} ms total, signing {:.1} ms total",
        t.get("se-keygen").unwrap_or(&0.0),
        t.get("se-sign").unwrap_or(&0.0)
    );
}

#[cfg(test)]
mod tests {
    //! All parties share global mailboxes, so tests are serialized with a lock.
    use super::*;
    use ff::PrimeField;
    use std::sync::Mutex;

    static LOCK: Mutex<()> = Mutex::new(());

    fn lock() -> std::sync::MutexGuard<'static, ()> {
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn end_to_end_both_modes() {
        let _g = lock();
        for tern in [false, true] {
            let mut w = World::new(tern);
            let mut bank = w.register("bank");
            let mut alice = w.register("alice");
            w.issue(&mut bank, 500);
            w.pay(&mut bank, &mut alice, 200);
            w.pay(&mut alice, &mut bank, 50);
            assert_eq!((bank.balance(), alice.balance()), (350, 150));
            if tern {
                assert_eq!(w.kyc(&alice, "bank"), alice.acc.id.unwrap());
            }
        }
    }

    #[test]
    fn second_account_for_same_identity_is_rejected() {
        let _g = lock();
        let mut w = World::new(true);
        let alice = w.register("alice");
        let id = alice.acc.id.unwrap();
        // A genuine credential (fresh SE key) that carries the same banking id.
        let wallet = w.citizen_with_id("alice-again", id);
        assert!(w.register_with("alice-again", wallet).is_none());
        assert!(w.maintainers.iter().all(|m| m.ledger.user_records.len() == 1));
    }

    #[test]
    fn double_spending_an_old_account_state_is_rejected() {
        let _g = lock();
        let mut w = World::new(false);
        let mut bank = w.register("bank");
        let mut alice = w.register("alice");
        w.issue(&mut bank, 100);
        let (old_acc, old_sig) = (bank.acc.clone(), bank.sig);
        w.pay(&mut bank, &mut alice, 100);
        // Roll the bank back to its pre-payment account and try to spend the same 100 again.
        bank.acc = old_acc;
        bank.sig = old_sig;
        let sys = &w.sys;
        let rho = peredi::payment_start(&bank, &alice.name, 100);
        peredi::payment_accept(&alice);
        peredi::sender_payment(sys, &mut bank, rho, 100);
        peredi::receiver_payment(sys, &mut alice);
        for m in w.maintainers.iter_mut() {
            peredi::maintainer_payment(sys, m);
        }
        assert!(!peredi::user_tx_finish(sys, &mut bank));
        assert!(!peredi::user_tx_finish(sys, &mut alice));
        assert_eq!(alice.balance(), 100);
    }

    #[test]
    fn presentation_is_bound_to_its_nonce_and_the_issuer_key() {
        let _g = lock();
        let mut w = World::new(true);
        let wallet = w.citizen("alice").unwrap();
        let pp = &w.sys.bbs;
        let gov = w.gov.as_ref().unwrap();
        let vp = bbs::show(pp, &wallet.se, &wallet.cred, &[bbs::BANKING_ID], wallet.identity.banking_id, b"nonce-1");
        assert!(bbs::verify_local(pp, &vp, b"nonce-1"));
        assert!(bbs::verify_local(pp, &vp, b"nonce-2") == false, "replayed to another verifier");
        assert!(bbs::issuer_check(pp, &gov.key, &vp.a_bar, &vp.b_bar).is_some());

        // Lying about the disclosed banking id breaks pi_validity.
        let mut lie = vp.clone();
        lie.banking_id += 1;
        lie.disclosed = vec![(bbs::BANKING_ID, p256::Scalar::from_u128(lie.banking_id))];
        assert!(!bbs::verify_local(pp, &lie, b"nonce-1"));

        // A self-made MAC passes the user-side proofs but the issuer refuses to vouch for it.
        let mut forged = wallet.cred.clone();
        forged.a = forged.a * p256::Scalar::from_u128(7);
        let vp = bbs::show(pp, &wallet.se, &forged, &[bbs::BANKING_ID], wallet.identity.banking_id, b"n");
        assert!(bbs::issuer_check(pp, &gov.key, &vp.a_bar, &vp.b_bar).is_none());
    }

    #[test]
    fn range_proof_rejects_wrong_commitment() {
        use bls12_381::{G1Projective, Scalar as Fr};
        let (g, h) = (G1Projective::generator(), tbs::hash_to_g1(b"h"));
        let gamma: Fr = rng::rand();
        let c = g * gamma + h * Fr::from(1234u64);
        let p = range::prove(&g, &h, &c, 1234, gamma, 16, b"m");
        assert!(range::verify(&g, &h, &c, 16, &p, b"m"));
        assert!(!range::verify(&g, &h, &(c + h), 16, &p, b"m"));
        assert!(!range::verify(&g, &h, &c, 16, &p, b"other"));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("bench") => bench(args.get(2).and_then(|s| s.parse().ok()).unwrap_or(30)),
        Some("demo") | None => demo(),
        Some(other) => eprintln!("unknown command {other}; use `bench [iters]` or `demo`"),
    }
}
