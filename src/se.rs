//! Apple Secure Enclave (the "WSCD" of BBS#) via the Security framework.
//!
//! The enclave only exposes P-256 key generation and ECDSA signing; the private key never
//! leaves the hardware. BBS# (Sec. 5.3, Fig. 1) needs exactly two operations from it:
//!   * key generation: pk = g^sk on P-256 (UserKeygen)
//!   * a *raw* ECDSA signature on a 32-byte value M chosen by the wallet
//!     (kSecKeyAlgorithmECDSASignatureDigestX962SHA256 signs the given digest as-is).

use p256::ProjectivePoint;
use security_framework::key::{Algorithm, GenerateKeyOptions, KeyType, SecKey, Token};

use crate::timing::timed;

pub struct SecureEnclaveKey {
    key: SecKey,
    pub public: ProjectivePoint,
}

impl SecureEnclaveKey {
    /// Generate a fresh, non-persistent P-256 key inside the Secure Enclave.
    pub fn generate() -> Self {
        let mut opts = GenerateKeyOptions::default();
        opts.set_key_type(KeyType::ec_sec_prime_random())
            .set_size_in_bits(256)
            .set_token(Token::SecureEnclave);
        let key = SecKey::new(&opts).expect("Secure Enclave key generation failed (is this an Apple Silicon / T2 Mac?)");
        let pub_bytes = key
            .public_key()
            .and_then(|p| p.external_representation())
            .expect("export SE public key")
            .to_vec(); // 0x04 || X || Y
        let public = p256::PublicKey::from_sec1_bytes(&pub_bytes)
            .expect("valid P-256 point")
            .to_projective();
        SecureEnclaveKey { key, public }
    }

    /// Raw ECDSA on a caller-supplied 32-byte value (no hashing inside the enclave).
    /// Returns (x, rho) as P-256 scalars.
    pub fn sign_raw(&self, m: &[u8; 32]) -> (p256::Scalar, p256::Scalar) {
        let der = timed("se-sign", || {
            self.key
                .create_signature(Algorithm::ECDSASignatureDigestX962SHA256, m)
                .expect("Secure Enclave signing failed")
        });
        let sig = p256::ecdsa::Signature::from_der(&der).expect("DER signature");
        let (r, s) = sig.split_scalars();
        (*r, *s)
    }

    /// Standard ECDSA-SHA256 over a message (used as the proof of possession pi_U in Obtain).
    pub fn sign_message(&self, msg: &[u8]) -> Vec<u8> {
        timed("se-sign", || {
            self.key
                .create_signature(Algorithm::ECDSASignatureMessageX962SHA256, msg)
                .expect("Secure Enclave signing failed")
        })
    }
}
