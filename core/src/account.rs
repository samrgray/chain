//! Account keys and device certificates.
//!
//! Each person has one Ed25519 *account key*. It lives on each of their devices
//! (moved by device linking) and inside their recovery backup. The account key
//! signs a [`DeviceCertificate`] binding a device’s MLS signature key to the
//! account. The certificate travels inside the device’s MLS credential, so any
//! member can check that a newly added device really belongs to that person.
//!
//! Clients pin each contact’s account key on first contact (trust on first
//! use) and show its fingerprint as a safety number for in-person comparison.
//! A changed account key means the person reset their account, and the app
//! must say so loudly.

use std::sync::Arc;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{invalid, ChainError, Result};

const CERT_DOMAIN: &[u8] = b"chain-device-certificate-v1";

/// A person’s long-lived identity key. Never leaves the device except inside
/// an encrypted link transfer or recovery backup.
#[derive(uniffi::Object)]
pub struct AccountKey {
    signing: SigningKey,
}

#[uniffi::export]
impl AccountKey {
    /// Creates a new random account key. Called once, at sign-up.
    #[uniffi::constructor]
    pub fn generate() -> Arc<Self> {
        Arc::new(Self {
            signing: SigningKey::generate(&mut OsRng),
        })
    }

    /// Restores an account key from its 32 secret bytes (from the keychain,
    /// a device link, or a recovery backup).
    #[uniffi::constructor]
    pub fn from_secret_bytes(bytes: Vec<u8>) -> Result<Arc<Self>> {
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| invalid("account key must be 32 bytes"))?;
        Ok(Arc::new(Self {
            signing: SigningKey::from_bytes(&arr),
        }))
    }

    /// The 32 secret bytes, for storing in the platform keychain only.
    pub fn secret_bytes(&self) -> Vec<u8> {
        self.signing.to_bytes().to_vec()
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.signing.verifying_key().to_bytes().to_vec()
    }

    /// Proves to the relay that the caller holds this account key, so it may
    /// register `device_id`. `nonce` is a one-time challenge from the relay.
    /// Certificates alone can’t serve as proof: they are public inside key
    /// packages and could be replayed.
    pub fn sign_device_registration(
        &self,
        user_id: String,
        device_id: String,
        nonce: Vec<u8>,
    ) -> Vec<u8> {
        self.signing
            .sign(&registration_message(&user_id, &device_id, &nonce))
            .to_bytes()
            .to_vec()
    }

    /// Signs a certificate for one of this person’s devices.
    pub fn certify_device(
        &self,
        user_id: String,
        device_id: String,
        device_signature_key: Vec<u8>,
        issued_at: u64,
    ) -> DeviceCertificate {
        let account_public_key = self.public_key();
        let msg = cert_message(
            &user_id,
            &device_id,
            &device_signature_key,
            &account_public_key,
            issued_at,
        );
        let signature = self.signing.sign(&msg).to_bytes().to_vec();
        DeviceCertificate {
            user_id,
            device_id,
            device_signature_key,
            account_public_key,
            issued_at,
            signature,
        }
    }
}

impl AccountKey {
    pub(crate) fn zeroizing_secret(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing.to_bytes())
    }
}

/// Binds one device’s MLS signature key to a person’s account key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, uniffi::Record)]
pub struct DeviceCertificate {
    pub user_id: String,
    pub device_id: String,
    /// The device’s MLS leaf signature public key.
    pub device_signature_key: Vec<u8>,
    pub account_public_key: Vec<u8>,
    /// Unix seconds.
    pub issued_at: u64,
    pub signature: Vec<u8>,
}

impl DeviceCertificate {
    /// Checks the signature. Does not check that the account key is the one
    /// the app has pinned for `user_id`; callers do that with
    /// [`account_fingerprint`].
    pub fn verify(&self) -> Result<()> {
        let vk_bytes: [u8; 32] = self
            .account_public_key
            .as_slice()
            .try_into()
            .map_err(|_| ChainError::UntrustedDevice("bad account key length".into()))?;
        let vk = VerifyingKey::from_bytes(&vk_bytes)
            .map_err(|e| ChainError::UntrustedDevice(e.to_string()))?;
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| ChainError::UntrustedDevice("bad signature length".into()))?;
        let msg = cert_message(
            &self.user_id,
            &self.device_id,
            &self.device_signature_key,
            &self.account_public_key,
            self.issued_at,
        );
        vk.verify(&msg, &Signature::from_bytes(&sig_bytes))
            .map_err(|_| ChainError::UntrustedDevice("certificate signature invalid".into()))
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("certificate serializes")
    }

    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice(bytes)
            .map_err(|e| ChainError::UntrustedDevice(format!("unreadable certificate: {e}")))
    }
}

/// Verifies a certificate’s signature. Exposed so apps can check certificates
/// they receive from the relay’s device directory before trusting them.
#[uniffi::export]
pub fn verify_device_certificate(cert: DeviceCertificate) -> Result<()> {
    cert.verify()
}

/// A 60-digit safety number for an account key, shown as 12 groups of five
/// digits. Two people compare these in person to confirm no one is in the
/// middle.
#[uniffi::export]
pub fn account_fingerprint(account_public_key: Vec<u8>) -> Result<String> {
    if account_public_key.len() != 32 {
        return Err(invalid("account key must be 32 bytes"));
    }
    // Iterate the hash to make finding a colliding key expensive.
    let mut digest = Sha256::digest([b"chain-fingerprint-v1".as_slice(), &account_public_key].concat());
    for _ in 0..5199 {
        digest = Sha256::digest([digest.as_slice(), &account_public_key].concat());
    }
    let mut groups = Vec::with_capacity(12);
    // 12 groups from 30 bytes: 5 digits from each 2.5 bytes; use 40-bit chunks
    // over the first 30 bytes (6 chunks), split into two 5-digit groups each.
    for chunk in digest[..30].chunks(5) {
        let mut v: u64 = 0;
        for b in chunk {
            v = (v << 8) | u64::from(*b);
        }
        let v = v % 10_000_000_000;
        groups.push(format!("{:05}", v / 100_000));
        groups.push(format!("{:05}", v % 100_000));
    }
    Ok(groups.join(" "))
}

/// Byte layout shared with the relay (relay/src/crypto.ts):
/// "chain-device-registration-v1" || u32 len || user_id || u32 len || device_id || nonce
pub(crate) fn registration_message(user_id: &str, device_id: &str, nonce: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(128);
    m.extend_from_slice(b"chain-device-registration-v1");
    for field in [user_id.as_bytes(), device_id.as_bytes()] {
        m.extend_from_slice(&(field.len() as u32).to_be_bytes());
        m.extend_from_slice(field);
    }
    m.extend_from_slice(nonce);
    m
}

fn cert_message(
    user_id: &str,
    device_id: &str,
    device_key: &[u8],
    account_key: &[u8],
    issued_at: u64,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(256);
    m.extend_from_slice(CERT_DOMAIN);
    for field in [user_id.as_bytes(), device_id.as_bytes(), device_key, account_key] {
        m.extend_from_slice(&(field.len() as u32).to_be_bytes());
        m.extend_from_slice(field);
    }
    m.extend_from_slice(&issued_at.to_be_bytes());
    m
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_roundtrip_and_tamper() {
        let acct = AccountKey::generate();
        let cert = acct.certify_device("u1".into(), "d1".into(), vec![7; 32], 1_700_000_000);
        cert.verify().unwrap();

        let mut forged = cert.clone();
        forged.device_signature_key = vec![8; 32];
        assert!(forged.verify().is_err());

        let other = AccountKey::generate();
        let mut swapped = cert.clone();
        swapped.account_public_key = other.public_key();
        assert!(swapped.verify().is_err());
    }

    #[test]
    fn fingerprint_shape() {
        let acct = AccountKey::generate();
        let fp = account_fingerprint(acct.public_key()).unwrap();
        assert_eq!(fp.split(' ').count(), 12);
        assert!(fp.split(' ').all(|g| g.len() == 5 && g.chars().all(|c| c.is_ascii_digit())));
        assert_eq!(fp, account_fingerprint(acct.public_key()).unwrap());
    }
}
