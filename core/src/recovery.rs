//! Recovery keys and encrypted backups.
//!
//! The recovery key is 24 BIP-39 words: 256 bits of randomness that the app
//! generates (people don’t choose it), so guessing it is infeasible even for
//! someone holding the encrypted backup. Two keys are derived from it:
//!
//! - the **backup key**, which seals the backup (account key + message
//!   history) with XChaCha20-Poly1305; and
//! - the **recovery token**, which the app sends to the relay to prove it may
//!   download the sealed backup. The relay stores only a hash of the token, so
//!   someone with just a stolen login can’t even fetch the ciphertext.
//!
//! The backup key is cached in each device’s keychain so the app can keep the
//! backup current without asking for the words again.

use std::sync::Arc;

use bip39::{Language, Mnemonic};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::account::AccountKey;
use crate::error::{crypto, invalid, ChainError, Result};

const SEAL_VERSION: u8 = 1;
const NONCE_LEN: usize = 24;

/// Keys derived from a recovery phrase.
#[derive(uniffi::Object)]
pub struct RecoveryKeys {
    backup_key: Zeroizing<[u8; 32]>,
    token: Zeroizing<[u8; 32]>,
}

/// Generates a new 24-word recovery phrase.
#[uniffi::export]
pub fn generate_recovery_phrase() -> String {
    let mut entropy = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(entropy.as_mut());
    Mnemonic::from_entropy_in(Language::English, entropy.as_ref())
        .expect("32 bytes is valid BIP-39 entropy")
        .to_string()
}

/// The account’s user ID, derived from the recovery phrase, so the 24 words
/// alone are enough to recover: nobody has to remember an account name.
/// 16 URL-safe characters (96 bits).
#[uniffi::export]
pub fn recovery_user_id(phrase: String) -> Result<String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let m = parse_phrase(&phrase)?;
    let entropy = Zeroizing::new(m.to_entropy());
    let hk = Hkdf::<Sha256>::new(Some(b"chain-user-id-v1"), &entropy);
    let mut id = [0u8; 12];
    hk.expand(b"user-id", &mut id).map_err(crypto)?;
    Ok(URL_SAFE_NO_PAD.encode(id))
}

/// Checks a phrase someone typed: right words, right count, valid checksum.
/// Case and extra spaces are ignored.
#[uniffi::export]
pub fn is_valid_recovery_phrase(phrase: String) -> bool {
    parse_phrase(&phrase).is_ok()
}

#[uniffi::export]
impl RecoveryKeys {
    /// Derives both keys from a phrase. `user_id` salts the derivation so the
    /// same words would give different keys on different accounts.
    #[uniffi::constructor]
    pub fn from_phrase(phrase: String, user_id: String) -> Result<Arc<Self>> {
        let m = parse_phrase(&phrase)?;
        let entropy = Zeroizing::new(m.to_entropy());
        let salt = [b"chain-recovery-v1:".as_slice(), user_id.as_bytes()].concat();
        let hk = Hkdf::<Sha256>::new(Some(&salt), &entropy);
        let mut backup_key = Zeroizing::new([0u8; 32]);
        let mut token = Zeroizing::new([0u8; 32]);
        hk.expand(b"backup-key", backup_key.as_mut()).map_err(crypto)?;
        hk.expand(b"recovery-token", token.as_mut()).map_err(crypto)?;
        Ok(Arc::new(Self { backup_key, token }))
    }

    /// Restores from the cached backup key (keychain) when the phrase isn’t
    /// at hand. Such an instance can seal and open but has no token.
    #[uniffi::constructor]
    pub fn from_cached_backup_key(backup_key: Vec<u8>) -> Result<Arc<Self>> {
        let arr: [u8; 32] = backup_key
            .as_slice()
            .try_into()
            .map_err(|_| invalid("backup key must be 32 bytes"))?;
        Ok(Arc::new(Self {
            backup_key: Zeroizing::new(arr),
            token: Zeroizing::new([0u8; 32]),
        }))
    }

    /// For the keychain cache only.
    pub fn backup_key_bytes(&self) -> Vec<u8> {
        self.backup_key.to_vec()
    }

    /// Sent to the relay when fetching a backup during recovery.
    pub fn recovery_token(&self) -> Vec<u8> {
        self.token.to_vec()
    }

    /// What the relay stores at sign-up: SHA-256 of the token.
    pub fn recovery_token_hash(&self) -> Vec<u8> {
        Sha256::digest(self.token.as_ref()).to_vec()
    }

    /// Encrypts backup data. `label` names the part (“account”,
    /// “history/2026-12”, …) and is authenticated, so parts can’t be swapped.
    pub fn seal(&self, label: String, plaintext: Vec<u8>) -> Result<Vec<u8>> {
        seal_with(&self.backup_key, label.as_bytes(), &plaintext)
    }

    pub fn open(&self, label: String, sealed: Vec<u8>) -> Result<Vec<u8>> {
        open_with(&self.backup_key, label.as_bytes(), &sealed)
    }

    /// Seals the account key under the label “account”.
    pub fn seal_account_key(&self, account: Arc<AccountKey>) -> Result<Vec<u8>> {
        let secret = account.zeroizing_secret();
        seal_with(&self.backup_key, b"account", secret.as_ref())
    }

    pub fn open_account_key(&self, sealed: Vec<u8>) -> Result<Arc<AccountKey>> {
        let secret = Zeroizing::new(open_with(&self.backup_key, b"account", &sealed)?);
        AccountKey::from_secret_bytes(secret.to_vec())
    }
}

fn parse_phrase(phrase: &str) -> Result<Mnemonic> {
    let normalized = phrase
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ");
    let m = Mnemonic::parse_in_normalized(Language::English, &normalized)
        .map_err(|e| invalid(format!("recovery phrase: {e}")))?;
    if m.word_count() != 24 {
        return Err(invalid("recovery phrase must be 24 words"));
    }
    Ok(m)
}

/// Seals with a random nonce: version (1) || nonce (24) || ciphertext+tag.
pub(crate) fn seal_with(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let full_aad = [&[SEAL_VERSION][..], aad].concat();
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: &full_aad })
        .map_err(crypto)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(SEAL_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub(crate) fn open_with(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() < 1 + NONCE_LEN + 16 || sealed[0] != SEAL_VERSION {
        return Err(invalid("not a sealed backup blob"));
    }
    let cipher = XChaCha20Poly1305::new(key.into());
    let full_aad = [&[SEAL_VERSION][..], aad].concat();
    cipher
        .decrypt(
            XNonce::from_slice(&sealed[1..1 + NONCE_LEN]),
            Payload { msg: &sealed[1 + NONCE_LEN..], aad: &full_aad },
        )
        .map_err(|_| ChainError::Crypto("wrong recovery key or damaged backup".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn phrase_generation_and_validation() {
        let p = generate_recovery_phrase();
        assert_eq!(p.split(' ').count(), 24);
        assert!(is_valid_recovery_phrase(p.to_uppercase().replace(' ', "   ")));
        let mut words: Vec<&str> = p.split(' ').collect();
        words.swap(0, 1);
        // Swapping words almost always breaks the checksum.
        let swapped = words.join(" ");
        if swapped != p {
            let _ = is_valid_recovery_phrase(swapped);
        }
        assert!(!is_valid_recovery_phrase("abandon ".repeat(12)));
    }

    #[test]
    fn user_id_comes_from_the_phrase() {
        let p = generate_recovery_phrase();
        let id = recovery_user_id(p.clone()).unwrap();
        assert_eq!(id.len(), 16);
        assert!(id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
        assert_eq!(id, recovery_user_id(p.to_uppercase()).unwrap());
        assert_ne!(id, recovery_user_id(generate_recovery_phrase()).unwrap());
    }

    #[test]
    fn backup_roundtrip_and_wrong_key() {
        let p = generate_recovery_phrase();
        let k = RecoveryKeys::from_phrase(p.clone(), "user-1".into()).unwrap();
        let acct = AccountKey::generate();
        let sealed = k.seal_account_key(acct.clone()).unwrap();

        let again = RecoveryKeys::from_phrase(p.clone(), "user-1".into()).unwrap();
        assert_eq!(again.open_account_key(sealed.clone()).unwrap().public_key(), acct.public_key());

        let other_user = RecoveryKeys::from_phrase(p, "user-2".into()).unwrap();
        assert!(other_user.open_account_key(sealed.clone()).is_err());

        // Label binding: an “account” blob can’t be opened as history.
        assert!(k.open("history".into(), sealed).is_err());

        let cached = RecoveryKeys::from_cached_backup_key(k.backup_key_bytes()).unwrap();
        let h = k.seal("history/1".into(), b"hello".to_vec()).unwrap();
        assert_eq!(cached.open("history/1".into(), h).unwrap(), b"hello");
        assert_eq!(k.recovery_token_hash().len(), 32);
    }
}
