//! MLS conversations.
//!
//! A [`ChainDevice`] is one device’s MLS state: its signature key, its device
//! certificate, and every conversation (MLS group) it belongs to. Each
//! conversation is one group whose leaves are all devices of all members.
//!
//! Ordering: the relay (one Durable Object per conversation) accepts at most
//! one commit per epoch. A client that creates a commit sends it with the
//! epoch it was made in, then calls [`ChainDevice::confirm_commit`] if the
//! relay accepted it or [`ChainDevice::discard_commit`] if another commit won,
//! processes the winner, and retries.
//!
//! Trust: every leaf credential carries a [`DeviceCertificate`]. This module
//! rejects any key package, welcome, or commit whose devices lack a valid
//! certificate matching their MLS signature key. Checking that the account
//! key is the one pinned for that person is the app’s job (it holds the pins).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};

use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_memory_storage::MemoryStorage;
use openmls_rust_crypto::RustCrypto;
use openmls_traits::types::SignatureScheme;
use openmls_traits::OpenMlsProvider;

use crate::account::{AccountKey, DeviceCertificate};
use crate::error::{invalid, storage, ChainError, Result};

const CIPHERSUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;
const STATE_MAGIC: &[u8; 5] = b"CHST1";

fn mls_err<E: std::fmt::Debug>(e: E) -> ChainError {
    ChainError::Crypto(format!("{e:?}"))
}

#[derive(Default)]
struct Provider {
    crypto: RustCrypto,
    storage: MemoryStorage,
}

impl OpenMlsProvider for Provider {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

struct Inner {
    provider: Provider,
    signer: SignatureKeyPair,
    cert: DeviceCertificate,
}

impl Inner {
    fn credential(&self) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(self.cert.to_bytes()).into(),
            signature_key: self.signer.to_public_vec().into(),
        }
    }

    fn load_group(&self, conversation_id: &str) -> Result<MlsGroup> {
        MlsGroup::load(self.provider.storage(), &group_id(conversation_id))
            .map_err(storage)?
            .ok_or_else(|| ChainError::NotFound(format!("conversation {conversation_id}")))
    }
}

/// Result of creating a commit: send `commit` to the conversation, and
/// `welcome` (if any) to the devices being added.
#[derive(uniffi::Record)]
pub struct CommitBundle {
    pub commit: Vec<u8>,
    pub welcome: Option<Vec<u8>>,
    /// The epoch the commit was made in. The relay accepts it only if this is
    /// still the conversation’s current epoch.
    pub epoch: u64,
}

#[derive(uniffi::Record)]
pub struct JoinedConversation {
    pub conversation_id: String,
    pub members: Vec<DeviceCertificate>,
    pub epoch: u64,
}

#[derive(uniffi::Enum)]
pub enum ProcessedEvent {
    /// A decrypted message. `plaintext` is the app’s own payload format.
    Application {
        conversation_id: String,
        sender: DeviceCertificate,
        plaintext: Vec<u8>,
    },
    /// Devices joined or left. The app checks `added` against its pinned
    /// account keys and shows “Sam added a new device” style notices.
    MembershipChanged {
        conversation_id: String,
        committer: DeviceCertificate,
        added: Vec<DeviceCertificate>,
        removed: Vec<DeviceCertificate>,
        epoch: u64,
    },
    /// Valid but nothing for the app to do (for example, a bare proposal).
    Ignored { conversation_id: String },
}

/// One device’s encryption state. Methods are safe to call from any thread;
/// calls are serialized internally. After any call that changes state, the app
/// saves [`ChainDevice::export_state`] (encrypted at rest by the platform).
#[derive(uniffi::Object)]
pub struct ChainDevice {
    inner: Mutex<Inner>,
}

#[uniffi::export]
impl ChainDevice {
    /// Creates a brand-new device: a fresh MLS signature key, certified by the
    /// person’s account key. `now` is Unix seconds.
    #[uniffi::constructor]
    pub fn create(
        account: Arc<AccountKey>,
        user_id: String,
        device_id: String,
        now: u64,
    ) -> Result<Arc<Self>> {
        let provider = Provider::default();
        let signer = SignatureKeyPair::new(SignatureScheme::ED25519).map_err(mls_err)?;
        signer.store(provider.storage()).map_err(storage)?;
        let cert = account.certify_device(user_id, device_id, signer.to_public_vec(), now);
        Ok(Arc::new(Self {
            inner: Mutex::new(Inner { provider, signer, cert }),
        }))
    }

    /// Restores a device from [`ChainDevice::export_state`].
    #[uniffi::constructor]
    pub fn restore(state: Vec<u8>) -> Result<Arc<Self>> {
        let mut r = Reader::new(&state);
        if r.take(STATE_MAGIC.len())? != STATE_MAGIC {
            return Err(invalid("not a Chain device state"));
        }
        let cert: DeviceCertificate =
            serde_json::from_slice(r.take_prefixed()?).map_err(invalid)?;
        let pubkey = r.take_prefixed()?.to_vec();
        let count = r.u64()? as usize;
        let mut map = HashMap::with_capacity(count);
        for _ in 0..count {
            let k = r.take_prefixed()?.to_vec();
            let v = r.take_prefixed()?.to_vec();
            map.insert(k, v);
        }
        let provider = Provider {
            crypto: RustCrypto::default(),
            storage: MemoryStorage { values: RwLock::new(map) },
        };
        let signer = SignatureKeyPair::read(provider.storage(), &pubkey, SignatureScheme::ED25519)
            .ok_or_else(|| storage("signature key missing from state"))?;
        Ok(Arc::new(Self {
            inner: Mutex::new(Inner { provider, signer, cert }),
        }))
    }

    /// Serializes all state. Contains private keys: store it only in
    /// encrypted, device-only storage.
    pub fn export_state(&self) -> Vec<u8> {
        let inner = self.lock();
        let values = inner.provider.storage.values.read().expect("storage lock");
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(STATE_MAGIC);
        put_prefixed(&mut out, &inner.cert.to_bytes());
        put_prefixed(&mut out, &inner.signer.to_public_vec());
        out.extend_from_slice(&(values.len() as u64).to_be_bytes());
        // Sorted for deterministic output.
        let mut entries: Vec<_> = values.iter().collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        for (k, v) in entries {
            put_prefixed(&mut out, k);
            put_prefixed(&mut out, v);
        }
        out
    }

    pub fn certificate(&self) -> DeviceCertificate {
        self.lock().cert.clone()
    }

    /// One-time key packages to upload to the relay. Others use these to add
    /// this device to conversations.
    pub fn generate_key_packages(&self, count: u32) -> Result<Vec<Vec<u8>>> {
        let inner = self.lock();
        let cred = inner.credential();
        (0..count)
            .map(|_| {
                let bundle = KeyPackage::builder()
                    .build(CIPHERSUITE, &inner.provider, &inner.signer, cred.clone())
                    .map_err(mls_err)?;
                bundle.key_package().tls_serialize_detached().map_err(mls_err)
            })
            .collect()
    }

    /// Starts a conversation containing only this device. Add the other
    /// devices with [`ChainDevice::add_devices`].
    pub fn create_conversation(&self, conversation_id: String) -> Result<()> {
        let inner = self.lock();
        MlsGroup::new_with_group_id(
            &inner.provider,
            &inner.signer,
            &create_config(),
            group_id(&conversation_id),
            inner.credential(),
        )
        .map_err(mls_err)?;
        Ok(())
    }

    /// Adds devices from their key packages. Every key package must carry a
    /// valid certificate; check the certificates’ account keys against your
    /// pins with [`inspect_key_package`] first.
    pub fn add_devices(
        &self,
        conversation_id: String,
        key_packages: Vec<Vec<u8>>,
    ) -> Result<CommitBundle> {
        if key_packages.is_empty() {
            return Err(invalid("no key packages"));
        }
        let inner = self.lock();
        let kps = key_packages
            .iter()
            .map(|b| validate_key_package(&inner.provider.crypto, b).map(|(kp, _)| kp))
            .collect::<Result<Vec<_>>>()?;
        let mut group = inner.load_group(&conversation_id)?;
        let epoch = group.epoch().as_u64();
        let (commit, welcome, _info) = group
            .add_members(&inner.provider, &inner.signer, &kps)
            .map_err(mls_err)?;
        Ok(CommitBundle {
            commit: commit.to_bytes().map_err(mls_err)?,
            welcome: Some(welcome.to_bytes().map_err(mls_err)?),
            epoch,
        })
    }

    /// Removes the named devices (by device ID). Removing all of a person’s
    /// devices removes the person.
    pub fn remove_devices(
        &self,
        conversation_id: String,
        device_ids: Vec<String>,
    ) -> Result<CommitBundle> {
        let inner = self.lock();
        let mut group = inner.load_group(&conversation_id)?;
        let leaves: Vec<LeafNodeIndex> = group
            .members()
            .filter_map(|m| {
                let cert = cert_of(&m.credential).ok()?;
                device_ids.contains(&cert.device_id).then_some(m.index)
            })
            .collect();
        if leaves.is_empty() {
            return Err(ChainError::NotFound("none of those devices are members".into()));
        }
        let epoch = group.epoch().as_u64();
        let (commit, welcome, _info) = group
            .remove_members(&inner.provider, &inner.signer, &leaves)
            .map_err(mls_err)?;
        Ok(CommitBundle {
            commit: commit.to_bytes().map_err(mls_err)?,
            welcome: welcome.map(|w| w.to_bytes()).transpose().map_err(mls_err)?,
            epoch,
        })
    }

    /// The relay accepted our commit: apply it.
    pub fn confirm_commit(&self, conversation_id: String) -> Result<u64> {
        let inner = self.lock();
        let mut group = inner.load_group(&conversation_id)?;
        group.merge_pending_commit(&inner.provider).map_err(mls_err)?;
        Ok(group.epoch().as_u64())
    }

    /// Another commit won the race: drop ours.
    pub fn discard_commit(&self, conversation_id: String) -> Result<()> {
        let inner = self.lock();
        let mut group = inner.load_group(&conversation_id)?;
        group.clear_pending_commit(inner.provider.storage()).map_err(storage)?;
        Ok(())
    }

    /// Joins a conversation from a welcome. Fails if any member lacks a valid
    /// device certificate.
    pub fn join_from_welcome(&self, welcome: Vec<u8>) -> Result<JoinedConversation> {
        let inner = self.lock();
        let msg = MlsMessageIn::tls_deserialize_exact(&welcome).map_err(invalid)?;
        let welcome = match msg.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => return Err(invalid("not a welcome")),
        };
        let staged = StagedWelcome::new_from_welcome(&inner.provider, &join_config(), welcome, None)
            .map_err(mls_err)?;
        let members = staged
            .members()
            .map(|m| verify_leaf(&m.credential, &m.signature_key))
            .collect::<Result<Vec<_>>>()?;
        let group = staged.into_group(&inner.provider).map_err(mls_err)?;
        Ok(JoinedConversation {
            conversation_id: conversation_id_of(group.group_id())?,
            members,
            epoch: group.epoch().as_u64(),
        })
    }

    /// Encrypts an application payload for everyone in the conversation.
    pub fn encrypt(&self, conversation_id: String, plaintext: Vec<u8>) -> Result<Vec<u8>> {
        let inner = self.lock();
        let mut group = inner.load_group(&conversation_id)?;
        let out = group
            .create_message(&inner.provider, &inner.signer, &plaintext)
            .map_err(mls_err)?;
        out.to_bytes().map_err(mls_err)
    }

    /// Decrypts and applies an incoming message or commit. The relay never
    /// echoes a device’s own messages back to it.
    pub fn process(&self, message: Vec<u8>) -> Result<ProcessedEvent> {
        let inner = self.lock();
        let msg = MlsMessageIn::tls_deserialize_exact(&message).map_err(invalid)?;
        let protocol = msg.try_into_protocol_message().map_err(mls_err)?;
        let conversation_id = conversation_id_of(protocol.group_id())?;
        let mut group = inner.load_group(&conversation_id)?;

        let processed = group
            .process_message(&inner.provider, protocol)
            .map_err(mls_err)?;
        let sender = match processed.sender() {
            Sender::Member(leaf) => {
                let m = group
                    .members()
                    .find(|m| m.index == *leaf)
                    .ok_or_else(|| ChainError::UntrustedDevice("sender not in group".into()))?;
                verify_leaf(&m.credential, &m.signature_key)?
            }
            _ => return Err(ChainError::UntrustedDevice("message not from a member".into())),
        };

        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(app) => Ok(ProcessedEvent::Application {
                conversation_id,
                sender,
                plaintext: app.into_bytes(),
            }),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                let added = staged
                    .add_proposals()
                    .map(|q| {
                        let leaf = q.add_proposal().key_package().leaf_node();
                        verify_leaf(leaf.credential(), leaf.signature_key().as_slice())
                    })
                    .collect::<Result<Vec<_>>>()?;
                let removed_leaves: Vec<LeafNodeIndex> = staged
                    .remove_proposals()
                    .map(|q| q.remove_proposal().removed())
                    .collect();
                let removed = group
                    .members()
                    .filter(|m| removed_leaves.contains(&m.index))
                    .filter_map(|m| cert_of(&m.credential).ok())
                    .collect();
                group
                    .merge_staged_commit(&inner.provider, *staged)
                    .map_err(mls_err)?;
                Ok(ProcessedEvent::MembershipChanged {
                    conversation_id,
                    committer: sender,
                    added,
                    removed,
                    epoch: group.epoch().as_u64(),
                })
            }
            _ => Ok(ProcessedEvent::Ignored { conversation_id }),
        }
    }

    pub fn members(&self, conversation_id: String) -> Result<Vec<DeviceCertificate>> {
        let inner = self.lock();
        let group = inner.load_group(&conversation_id)?;
        group
            .members()
            .map(|m| verify_leaf(&m.credential, &m.signature_key))
            .collect()
    }

    pub fn epoch(&self, conversation_id: String) -> Result<u64> {
        let inner = self.lock();
        Ok(inner.load_group(&conversation_id)?.epoch().as_u64())
    }

    pub fn conversation_ids(&self) -> Vec<String> {
        // Group IDs are stored under OpenMLS keys we don’t parse; the app keeps
        // its own list. Exposed for diagnostics only.
        Vec::new()
    }
}

impl ChainDevice {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }
}

/// Reads the certificate inside a key package and checks it, so the app can
/// compare its account key with the pinned one before adding the device.
#[uniffi::export]
pub fn inspect_key_package(key_package: Vec<u8>) -> Result<DeviceCertificate> {
    validate_key_package(&RustCrypto::default(), &key_package).map(|(_, cert)| cert)
}

fn validate_key_package(crypto: &RustCrypto, bytes: &[u8]) -> Result<(KeyPackage, DeviceCertificate)> {
    let kp_in = KeyPackageIn::tls_deserialize_exact(bytes).map_err(invalid)?;
    let kp = kp_in
        .validate(crypto, ProtocolVersion::Mls10)
        .map_err(mls_err)?;
    if kp.ciphersuite() != CIPHERSUITE {
        return Err(invalid("unsupported ciphersuite"));
    }
    let leaf = kp.leaf_node();
    let cert = verify_leaf(leaf.credential(), leaf.signature_key().as_slice())?;
    Ok((kp, cert))
}

fn cert_of(credential: &Credential) -> Result<DeviceCertificate> {
    let basic = BasicCredential::try_from(credential.clone())
        .map_err(|_| ChainError::UntrustedDevice("not a basic credential".into()))?;
    DeviceCertificate::from_bytes(basic.identity())
}

fn verify_leaf(credential: &Credential, signature_key: &[u8]) -> Result<DeviceCertificate> {
    let cert = cert_of(credential)?;
    cert.verify()?;
    if cert.device_signature_key != signature_key {
        return Err(ChainError::UntrustedDevice(
            "certificate does not match the device’s MLS key".into(),
        ));
    }
    Ok(cert)
}

fn group_id(conversation_id: &str) -> GroupId {
    GroupId::from_slice(conversation_id.as_bytes())
}

fn conversation_id_of(id: &GroupId) -> Result<String> {
    String::from_utf8(id.as_slice().to_vec()).map_err(invalid)
}

fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(64)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(50, 5000))
        .max_past_epochs(5)
        .build()
}

fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(64)
        .sender_ratchet_configuration(SenderRatchetConfiguration::new(50, 5000))
        .max_past_epochs(5)
        .build()
}

fn put_prefixed(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.buf.len() < n {
            return Err(invalid("truncated state"));
        }
        let (a, b) = self.buf.split_at(n);
        self.buf = b;
        Ok(a)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }
    fn take_prefixed(&mut self) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")) as usize;
        self.take(n)
    }
}
