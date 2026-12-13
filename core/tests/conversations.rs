//! End-to-end scenarios across several simulated devices. The “relay” here is
//! just a vector: these tests check the cryptography, not the network.

use std::sync::Arc;

use chain_core::account::AccountKey;
use chain_core::mls::{inspect_key_package, ChainDevice, ProcessedEvent};
use chain_core::recovery::{generate_recovery_phrase, RecoveryKeys};
use chain_core::ChainError;

const NOW: u64 = 1_765_000_000;

fn device(account: &Arc<AccountKey>, user: &str, dev: &str) -> Arc<ChainDevice> {
    ChainDevice::create(account.clone(), user.into(), dev.into(), NOW).unwrap()
}

fn kp(d: &ChainDevice) -> Vec<u8> {
    d.generate_key_packages(1).unwrap().remove(0)
}

fn text(ev: ProcessedEvent) -> (String, String) {
    match ev {
        ProcessedEvent::Application { sender, plaintext, .. } => {
            (sender.device_id, String::from_utf8(plaintext).unwrap())
        }
        _ => panic!("expected an application message"),
    }
}

#[test]
fn two_people_three_devices() {
    let sam = AccountKey::generate();
    let ana = AccountKey::generate();
    let sam_phone = device(&sam, "sam", "sam-phone");
    let sam_laptop = device(&sam, "sam", "sam-laptop");
    let ana_phone = device(&ana, "ana", "ana-phone");

    sam_phone.create_conversation("c1".into()).unwrap();
    let bundle = sam_phone
        .add_devices("c1".into(), vec![kp(&sam_laptop), kp(&ana_phone)])
        .unwrap();
    assert_eq!(bundle.epoch, 0);
    assert_eq!(sam_phone.confirm_commit("c1".into()).unwrap(), 1);

    let welcome = bundle.welcome.unwrap();
    let j1 = sam_laptop.join_from_welcome(welcome.clone()).unwrap();
    let j2 = ana_phone.join_from_welcome(welcome).unwrap();
    assert_eq!(j1.conversation_id, "c1");
    assert_eq!(j2.members.len(), 3);

    let m = sam_phone.encrypt("c1".into(), b"hi ana".to_vec()).unwrap();
    assert_eq!(text(ana_phone.process(m.clone()).unwrap()), ("sam-phone".into(), "hi ana".into()));
    assert_eq!(text(sam_laptop.process(m).unwrap()).1, "hi ana");

    let r = ana_phone.encrypt("c1".into(), b"hey".to_vec()).unwrap();
    assert_eq!(text(sam_phone.process(r.clone()).unwrap()).0, "ana-phone");
    assert_eq!(text(sam_laptop.process(r).unwrap()).0, "ana-phone");
}

#[test]
fn state_survives_export_and_restore() {
    let sam = AccountKey::generate();
    let ana = AccountKey::generate();
    let a = device(&sam, "sam", "a");
    let b = device(&ana, "ana", "b");
    a.create_conversation("c".into()).unwrap();
    let bundle = a.add_devices("c".into(), vec![kp(&b)]).unwrap();
    a.confirm_commit("c".into()).unwrap();
    b.join_from_welcome(bundle.welcome.unwrap()).unwrap();

    let a2 = ChainDevice::restore(a.export_state()).unwrap();
    let b2 = ChainDevice::restore(b.export_state()).unwrap();
    assert_eq!(a2.certificate(), a.certificate());

    let m = a2.encrypt("c".into(), b"after restart".to_vec()).unwrap();
    assert_eq!(text(b2.process(m).unwrap()).1, "after restart");
    assert_eq!(a2.export_state().len() > 100, true);
    assert!(ChainDevice::restore(b"garbage".to_vec()).is_err());
}

#[test]
fn server_cannot_insert_an_uncertified_device() {
    let sam = AccountKey::generate();
    let a = device(&sam, "sam", "a");
    a.create_conversation("c".into()).unwrap();

    // A device certified by a different account key, but claiming to be Sam’s.
    let mallory = AccountKey::generate();
    let fake = device(&mallory, "sam", "sam-new-phone");
    let cert = inspect_key_package(kp(&fake)).unwrap();
    // The signature is valid for Mallory’s key, so the app’s pin check is
    // what catches this: the account key differs from Sam’s.
    assert_ne!(cert.account_public_key, sam.public_key());

    // Garbage and tampered key packages are rejected outright.
    let mut tampered = kp(&fake);
    let last = tampered.len() - 1;
    tampered[last] ^= 0xff;
    assert!(a.add_devices("c".into(), vec![tampered]).is_err());
}

#[test]
fn losing_commit_is_discarded_and_winner_applied() {
    let sam = AccountKey::generate();
    let ana = AccountKey::generate();
    let jo = AccountKey::generate();
    let a = device(&sam, "sam", "a");
    let b = device(&ana, "ana", "b");
    let c1 = device(&jo, "jo", "c1");
    let c2 = device(&jo, "jo", "c2");

    a.create_conversation("c".into()).unwrap();
    let w = a.add_devices("c".into(), vec![kp(&b)]).unwrap();
    a.confirm_commit("c".into()).unwrap();
    b.join_from_welcome(w.welcome.unwrap()).unwrap();

    // Both try to add one of Jo’s devices at epoch 1.
    let from_a = a.add_devices("c".into(), vec![kp(&c1)]).unwrap();
    let from_b = b.add_devices("c".into(), vec![kp(&c2)]).unwrap();
    assert_eq!(from_a.epoch, from_b.epoch);

    // Relay accepts A’s; B discards and processes A’s.
    a.confirm_commit("c".into()).unwrap();
    b.discard_commit("c".into()).unwrap();
    match b.process(from_a.commit).unwrap() {
        ProcessedEvent::MembershipChanged { added, committer, epoch, .. } => {
            assert_eq!(added[0].device_id, "c1");
            assert_eq!(committer.device_id, "a");
            assert_eq!(epoch, 2);
        }
        _ => panic!("expected membership change"),
    }
    c1.join_from_welcome(from_a.welcome.unwrap()).unwrap();

    // B retries at the new epoch.
    let retry = b.add_devices("c".into(), vec![kp(&c2)]).unwrap();
    assert_eq!(retry.epoch, 2);
    b.confirm_commit("c".into()).unwrap();
    a.process(retry.commit.clone()).unwrap();
    c1.process(retry.commit).unwrap();
    c2.join_from_welcome(retry.welcome.unwrap()).unwrap();

    let m = c2.encrypt("c".into(), b"both jo devices in".to_vec()).unwrap();
    for d in [&a, &b, &c1] {
        assert_eq!(text(d.process(m.clone()).unwrap()).1, "both jo devices in");
    }
    assert_eq!(a.members("c".into()).unwrap().len(), 4);
}

#[test]
fn removed_device_cannot_read_new_messages() {
    let sam = AccountKey::generate();
    let ana = AccountKey::generate();
    let a = device(&sam, "sam", "a");
    let lost = device(&sam, "sam", "lost-phone");
    let b = device(&ana, "ana", "b");
    a.create_conversation("c".into()).unwrap();
    let w = a.add_devices("c".into(), vec![kp(&lost), kp(&b)]).unwrap();
    a.confirm_commit("c".into()).unwrap();
    lost.join_from_welcome(w.welcome.clone().unwrap()).unwrap();
    b.join_from_welcome(w.welcome.unwrap()).unwrap();

    let rm = a.remove_devices("c".into(), vec!["lost-phone".into()]).unwrap();
    a.confirm_commit("c".into()).unwrap();
    match b.process(rm.commit).unwrap() {
        ProcessedEvent::MembershipChanged { removed, .. } => assert_eq!(removed[0].device_id, "lost-phone"),
        _ => panic!(),
    }

    let secret = a.encrypt("c".into(), b"after removal".to_vec()).unwrap();
    assert_eq!(text(b.process(secret.clone()).unwrap()).1, "after removal");
    assert!(lost.process(secret).is_err());
}

#[test]
fn recovery_restores_account_and_new_device_is_trusted() {
    // Sign-up: account key sealed under the recovery key.
    let phrase = generate_recovery_phrase();
    let sam = AccountKey::generate();
    let keys = RecoveryKeys::from_phrase(phrase.clone(), "sam".into()).unwrap();
    let sealed_account = keys.seal_account_key(sam.clone()).unwrap();
    let token_hash = keys.recovery_token_hash();

    let ana = AccountKey::generate();
    let old_phone = device(&sam, "sam", "old-phone");
    let ana_phone = device(&ana, "ana", "ana-phone");
    old_phone.create_conversation("c".into()).unwrap();
    let w = old_phone.add_devices("c".into(), vec![kp(&ana_phone)]).unwrap();
    old_phone.confirm_commit("c".into()).unwrap();
    ana_phone.join_from_welcome(w.welcome.unwrap()).unwrap();

    // Sam loses the phone. On a new phone he types the 24 words.
    let restored_keys = RecoveryKeys::from_phrase(phrase, "sam".into()).unwrap();
    assert_eq!(restored_keys.recovery_token_hash(), token_hash);
    let restored_account = restored_keys.open_account_key(sealed_account).unwrap();
    assert_eq!(restored_account.public_key(), sam.public_key());
    let new_phone = device(&restored_account, "sam", "new-phone");

    // Ana’s app sees a key package with Sam’s pinned account key, adds it,
    // and removes the lost phone.
    let pkg = kp(&new_phone);
    assert_eq!(inspect_key_package(pkg.clone()).unwrap().account_public_key, sam.public_key());
    let add = ana_phone.add_devices("c".into(), vec![pkg]).unwrap();
    ana_phone.confirm_commit("c".into()).unwrap();
    new_phone.join_from_welcome(add.welcome.unwrap()).unwrap();
    let rm = ana_phone.remove_devices("c".into(), vec!["old-phone".into()]).unwrap();
    ana_phone.confirm_commit("c".into()).unwrap();
    new_phone.process(rm.commit).unwrap();

    let m = ana_phone.encrypt("c".into(), b"welcome back".to_vec()).unwrap();
    assert_eq!(text(new_phone.process(m).unwrap()).1, "welcome back");
}

#[test]
fn wrong_conversation_is_not_found() {
    let sam = AccountKey::generate();
    let a = device(&sam, "sam", "a");
    assert!(matches!(a.encrypt("nope".into(), vec![1]), Err(ChainError::NotFound(_))));
}
