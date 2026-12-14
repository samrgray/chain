//! The store as the iPhone uses it: the app and the notification extension
//! open the same database file in separate processes (here: two handles).

use std::sync::Arc;

use chain_core::account::AccountKey;
use chain_core::recovery::{generate_recovery_phrase, RecoveryKeys};
use chain_core::store::{ChainStore, IngestOutcome};

static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn tmp(name: &str) -> String {
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("chain-test-{}-{}-{}", std::process::id(), n, name));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("chain.db").to_string_lossy().into_owned()
}

const KEY: [u8; 32] = [3; 32];

fn body(id: &str, text: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "id": id, "type": "text", "text": text })).unwrap()
}

fn text_of(o: &IngestOutcome) -> String {
    match o {
        IngestOutcome::Stored { message } => {
            let v: serde_json::Value = serde_json::from_slice(&message.body).unwrap();
            v["text"].as_str().unwrap().to_string()
        }
        IngestOutcome::Skipped => "<skipped>".into(),
        IngestOutcome::MembershipChanged { .. } => "<membership>".into(),
        IngestOutcome::Failed { reason, .. } => format!("<failed {reason}>"),
    }
}

/// Sam’s phone (one store) creates a conversation with Ana’s phone, whose app
/// and extension share another store.
fn setup() -> (Arc<ChainStore>, Arc<ChainStore>, Arc<ChainStore>) {
    let sam_acct = AccountKey::generate();
    let ana_acct = AccountKey::generate();
    let sam = ChainStore::open(tmp("sam"), KEY.to_vec()).unwrap();
    let ana_path = tmp("ana");
    let ana_app = ChainStore::open(ana_path.clone(), KEY.to_vec()).unwrap();
    let ana_ext = ChainStore::open(ana_path, KEY.to_vec()).unwrap();

    sam.init_device(sam_acct, "sam".into(), "sam-phone".into(), 1).unwrap();
    ana_app.init_device(ana_acct, "ana".into(), "ana-phone".into(), 1).unwrap();
    assert!(ana_ext.has_device().unwrap());

    sam.create_conversation("c".into(), 10).unwrap();
    let kp = ana_app.generate_key_packages(1).unwrap().remove(0);
    let bundle = sam.add_devices("c".into(), vec![kp]).unwrap();
    sam.confirm_commit("c".into(), 1).unwrap();
    ana_app.join_from_welcome(bundle.welcome.unwrap(), 1, 11).unwrap();
    (sam, ana_app, ana_ext)
}

#[test]
fn app_and_extension_never_double_decrypt() {
    let (sam, ana_app, ana_ext) = setup();

    let m2 = sam.encrypt_outgoing("c".into(), body("m2", "first"), 20).unwrap();
    sam.mark_sent("c".into(), "m2".into(), 2).unwrap();
    let m3 = sam.encrypt_outgoing("c".into(), body("m3", "second"), 21).unwrap();

    // The extension gets the push for seq 2 first.
    assert_eq!(text_of(&ana_ext.ingest("c".into(), 2, false, 20, m2.clone(), false).unwrap()), "first");
    // The app then syncs and sees both: 2 is skipped, 3 decrypts with the state
    // the extension saved.
    assert_eq!(text_of(&ana_app.ingest("c".into(), 2, false, 20, m2, false).unwrap()), "<skipped>");
    assert_eq!(text_of(&ana_app.ingest("c".into(), 3, false, 21, m3.clone(), false).unwrap()), "second");
    // And the extension, handed seq 3 late, skips it too.
    assert_eq!(text_of(&ana_ext.ingest("c".into(), 3, false, 21, m3, false).unwrap()), "<skipped>");

    let page = ana_app.messages("c".into(), None, 10).unwrap();
    assert_eq!(page.iter().map(|m| m.local_id.as_str()).collect::<Vec<_>>(), vec!["m3", "m2"]);
    assert_eq!(ana_app.last_seq("c".into()).unwrap(), 3);

    // Ana replies from the app; the extension’s handle stays in sync.
    let reply = ana_app.encrypt_outgoing("c".into(), body("r1", "hi sam"), 30).unwrap();
    assert_eq!(text_of(&sam.ingest("c".into(), 4, false, 30, reply, false).unwrap()), "hi sam");
    let m5 = sam.encrypt_outgoing("c".into(), body("m5", "third"), 31).unwrap();
    assert_eq!(text_of(&ana_ext.ingest("c".into(), 5, false, 31, m5, false).unwrap()), "third");

    // Sam’s own copies are stored as outgoing; his sync skips his own seqs.
    assert!(sam.messages("c".into(), None, 10).unwrap().iter().any(|m| m.outgoing && m.local_id == "m2"));
    assert!(matches!(sam.ingest("c".into(), 5, true, 31, vec![], false).unwrap(), IngestOutcome::Skipped));
}

#[test]
fn replacing_a_body_rewrites_it_everywhere() {
    let (sam, ana_app, ana_ext) = setup();
    let m = sam.encrypt_outgoing("c".into(), body("m2", "secret"), 20).unwrap();
    ana_app.ingest("c".into(), 2, false, 20, m, false).unwrap();

    let wiped = serde_json::to_vec(&serde_json::json!({ "id": "m2", "type": "deleted" })).unwrap();
    assert!(ana_app.replace_body("c".into(), "m2".into(), wiped).unwrap());
    // The other handle (the extension) sees the change, and so does the backup.
    let seen = ana_ext.message("c".into(), "m2".into()).unwrap().unwrap();
    assert!(String::from_utf8_lossy(&seen.body).contains("deleted"));
    assert!(!String::from_utf8_lossy(&ana_app.export_history().unwrap()).contains("secret"));
    assert!(!ana_app.replace_body("c".into(), "nope".into(), vec![]).unwrap());
}

#[test]
fn garbage_advances_the_cursor_with_a_notice() {
    let (_sam, ana_app, _ext) = setup();
    match ana_app.ingest("c".into(), 2, false, 5, vec![1, 2, 3], false).unwrap() {
        IngestOutcome::Failed { message, .. } => assert_eq!(message.kind, "system"),
        _ => panic!("expected failure"),
    }
    assert_eq!(ana_app.last_seq("c".into()).unwrap(), 2);
}

#[test]
fn ephemeral_messages_are_not_stored() {
    let (sam, ana_app, _ext) = setup();
    let typing = sam
        .encrypt_ephemeral("c".into(), serde_json::to_vec(&serde_json::json!({"id": "t1", "type": "typing"})).unwrap())
        .unwrap();
    assert!(matches!(ana_app.ingest("c".into(), 2, false, 5, typing, true).unwrap(), IngestOutcome::Stored { .. }));
    assert!(ana_app.messages("c".into(), None, 10).unwrap().is_empty());
}

#[test]
fn wrong_storage_key_cannot_read() {
    let path = tmp("wrongkey");
    let s = ChainStore::open(path.clone(), KEY.to_vec()).unwrap();
    s.init_device(AccountKey::generate(), "u".into(), "d".into(), 1).unwrap();
    let other = ChainStore::open(path, vec![4; 32]).unwrap();
    assert!(other.certificate().is_err());
}

#[test]
fn history_backup_restores_on_a_new_phone() {
    let (sam, ana_app, _ext) = setup();
    let m = sam.encrypt_outgoing("c".into(), body("m2", "remember this"), 20).unwrap();
    ana_app.ingest("c".into(), 2, false, 20, m, false).unwrap();

    let phrase = generate_recovery_phrase();
    let keys = RecoveryKeys::from_phrase(phrase.clone(), "ana".into()).unwrap();
    let sealed = keys.seal("history/all".into(), ana_app.export_history().unwrap()).unwrap();

    // New phone: recover keys from the phrase, open the backup.
    let new_phone = ChainStore::open(tmp("ana-new"), vec![9; 32]).unwrap();
    let restored = RecoveryKeys::from_phrase(phrase, "ana".into()).unwrap();
    let n = new_phone.import_history(restored.open("history/all".into(), sealed).unwrap(), "ana".into()).unwrap();
    assert_eq!(n, 1);
    let page = new_phone.messages("c".into(), None, 10).unwrap();
    assert!(page.iter().any(|m| String::from_utf8_lossy(&m.body).contains("remember this")));
}
