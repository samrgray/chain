//! Prints signatures made by the Rust core, so the relay’s TypeScript
//! verifier can be tested against them: cargo run --example vectors
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chain_core::account::AccountKey;

fn main() {
    let acct = AccountKey::from_secret_bytes(vec![42; 32]).unwrap();
    let cert = acct.certify_device("user-vector-1".into(), "device-vector-1".into(), vec![9; 32], 1_765_000_000);
    let nonce = vec![7u8; 32];
    let reg = acct.sign_device_registration(cert.user_id.clone(), cert.device_id.clone(), nonce.clone());
    let out = serde_json::json!({
        "cert": {
            "user_id": cert.user_id,
            "device_id": cert.device_id,
            "device_signature_key": B64.encode(&cert.device_signature_key),
            "account_public_key": B64.encode(&cert.account_public_key),
            "issued_at": cert.issued_at,
            "signature": B64.encode(&cert.signature),
        },
        "nonce": B64.encode(&nonce),
        "registration_signature": B64.encode(&reg),
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
