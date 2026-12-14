# Architecture

## Trust model

- **Account key** (Ed25519, one per person). Lives on each of that person’s devices and inside their recovery backup. Signs a **device certificate** for each device, binding the device’s MLS signature key to the account.
- **Pins.** Each app pins a contact’s account key the first time it sees it and shows its fingerprint as a 60-digit safety number. A different account key for the same person means they reset their account; the app warns everyone.
- **MLS** (RFC 9420, ciphersuite `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`). One group per conversation; every device of every member is a leaf. Handshake and application messages are both encrypted (`PURE_CIPHERTEXT`). The core rejects any key package, welcome, or commit containing a device without a valid certificate.
- **New devices** join by linking from an existing device (which transfers the account key) or by recovery. Every client shows “Name added a new device” when a certified device appears.

## Recovery

- The app generates a 24-word recovery key (256 bits). People never choose it.
- HKDF derives a **backup key** (XChaCha20-Poly1305 seals the account key and message history) and a **recovery token**. The relay stores only `SHA-256(token)` and releases the sealed backup only to a client presenting the token.
- Losing every device *and* the recovery key means starting over with a new account key. History is gone; contacts see an identity-change warning.

## Relay

- One Durable Object per conversation: holds WebSocket connections (hibernating), orders messages, and accepts at most one commit per epoch. A client whose commit loses discards it, processes the winner, and retries.
- Stores ciphertext only: messages, welcomes, key packages, sealed backups, encrypted attachments (R2).
- Hard caps keep attachments inside R2’s free tier (shared with other buckets on the account): 6 GB stored, 300k uploads and 3M downloads per month. Past a cap, uploads fail with 507 and downloads with 429 until next month. `GET /v1/usage` shows current use.
- Push notifications carry ciphertext; the phone decrypts before showing anything.

## Known gaps (to do)

- Periodic self-updates for post-compromise security.
- Last-resort key packages.
- Upgrade supporting crates (ed25519-dalek, chacha20poly1305, etc.) to current major versions.

## Local storage (core/src/store.rs)

- One SQLite database per device, in the iOS App Group container so the app and the Notification Service Extension share it.
- Every change (MLS state, decrypted message, conversation cursor) commits in one `BEGIN IMMEDIATE` transaction. MLS can decrypt a message only once, so whichever process gets it first stores the plaintext and the other skips it.
- MLS state and message bodies are sealed with a storage key held in the keychain (shared via a keychain access group).
- Typing indicators and read receipts are sent with `push: false` and stored ephemerally.

## iPhone app plan

- Expo (React Native) UI; a local Expo module in Swift wraps the UniFFI bindings to the Rust core, built as a static-library XCFramework.
- Notification Service Extension (via `@bacons/apple-targets`) links the same core, fetches the message if the push didn’t carry it, ingests it into the shared store, and replaces “New message” with the sender and text.
- Built on GitHub Actions macOS runners and uploaded to TestFlight, like The Future and Ligature.

## Reactions, edits, deletes, read receipts, typing

- Reactions, edits, deletes and read receipts are ordinary MLS application messages (`type` plus a `target` message ID), sent with `push: false`. Every device checks that an edit or delete comes from the original sender, then rewrites the stored body (`ChainStore.replace_body`), so a deleted message’s content is gone from the device and later backups.
- Typing indicators are the one thing not end-to-end encrypted: `POST /v1/conversations/:id/typing` forwards `{typing: true|false}` to members’ open connections and stores nothing. They carry no content; the relay already sees who posts to which conversation and when, so they add little it couldn’t infer.
