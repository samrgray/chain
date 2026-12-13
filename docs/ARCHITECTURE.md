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
- Push notifications carry ciphertext; the phone decrypts before showing anything.

## Known gaps (to do)

- Periodic self-updates for post-compromise security.
- Last-resort key packages.
- Upgrade supporting crates (ed25519-dalek, chacha20poly1305, etc.) to current major versions.
