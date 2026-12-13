# Chain

A private, end-to-end encrypted messenger for a small group.

- `core/` Rust encryption core (MLS via OpenMLS, account keys, recovery backups), shared by every client through UniFFI bindings.
- `relay/` Cloudflare Worker that stores and forwards encrypted data. It never sees message contents.
- `app/` iPhone and Android app (Expo).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
