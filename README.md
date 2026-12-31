# PERSONA Vault

**A self-hosted, encrypted contact workspace.**

[Shivraj Singh (@Shivraj8960)](https://github.com/Shivraj8960) · [Contributors](#contributors) · [MIT license](LICENSE)

Organize contact profiles, search privately, share snapshots with consent and move data using encrypted backups. Built with Rust, Axum, SQLite and vanilla JavaScript.

![Illustration of the collection with fictional profiles](docs/assets/overview.svg)

## Explore

- [Interactive showcase](https://shivraj8960.github.io/PersonaVault/) uses fictional data and runs in your browser.
- [Download the prerelease](https://github.com/Shivraj8960/PersonaVault/releases/tag/v0.1.0-rc.1) or [run the container](docs/CONTAINER.md).
- [Scaling considerations](docs/SCALING.md) · [Community launch guide](docs/COMMUNITY_LAUNCH.md)
- [Contribute](CONTRIBUTING.md) or [report a bug](https://github.com/Shivraj8960/PersonaVault/issues/new/choose).

## Requirements

- Rust toolchain with Cargo
- Node.js with `node:sqlite` (frontend verification; tested on Node 24)
- Google Chrome (isolated mocked and real-backend browser tests)

## Run locally

```sh
cd server
cargo run --locked --bin personavault
```

Open <http://127.0.0.1:8001>. By default, SQLite is created at
`storage/persona.db`; the database directory and file are created with private
permissions on Unix-like systems. Existing databases are migrated automatically
at application startup. Do not point development or tests at a production database.

Configuration is read from environment variables; `.env` files are not loaded
automatically. See [Configuration](docs/CONFIGURATION.md) and the sanitized
[`.env.example`](.env.example).

The current development branch also supports [local contact export](docs/CONTACT_EXPORT.md). This unencrypted download is not included in the rc.1 image.

## Current security properties

- Passwords use bounded Argon2id hashing; new registrations require 15–128 Unicode
  code points (maximum 1,024 UTF-8 bytes), while shorter existing passwords remain
  login-compatible.
- Session cookies are HttpOnly and SameSite=Strict; only SHA-256 session-token
  digests are stored in SQLite. Login rotates a presented session and logout
  revokes it.
- Process-local login and registration attempt limits help reduce credential abuse.
- Registration creates a versioned ChaCha20-Poly1305 recovery envelope and returns
  a one-time recovery key. The browser displays it in memory and warns before
  navigation until the user acknowledges saving it.
- Registration also stores a PVPK password envelope for the same random DEK.
  Authentication does not unlock the vault; unlock is explicit and its DEK remains
  in a zeroizing process-local session store. Password change rewraps that DEK and
  revokes sessions without changing the recovery envelope.
- SQLite foreign keys, WAL mode, a bounded pool, and a busy timeout are configured.
- **Forgot password?** recovers the original DEK using the saved recovery key and
  revokes account sessions. **Account security** can issue a replacement key after
  fresh password verification. See [Account recovery](docs/ACCOUNT_RECOVERY.md)
  for legacy migration, lost responses, and the limits of key rotation.
- Profile records and normalized photographs are encrypted at rest with the
  unlocked account DEK. Every profile operation requires an authenticated,
  owner-bound session with the vault unlocked. See
  [Profile management](docs/PROFILE_MANAGEMENT.md) and the
  [profile data model](docs/PROFILE_DATA_MODEL.md).
- Portable profile backups use an independent passphrase and re-encrypt imported
  profiles for the destination vault. Administrative database backups use a
  separate explicit offline tool and never overwrite the configured database.
  See [Backup and recovery](docs/BACKUP_RECOVERY.md).
- Dashboard organization and private search reuse encrypted category, tag,
  favorite, contact, professional, and timestamp fields. Search sends terms in a
  CSRF-protected POST body, not a URL, and uses bounded explicit continuation
  without a plaintext index. See [Dashboard](docs/DASHBOARD.md) and
  [Private search](docs/PRIVATE_SEARCH.md).
- API errors are structured and avoid returning internal error details.
- The browser client uses same-origin requests and does not place passwords,
  session tokens, or recovery keys in Web Storage.

These properties describe **server-side encryption at rest**, not client-side or
end-to-end encryption. The server receives passwords/recovery keys and unwraps
DEKs; it can access profile/photo plaintext during authorized operations and
backup/search processing. It does not provide zero-knowledge storage.
See [Security](docs/SECURITY.md),
[Authentication](docs/AUTHENTICATION.md), [Cryptography](docs/CRYPTOGRAPHY.md), and
[Key management](docs/KEY_MANAGEMENT.md) for details.

## Checks

From `server/`:

```sh
cargo fmt --all -- --check
cargo check --all-targets --locked
cargo test --all-targets --locked
cargo clippy --all-targets -- -D warnings
cargo audit
cargo build --release --locked
```

From the repository root:

```sh
node --check frontend/config.js
node --check frontend/api.js
node --check frontend/profiles.js
node --check frontend/backups.js
node --check frontend/app.js
node --test frontend/tests/*.test.cjs
node frontend/tests/browser-smoke.mjs
node frontend/tests/backend-browser-integration.mjs
node frontend/tests/private-search-benchmark.mjs
git diff --check
```

Foundation tests use isolated synthetic SQLite databases. They do not use the
default `storage/persona.db` path.

## Project documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security](docs/SECURITY.md)
- [Development](docs/DEVELOPMENT.md)
- [Configuration](docs/CONFIGURATION.md)
- [Roadmap](docs/ROADMAP.md)
- [Progress](docs/PROGRESS.md)
- [Task 1 implementation report](docs/TASK_01_IMPLEMENTATION_REPORT.md)
- [Task 2 implementation report](docs/TASK_02_IMPLEMENTATION_REPORT.md)
- [Task 3 implementation report](docs/TASK_03_IMPLEMENTATION_REPORT.md)
- [Task 3.1 completion report](docs/TASK_03_1_COMPLETION_REPORT.md)
- [Task 4 implementation and release verification](docs/TASK_04_IMPLEMENTATION_REPORT.md)
- [Profile management](docs/PROFILE_MANAGEMENT.md)
- [Backup and recovery](docs/BACKUP_RECOVERY.md)
- [Profile data model](docs/PROFILE_DATA_MODEL.md)
- [Dashboard](docs/DASHBOARD.md)
- [Private search](docs/PRIVATE_SEARCH.md)
- [Task 5 implementation and release verification](docs/TASK_05_IMPLEMENTATION_REPORT.md)
- [Task 6 implementation and verification](docs/TASK_06_IMPLEMENTATION_REPORT.md)
- [Task 7 implementation and verification](docs/TASK_07_IMPLEMENTATION_REPORT.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Task 8 implementation report](docs/TASK_08_IMPLEMENTATION_REPORT.md)
- [Task 9 implementation report](docs/TASK_09_IMPLEMENTATION_REPORT.md)
- [Production deployment and release checklist](docs/PRODUCTION_DEPLOYMENT.md)
- [Task 10 implementation report](docs/TASK_10_IMPLEMENTATION_REPORT.md)

## Contributors

[Shivraj Singh (@Shivraj8960)](https://github.com/Shivraj8960) created and maintains PERSONA Vault.

See the [contributors graph](https://github.com/Shivraj8960/PersonaVault/graphs/contributors)
and [commit history](https://github.com/Shivraj8960/PersonaVault/commits/main/) for individual contributions.
