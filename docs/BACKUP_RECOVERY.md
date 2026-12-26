# Backup and recovery

PERSONA Vault has two deliberately separate backup workflows. Portable `.pvbackup`
files transfer only profiles owned by the signed-in account. Administrative
`.pvdbbackup` files are complete SQLite disaster-recovery snapshots for operators.
Neither workflow overwrites profiles or a live database.

## Portable profile backup

Use **Profile backup and import** while signed in and the vault is unlocked.

- Export requires the current account password and a new, separate backup
  passphrase. Use a long passphrase and store it separately from the downloaded
  file. The server does not retain the backup passphrase.
- Photographs are included by default and can be excluded. Included images are
  normalized JPEGs; no sharing information is included.
- Export is scoped to the current account's owned profiles. Received shared
  profiles, invitations, permissions, recipient keys, and share snapshots are
  excluded.
- Import first authenticates and validates the whole file and shows counts and
  exact-duplicate information. It then adds new profiles; it never replaces or
  deletes destination records. Each imported profile receives a new ID, revision,
  destination owner ID, and encryption under the destination vault's DEK.
- The duplicate option can import every item as new or skip exact field matches
  against the destination and earlier entries in the same import. It does not
  merge partly matching profiles. If safe duplicate scanning is too large, choose
  import-as-new or reduce the destination collection.
- Locking the vault clears the passphrase fields and pending preview. The browser
  does not put the file, decrypted profiles, or passphrases in Web Storage or a
  service-worker cache.

The binary container starts with `PVBACKUP`; the fixed 50-byte header carries
version, cipher/KDF profile identifiers, a random 16-byte salt, a random 12-byte
nonce, ciphertext length, and payload schema. ChaCha20-Poly1305 authenticates the
entire header plus a domain separator. Argon2id v1.3 uses 64 MiB, three passes,
one lane, and a 32-byte output. Unsupported identifiers, oversized lengths,
truncation, trailing bytes, invalid schemas, invalid profile fields, and invalid
photos fail closed before import. Format version 1 permits at most 8 MiB of
plaintext, 1,000 profiles, and 4 MiB of normalized photo bytes. HTTP JSON upload
bodies are capped at 12 MiB; the browser and server apply the same file limit.
One backup KDF and one backup operation can run at a time per process.

Portable backup encryption is not client-side encryption. During an authorized
export or import, the server processes profile plaintext in memory. Anyone who
obtains both a `.pvbackup` file and its passphrase can decrypt it offline.
Account-level rate limits and bounded KDF slots reduce, but do not eliminate,
availability risk.

## Administrative SQLite disaster recovery

The standalone `backup` binary is not an HTTP API. It has no implicit database
path and refuses to overwrite any output. The operator supplies an explicit SQLite
path, a new output path, and a passphrase file. On Unix, the passphrase file must
be a regular file with no group/other permissions (for example, mode `0600`).
Do not put the passphrase in command-line arguments or environment variables.

Create an encrypted snapshot:

```sh
cd server
cargo run --bin backup -- create \
  --source /srv/personavault/persona.db \
  --output /srv/personavault-backups/persona-2026-12-24.pvdbbackup \
  --passphrase-file /run/secrets/personavault-admin-backup-passphrase
```

The source is opened read-only. SQLite `VACUUM INTO` creates a consistent snapshot
including committed WAL content. Integrity and foreign-key checks run on both the
source and snapshot before the snapshot is encrypted. The artifact uses the same
Argon2id/ChaCha20-Poly1305 container primitives as portable files but a distinct
`PVDBACK1` magic and schema, so the two formats cannot be confused. The database
and WAL size are capped at 256 MiB; larger databases need a separately reviewed
streaming format. On Unix, the artifact is mode `0600`.

Restore only to a **new, nonexistent destination file**:

```sh
cd server
cargo run --bin backup -- restore \
  --backup /srv/personavault-backups/persona-2026-12-24.pvdbbackup \
  --output /srv/personavault-restore/persona-restored.db \
  --passphrase-file /run/secrets/personavault-admin-backup-passphrase
```

Restore authenticates and decrypts to a private temporary workspace, checks
SQLite integrity and foreign keys, then publishes the verified file without
clobbering an existing destination. It does not change the configured database
path, start or stop a service, run migrations, or replace the active database.
For an operational recovery, stop the service, follow your reviewed file-switch
and rollback procedure, then verify the application before returning it to
service. Keep the encrypted artifact and passphrase separately. Deleting temporary
plaintext files is not guaranteed secure erasure on copy-on-write, journaled, or
flash storage.

The admin tool is intentionally whole-file and memory-bounded at 256 MiB. Its
format is distinct from portable profile files and must not be used as a profile
import/export mechanism.

## Production backup and rollback practice

Choose a backup cadence and retention policy from the service's recovery point
and recovery time objectives. Keep encrypted artifacts on a separately
permissioned/off-host destination, with the passphrase protected separately.
Restrict the live database directory to the service account (`0700` directory,
`0600` database/WAL files on Unix). Do not use a plain `cp` of an active SQLite
main file: committed data can still be in its WAL. The administrative utility
uses SQLite's snapshot support to include committed WAL content.

Schedule restore drills to a new, nonexistent destination using synthetic or
explicitly authorized data. Confirm integrity and foreign keys, and document
who can perform the final service stop and file switch. This CLI never changes
the configured path or active service itself. Before a future schema migration,
take and verify an encrypted administrative backup. A rollback should restore
the previously verified binary together with its matching frontend tree and
dependency artifact; restore a database snapshot only if the new application
has made an incompatible schema change. The authorized SQLx 0.9.1 upgrade
changed no migration or database schema. See
[Production deployment](PRODUCTION_DEPLOYMENT.md).

## Synthetic performance check

This manual benchmark creates only a temporary synthetic SQLite database with
2,048 synthetic rows and runs the full encrypted create/restore path:

```sh
cd server
cargo test --lib \
  security::admin_database_backup::tests::synthetic_database_backup_restore_benchmark \
  -- --ignored --nocapture
```

It prints source/artifact sizes and create/restore durations. It does not read the
configured `storage/persona.db`, existing backup directories, or live services.
