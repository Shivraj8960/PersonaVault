# PERSONA Vault project status

## Baseline

Source reviewed at main b6e5e49712fcfd1bc5c3636bc111da6605a63f6d. The public repository is maintained by Shivraj Singh. The project uses Rust, Axum, SQLx, SQLite and a vanilla JavaScript frontend.

## Implemented scope

Tasks 1–10 cover architecture and configuration, authentication and sessions, account key management, recovery, encrypted profile CRUD and photos, private search, consented read-only sharing snapshots, portable encrypted export/import, offline administrative backup/restore, security review and deployment guidance. See ROADMAP.md and the individual task reports for details.

The server can decrypt profile data during authorized operations. Encryption protects data at rest; the service is not end-to-end encrypted.

## Verification record

The Task 10.1 report records 151 Rust tests passed and 2 intentional timing benchmarks ignored, 12 Node tests passed, clean Clippy and dependency audit, release build and isolated browser checks. The Task 10.3 report records local staging validation with synthetic data. These are historical results. Re-run checks on the exact release commit.

## Remaining work

- Select and approve a license before distributing under an open-source license.
- Resolve or document the compile-time frontend path limitation. Verify a clean installation from the intended package layout.
- Run the candidate workflow and isolated browser, audit and backup/restore checks. Review all outputs and scan release contents.
- Approve a version, tag and prerelease notes, then publish reviewed packages with checksums.
- Validate public DNS, trusted TLS and renewal, proxy rules, service permissions, monitoring, resource limits, off-host backups and rollback on the intended host before any production deployment.

The repository is public. No production deployment has been approved by this status record. See RELEASE_PREPARATION.md for the release checklist.
