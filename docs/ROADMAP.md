# Roadmap

The product plan has ten tasks. Tasks 1–9 are implemented or reviewed within
their documented scopes. Task 10 and the targeted Task 10.1 release-blocker
remediation are complete within scope; production deployment still requires the
documented staging and operational checks.

1. **Architecture, foundation and core implementation** — foundational modules,
   validated configuration, database setup, API/security middleware, frontend
   shell, tests, and documentation. Status: implemented with remaining limitations
   in `PROGRESS.md`.
2. **Authentication, registration and session security** — complete and harden
   identity/session behavior, abuse controls, and session lifecycle. Status:
   implemented; see `TASK_02_IMPLEMENTATION_REPORT.md` for remaining advisory
   blockers.
3. **Encryption and account key management** — password-wrapped data-key lifecycle,
   key derivation/rewrapping design and profile encryption readiness. Implemented
   through Task 3.1; ordinary credential changes preserve the DEK.
4. **Recovery key management and account recovery** — safe recovery UX, recovery
   verification and recovery operations without bypassing encryption protection.
   Implemented: password reset, conditional legacy migration and recovery-key
   rotation. See [Task 4 report](TASK_04_IMPLEMENTATION_REPORT.md).
5. **Encrypted profile management and CRUD APIs** — implemented with owner-scoped,
    unlocked-vault CRUD, encrypted profile/photo payloads, and stale-write protection.
    See [profile management](PROFILE_MANAGEMENT.md),
    [profile data model](PROFILE_DATA_MODEL.md), and the
    [Task 5 report](TASK_05_IMPLEMENTATION_REPORT.md).
6. **Advanced dashboard, search and profile organization** — implemented with
   encrypted-payload search, authenticated continuation, bounded organization
   aggregates, filters, sorting, and favorite updates. See `DASHBOARD.md`,
   `PRIVATE_SEARCH.md`, and `TASK_06_IMPLEMENTATION_REPORT.md`.
7. **Secure profile sharing and access permissions** — implemented as consented,
   recipient-bound, encrypted read-only snapshots with invitation, expiry,
   revocation, and explicit refresh. See `PROFILE_SHARING.md` and
   `TASK_07_IMPLEMENTATION_REPORT.md`.
8. **Encrypted backups, import and export** — implemented bounded encrypted
   portable profile backup/import plus separate offline administrative SQLite
   disaster recovery. See `BACKUP_RECOVERY.md` and
   `TASK_08_IMPLEMENTATION_REPORT.md`.
9. **Comprehensive security hardening and automated testing** — broader threat
   modeling, deterministic generated-input security testing, security tests, and
   dependency review. Status: review and tests complete for current source scope;
   dependency remediation was completed under the authorized Task 10.1 SQLx
   0.9.1 upgrade; see the final Task 10 report.
10. **Production readiness, deployment configuration and documentation** — the
    production assessment, deployment/recovery templates, reproducible build
    guidance, and graceful-shutdown handling are complete within scope. Status:
    **Task 10.1 PASS / NOT READY FOR DEPLOYMENT**; see
    [`TASK_10_IMPLEMENTATION_REPORT.md`](TASK_10_IMPLEMENTATION_REPORT.md).

Task 6 added no profile schema change; Task 7's sharing data is isolated in
additive migrations and does not reuse legacy share rows. Tasks 9–10 did not
change historical migrations.
