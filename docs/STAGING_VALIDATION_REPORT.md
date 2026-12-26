# Task 10.3 staging validation report

- **Validation date:** 2026-12-26
- **Checkpoint:** `1bd19363cf5c0e0a970d5b9153411fcee4618c15`
- **Result:** **Isolated local staging checks passed. Production deployment remains NOT READY.**

## Scope and safety

Validation used a tracked-source-only `git archive` copy under
`/tmp/opencode/personavault-task10-3-stage`. Ignored local `storage/` and
`backups/` content was not copied. The application environment was scrubbed of
inherited `PERSONAVAULT_*` values and pointed only at synthetic SQLite files
under a private temporary directory. The generated account, profile, portable
backup, administrative backup, recovery key, certificate, and passphrase were
synthetic and local to this drill.

A temporary Nginx process used a custom configuration, loopback-only listeners,
and a one-day self-signed certificate. The installed Nginx configuration and
existing Nginx service were not changed or stopped. No public endpoint,
production database, existing backup, systemd service, or real credential was
used. Nothing was staged, committed, pushed, or deployed.

## Results

| Check | Result |
| --- | --- |
| `cargo fmt --all -- --check` | **PASS** |
| `cargo check --all-targets --locked` | **PASS** |
| `cargo test --all-targets --locked` | **PASS** — 151 passed, 0 failed, 2 intentionally ignored; 153 library tests discovered |
| `cargo clippy --all-targets --locked -- -D warnings` | **PASS** — no diagnostics |
| `cargo audit` | **PASS** — 258 locked dependencies scanned; no vulnerability findings |
| `cargo build --release --locked` | **PASS** |
| Frontend/test-script `node --check` | **PASS** — 10 files |
| `node --test frontend/tests/*.test.cjs` | **PASS** — 12 passed, 0 failed |
| `node frontend/tests/browser-smoke.mjs` | **PASS** — mocked Chrome profile, sharing, backup, recovery, search, and UI flows |
| `node frontend/tests/backend-browser-integration.mjs` | **PASS** — isolated real backend and Chrome: encrypted profiles/photos, sharing, private search, isolation, recovery, rotation, migration, restart persistence, and client cleanup |
| Temporary Nginx/TLS and synthetic HTTP exercise | **PASS** — details below |
| Synthetic administrative backup/restore and restart exercise | **PASS** — details below |
| `git diff --exit-code -- server/migrations` | **PASS** — migrations `0001`–`0005` unchanged |

The first real-backend Chrome attempt, run concurrently with mocked Chrome,
failed with a transient `Cannot find default execution context`. The isolated
retry passed, as did the final isolated staged-copy run; no reproducible browser
failure remained.

## Staged layout, proxy, and HTTP behavior

The release was built from the temporary source tree with its frontend beside
the project root, then placed at the documented
`server/target/release/personavault` location. Started from that release layout,
the binary served the staged frontend and `/api/health` successfully. Its
listener was `127.0.0.1` only. On Unix, the generated database directory and
database file were mode `0700` and `0600`.

The custom local proxy exercise verified:

- HTTP redirects to the configured HTTPS virtual host; unknown HTTP and HTTPS
  hosts receive `421`.
- The HTTPS route reaches the app using a fixed canonical upstream `Host`.
  Requests with a foreign `Origin` and mutations without valid CSRF were
  rejected. A recovery request with an HTTP origin was rejected even when
  forwarded headers claimed HTTPS.
- Forwarded host/protocol headers supplied by the client were cleared by the
  proxy. A valid HTTPS recovery request succeeded using the canonical origin.
- CSRF and session cookies were `Secure`, `HttpOnly`, `SameSite=Strict`,
  host-only, and path `/`.
- HSTS, CSP, `X-Content-Type-Options`, `X-Frame-Options`, referrer policy, and
  `no-store` behavior were present on the exercised responses.
- The temporary access log omitted the tested query marker. Its format logged
  only timestamp, method, status, and request time.

The client accepted the self-signed certificate only for this local test;
certificate trust, public DNS, and production certificate automation were not
validated. The Nginx rate-limit directive was configured but not load-tested.

## Synthetic flows, backup, shutdown, and restart

Through the local HTTPS proxy, the drill registered and logged in a synthetic
account, unlocked its vault, created and listed an encrypted profile, exported
a portable backup, inspected it, and imported it as a new profile. It then
verified recovery status, rejected an insecure-origin reset, successfully
reset the password using the synthetic recovery key, and confirmed that the
old session was revoked.

After SIGTERM, the app exited with status 0 and emitted its graceful-drain log.
Only after the app had stopped, the documented `backup` CLI created an encrypted
`.pvdbbackup` from the temporary SQLite database and restored it to a new path.
The passphrase file, backup artifact, and restored database were mode `0600`.
Read-only SQLite checks after restore reported `integrity_check=ok`, zero
foreign-key violations, one synthetic account, and two synthetic profiles.

A preserved copy of the same release artifact was then started against the
restored synthetic database using the same staged frontend tree. Health,
static frontend, login with the replacement password, vault unlock, and both
restored profiles passed. This validates a same-version preserve/restore/restart
path; it does **not** validate rollback to an unavailable prior release.

Release artifacts produced by this run:

| Artifact | Size | SHA-256 |
| --- | ---: | --- |
| `personavault` | 12,833,608 bytes | `8f9b63cdbb807aae821daf043c7d6b797b7efd2885e8af08324d80e7cc94c67f` |
| `backup` | 4,619,744 bytes | `fe304be91cafcd26d7d5dbdba0d512835aacd72089e6be3439200ab019a3b076` |

## Remaining production gates

This local drill does not approve production exposure. Before deployment, an
operator still needs to validate and approve the actual host’s TLS certificate
and DNS, proxy configuration and edge limits, systemd user/sandbox settings,
environment/certificate/log permissions, monitoring and resource ceilings,
backup cadence and off-host custody, and an operational restore/RTO/RPO plan.
The actual prior release artifact and its matching frontend/source/lockfile
were not supplied, so cross-version rollback remains unproven; keep those
artifacts together and verify them before any release or schema change. No
production service or data was operated on during this task.
