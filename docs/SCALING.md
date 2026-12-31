# Scaling PERSONA Vault

The current deployment model is a single self-hosted instance with SQLite and process-local unlocked vault keys and abuse limits. Profile search decrypts and scans authorized data in bounded batches. Measure your workload before adding infrastructure.

## Measure first

Use synthetic data and the private-search benchmark in [Development](DEVELOPMENT.md). Track request latency, scan progress, memory, CPU, database size and backup/restore time. Avoid recording profile contents, credentials or keys in telemetry.

## Growth path

1. Tune resource limits and disk capacity for the expected number of profiles. Exercise encrypted backups and restore on separate paths.
2. Profile search and image normalization under representative synthetic workloads. Keep bounded work and authorization checks when optimizing.
3. Before running multiple instances, design shared session revocation and rate limiting, a secure vault-key lifecycle across instances, and a database strategy with consistent transactions. SQLite on a shared network filesystem is not a multi-instance scaling plan.
4. Reassess the threat model, migration and rollback procedures before changing storage or introducing a search index. A searchable index can reveal sensitive information.

The public showcase uses fictional in-memory data and does not connect to a vault. It is suitable for discovery and feedback. A public multi-tenant hosted service would need separate operational and security design.
