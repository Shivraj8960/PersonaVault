# Release preparation

Candidate version v0.1.0-rc.1 uses the Rust package version 0.1.0. The repository is public. The project is licensed under MIT; dependency licenses remain their respective owners' responsibility.

## Verification

- Run the Release candidate package workflow on the exact reviewed commit.
- The workflow checks formatting, locked compilation and tests, Clippy, RustSec audit, Node tests, isolated Chrome flows and a relocated release build.
- The dashboard is bundled into the executable. Rebuild after frontend edits. Set an absolute PERSONAVAULT_DATABASE_PATH when moving the executable because the default database path is derived from the build location.
- Review the archive contents, SOURCE_COMMIT and SHA256SUMS before attaching assets.
- Review tracked files and history for secrets and personal data before publication.

## Publication

After a successful run, tag the verified commit and publish the prerelease with the reviewed source archive, checksum and commit record. Verify the downloaded archive against its checksum. This workflow does not publish releases automatically.

## Production

Public deployment remains unapproved until the actual VPS, DNS, trusted HTTPS and renewal, proxy rules, permissions, monitoring, off-host encrypted backups and rollback are validated. Use PUBLIC_VPS_DEPLOYMENT.md and DEPLOYMENT_RUNBOOK.md. No host or service has been changed by release preparation.
