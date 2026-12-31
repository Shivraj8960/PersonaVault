# Release preparation

This is a candidate checklist. No production deployment or release is authorized by this document.

## Baseline

The release candidate starts from main at b6e5e49712fcfd1bc5c3636bc111da6605a63f6d. The Rust package currently declares version 0.1.0. The proposed Git tag is v0.1.0-rc.1. Confirm the version and license before publication.

## Before tagging

- [ ] Review the candidate diff and confirm the intended source commit.
- [ ] Decide on a license. No root LICENSE file was found at the baseline. Add only a license approved by the copyright holder.
- [ ] Review tracked files and full history for credentials, databases, backups, personal data and private environment files. Rotate any exposed credentials.
- [ ] Run the locked Rust checks, Clippy and dependency audit on the exact candidate.
- [ ] Run Node tests and both isolated Chrome suites with synthetic data only.
- [ ] Rehearse encrypted backup/restore to a new temporary path.
- [ ] Verify the source archive and its checksum. Record the commit and toolchain versions.
- [ ] Review the release notes and production limitations.

## Package preparation

The manual Release candidate package workflow runs verification and uploads a source archive and SHA-256 checksum as short-lived Actions artifacts. It does not create a tag or GitHub Release. Review the artifacts before attaching them to any release.

The archive includes tracked source, migrations, frontend, docs, README and example configuration. It excludes ignored local state. Review tracked content before running the workflow. GitHub also supplies source archives for a published tag.

The existing binary uses the compile-time frontend path. Do not advertise a relocatable binary or publish a container until that path and the database configuration have been tested in the intended installation layout. Keep database paths absolute.

## After approval

1. Merge the reviewed preparation changes and record the resulting commit SHA.
2. Run verification and the package workflow on that exact commit. Inspect logs, archive contents and checksums.
3. With owner approval, create an annotated tag on the verified commit and a GitHub prerelease using the draft notes.
4. Attach only reviewed artifacts. Confirm download and checksum from a clean environment.

Keep deployment approval separate. Public repository visibility alone does not make the application production-ready.
