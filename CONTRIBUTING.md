# Contributing to PERSONA Vault

Thanks for your interest. The project welcomes focused bug fixes, accessibility improvements, documentation and tests.

## Get started

Use a synthetic account and test data only. Follow [Development](docs/DEVELOPMENT.md) for setup and [Security](docs/SECURITY.md) for trust boundaries. Never attach a real database, backup, password, recovery key or personal profile to an issue or pull request.

Run the relevant checks from the repository root.

```sh
node --test frontend/tests/*.test.cjs site/demo.test.cjs
node --check site/demo.js
git diff --check
cd server
cargo fmt --all -- --check
cargo test --locked --all-targets
cargo clippy --locked --all-targets -- -D warnings
```

For UI changes, run the isolated browser tests described in the development guide. For dependency changes, run the advisory audit. Open a pull request with the motivation, tests and any security implications. Keep migrations and crypto formats compatible unless a change is explicitly reviewed.

## Security reports

Follow [SECURITY.md](SECURITY.md). Avoid posting sensitive details in public issues.
