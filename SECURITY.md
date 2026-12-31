# Security reporting

Please use this repository's **Security → Report a vulnerability** option if available. Include the affected version, impact and a minimal synthetic reproduction. If private reporting is unavailable, contact the maintainer privately through the [GitHub profile](https://github.com/Shivraj8960) to arrange a secure channel.

Do not post credentials, recovery keys, personal profiles, databases or backups in public issues. See [Security](docs/SECURITY.md) and the [threat model](docs/THREAT_MODEL.md) for the current security boundaries.

PERSONA Vault encrypts profile data at rest on the server. The server handles plaintext during authorized operations. Production deployments require HTTPS, protected storage and operational validation.
