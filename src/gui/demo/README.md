# Database demo backend

`DemoVault` exercises the GUI, Vault crypto helpers, and SQLite persistence as
one working path while the production `vault` class is unfinished.

The default database is `passvault-demo.sqlite3` in the repository root. It is
gitignored. Tests pass a temporary path instead.

The repository creates three tables from the Milestone 2 design:

- `VaultMetadata`: Argon2id parameters, salt, and encrypted verifier.
- `Entry`: ID, AES-GCM nonce, encrypted payload, and timestamps.
- `BreachCheckState`: one encrypted cached result per entry with cascading
  deletion. The demo creates this table for schema compatibility; Analysis is
  not connected yet.

Credential fields are serialized and encrypted before they reach
`DemoRepository`. SQLite receives no plaintext service, username, password,
category, or notes. Repository operations use parameterized SQL and enable
foreign-key enforcement on every connection.

The backend is still a demo. It uses the GUI's temporary DTO contract, lacks the
production Vault state lock and metadata validation, and has no migration or
recovery process. Use fictional credentials only.
