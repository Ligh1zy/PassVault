# Database demo backend

`DemoVault` is a legacy integration backend retained for regression tests.
The application now uses the real `vault` class and `gui.repository.SQLiteRepository`.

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

The backend is still a demo. It uses its own legacy DTOs, lacks the
production Vault state lock and metadata validation, and has no migration or
recovery process. Use fictional credentials only.
