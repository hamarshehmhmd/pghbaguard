# Changelog

## 0.1.0 - 2026-12-21

Initial release.

- Parse PostgreSQL 14–17 `pg_hba.conf` files offline, including includes, `@file` lists, quoted fields, CIDR and netmask addresses, and auth options.
- Lint rules `PGHBA001`–`PGHBA032` for syntax, first-match shadowing, security, and file hygiene.
- `check`, `test`, and `rules` subcommands with human, JSON, SARIF, and GitHub Actions output.
- Composite GitHub Action and a pre-commit hook.
