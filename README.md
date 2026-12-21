# pghbaguard

pghbaguard is a fast, offline, single-binary linter and connection simulator for PostgreSQL `pg_hba.conf`. It parses the file the way PostgreSQL 14 through 17 load it, then reports syntax errors, first-match shadowing, and security findings. It does not start a database and it does not open a network connection.

`pg_hba.conf` is first-match-wins. A broad `host` rule above a later `hostssl` rule silently drops the TLS requirement. A `reject` below a permissive rule never runs. `trust`, `password`, `md5`, world-open CIDRs, and inline LDAP or RADIUS secrets are easy to miss in review. pghbaguard flags those before the file is reloaded.

## Features

- PostgreSQL 14–17 syntax: comments, `\` continuations, quoted fields with `""` escapes, comma lists, `@file` name lists, `+role`, and `/regex/` (PostgreSQL 15+).
- PostgreSQL 16+ `include`, `include_if_exists`, and `include_dir`, with paths relative to the current file and cycle detection.
- Record types `local`, `host`, `hostssl`, `hostnossl`, `hostgssenc`, and `hostnogssenc`.
- Addresses as CIDR, `address netmask`, `all`, `samehost`, `samenet`, hostnames, and `.domain` suffixes.
- Auth methods and method-specific options, including LDAP bind shape and `clientcert`.
- 32 stable rules, `PGHBA001`–`PGHBA032`, with severities `error`, `warning`, and `info`.
- Output for humans, JSON, SARIF 2.1.0, and GitHub Actions workflow commands.
- `pghbaguard test` simulates first-match-wins for one connection, including later matches that never run.
- Zero `unsafe` in this crate. Minimum supported Rust is 1.80.

## Install

From a clone:

```bash
cargo install --path . --locked
```

From a release tarball, put the binary on `PATH`. Release assets are named `pghbaguard-<target>` plus `SHA256SUMS`. Verify with:

```bash
sha256sum -c SHA256SUMS
```

## Quickstart

```bash
pghbaguard check pg_hba.conf
pghbaguard check pg_hba.conf --format sarif --fail-on warning
pghbaguard test pg_hba.conf --type hostssl --db app --user app --address 10.10.1.5
pghbaguard rules
```

`check` exits `0` when nothing meets `--fail-on` (default `error`), `1` when a finding does, and `2` when the invocation or a top-level file fails. `test` exits `0` after a successful simulation, including default-deny, and `2` on usage or I/O errors.

A secure starting point is in [`examples/pg_hba.conf`](examples/pg_hba.conf).

## `check`

```text
pghbaguard check [PATHS...] \
  --format human|json|sarif|github \
  --fail-on error|warning|info \
  --ignore PGHBA020,PGHBA030 \
  --config pghbaguard.toml \
  --no-includes
```

Paths default to `pg_hba.conf`. `-` reads stdin. Repeat `--ignore` or pass a comma-separated list. `./pghbaguard.toml` is loaded when `--config` is omitted and the file exists. `--no-includes` and `no_includes = true` both stop `include` / `include_if_exists` / `include_dir` from being followed. There is no flag that re-enables includes after the config disables them.

Human output looks like this:

```text
pg_hba.conf:1:30: error[PGHBA017]: trust authentication on a remote connection
  |
  | hostssl all app 127.0.0.1/32 trust
  |
  = help: Replace trust with scram-sha-256 and restrict the client address. trust on any TCP record, including loopback, authenticates nobody.

1 error, 0 warnings, 0 infos
```

JSON is a single document with `version`, `findings`, and `summary`. SARIF is 2.1.0 and lists the full rule catalog on the driver. GitHub format is one workflow command per finding (`::error`, `::warning`, `::notice`).

## `test`

```text
pghbaguard test FILE \
  --type local|host|hostssl|hostnossl|hostgssenc|hostnogssenc \
  --db DB \
  --user USER \
  [--address IP_OR_HOST] \
  [--format human|json] \
  [--no-includes]
```

`--type` is the connection, not the record keyword:

| `--type` | Connection | Matches records |
| --- | --- | --- |
| `local` | Unix socket | `local` |
| `host`, `hostnossl`, `hostnogssenc` | Plain TCP (no TLS, no GSS) | `host`, `hostnossl`, `hostnogssenc` |
| `hostssl` | TCP with TLS | `host`, `hostssl`, `hostnogssenc` |
| `hostgssenc` | TCP with GSSAPI encryption | `host`, `hostgssenc`, `hostnossl` |

TCP connections require `--address`. The result is `allow`, `reject` (a `reject` rule won), or `default-deny` (no rule matched; PostgreSQL denies the connection). Later rules that also match are listed because first-match-wins means they do not run.

Offline limits, printed as notes when they apply:

- `+role` matches only the role itself. Membership is not known.
- `samerole` / `samegroup` match only when the database name equals the user name.
- `samehost` and `samenet` match only loopback addresses and the hostname `localhost`.
- Hostname and `.domain` rules are not compared to an IP address. There is no DNS lookup.
- `/regex/` uses the Rust `regex` engine (linear time), not PostgreSQL POSIX regular expressions.

## `rules`

`pghbaguard rules` prints every built-in rule. `--format json` emits the same catalog as objects with `id`, `severity`, `category`, `title`, `description`, and `help`.

## Configuration

`pghbaguard.toml`:

```toml
fail_on = "error"       # error, warning, or info
no_includes = false
ignore = ["PGHBA030", "PGHBA031"]
```

Unknown keys and unknown rule IDs are errors. See [`examples/pghbaguard.toml`](examples/pghbaguard.toml).

## Rule catalog

| ID | Severity | Category | Title |
| --- | --- | --- | --- |
| PGHBA001 | error | syntax | Unknown connection record type |
| PGHBA002 | error | syntax | Missing or invalid required fields |
| PGHBA003 | error | syntax | Address supplied on a local record |
| PGHBA004 | error | syntax | Invalid IP address |
| PGHBA005 | error | syntax | Invalid CIDR or host bits set |
| PGHBA006 | error | syntax | Invalid or non-contiguous netmask |
| PGHBA007 | error | syntax | Unknown authentication method |
| PGHBA008 | error | syntax | Authentication method does not match connection type |
| PGHBA009 | error | syntax | Unknown or malformed authentication option |
| PGHBA010 | error | syntax | Unclosed quoted field |
| PGHBA011 | error | syntax | Include cycle detected |
| PGHBA012 | error | syntax | Include target does not exist |
| PGHBA013 | error | shadow | Unreachable reject rule |
| PGHBA014 | error | shadow | host rule shadows a later hostssl rule |
| PGHBA015 | warning | shadow | Unreachable shadowed rule |
| PGHBA016 | warning | shadow | Exact duplicate rule |
| PGHBA017 | error | security | trust authentication on a remote connection |
| PGHBA018 | warning | security | trust authentication on a local connection |
| PGHBA019 | error | security | Cleartext password authentication |
| PGHBA020 | warning | security | Deprecated md5 authentication |
| PGHBA021 | warning | security | Non-TLS rule on a non-loopback address |
| PGHBA022 | warning | security | Overly broad client address |
| PGHBA023 | error | security | Superuser exposed on an overly broad address |
| PGHBA024 | warning | security | Replication exposed broadly |
| PGHBA025 | error | security | LDAP authentication without TLS |
| PGHBA026 | error | security | Inline secret in an authentication option |
| PGHBA027 | warning | security | ident authentication on a non-loopback address |
| PGHBA028 | warning | security | clientcert does not verify the certificate name |
| PGHBA029 | info | security | cert authentication omits clientcert=verify-full |
| PGHBA030 | info | hygiene | CRLF line endings |
| PGHBA031 | info | hygiene | Missing trailing newline |
| PGHBA032 | info | security | Address depends on DNS |

Shadowing is reported only when an earlier rule matches every connection the later rule matches. Partial overlap is not a finding. Connection types follow PostgreSQL: `host` covers every TCP record; `hostnogssenc` covers `hostssl` (TLS is not GSS encryption); `hostnossl` covers `hostgssenc` (GSS encryption is not TLS). `all` covers every database, user, and address. A supernet covers its subnets. `all` users or databases cover specific names. `+role` covers that role and not unknown members.

`PGHBA013` is an error because a dead `reject` fails open. `PGHBA014` is an error because an earlier `host` rule accepts the TLS clients a later `hostssl` rule was written to constrain.

## SARIF and GitHub code scanning

```yaml
- uses: actions/checkout@v4
- uses: dtolnay/rust-toolchain@stable
- run: cargo install --path . --locked
- run: pghbaguard check pg_hba.conf --format sarif --fail-on warning > pghbaguard.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: pghbaguard.sarif
```

In a composite step that only needs annotations:

```yaml
- run: pghbaguard check pg_hba.conf --format github --fail-on error
```

## GitHub Action

This repository ships a composite action in [`action.yml`](action.yml). From another workflow:

```yaml
- uses: actions/checkout@v4
- uses: hamarshehmhmd/pghbaguard@v0.1.0
  with:
    paths: pg_hba.conf
    fail-on: error
    format: github
```

`version: source` (the default) installs the action's checkout with Cargo. Set `version` to a tag such as `v0.1.0` to download the release binary instead. `ignore` is a comma-separated list of rule IDs. `no-includes: "true"` skips include directives.

## pre-commit

[`.pre-commit-hooks.yaml`](.pre-commit-hooks.yaml) defines a `rust` hook that builds this repo and runs `pghbaguard check`.

```yaml
repos:
  - repo: https://github.com/hamarshehmhmd/pghbaguard
    rev: v0.1.0
    hooks:
      - id: pghbaguard
```

The hook passes matching filenames to `pghbaguard check --fail-on=error`.

## Development

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for adding a rule. Security reports go through [SECURITY.md](SECURITY.md).

## License

MIT. Copyright Mohammad Hamarsheh. See [LICENSE](LICENSE).
