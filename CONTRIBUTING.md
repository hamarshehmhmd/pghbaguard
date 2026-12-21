# Contributing

Thanks for looking at pghbaguard. Bug reports and rule ideas are welcome. Please open a draft only when the change is ready for review.

## Setup

Rust 1.80 or newer:

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

Do not add `unsafe`. The crates `forbid` it.

## Adding a rule

Stable IDs are not reused and are not renumbered. The next rule is `PGHBA033`.

1. Add a `RuleMeta` entry in `src/rules/catalog.rs` with severity, category, title, description, and help.
2. Emit it from the parser, `src/rules/security.rs`, or `src/rules/mod.rs`.
3. Add a unit test that the ID fires, and a case that a clean file does not fire it.
4. Add the ID and title to the rule table in `README.md`. `catalog_ids_are_stable_and_documented` fails when the README drifts.

Shadow findings must be true subsumption: an earlier rule matches every connection the later rule matches. Partial overlap is not a finding.

## Parser changes

Match PostgreSQL 14–17 load behavior. A line the server would ignore should be a syntax finding and should not participate in shadowing or `test`. Include paths are relative to the file that contains the directive.

## Commit messages

Use a short imperative subject, for example `Flag ldap without TLS as PGHBA025`.
