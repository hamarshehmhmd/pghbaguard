//! Lint rules that run after a file has been parsed.
//!
//! Syntax findings that refuse a line are produced while parsing. This module
//! covers security findings and turns shadow analysis into diagnostics.

pub mod catalog;
pub mod hygiene;
pub mod security;
pub mod syntax;

pub use catalog::RULES;

use crate::model::{Finding, HbaRule};
use crate::rules::catalog::{emit, with_related};
use crate::shadow::{analyze, ShadowClass};

/// Security and shadow findings for rules PostgreSQL would load.
pub fn lint_rules(rules: &[HbaRule]) -> Vec<Finding> {
    let mut findings = security::check_rules(rules);
    findings.extend(shadow_findings(rules));
    findings
}

fn shadow_findings(rules: &[HbaRule]) -> Vec<Finding> {
    analyze(rules)
        .into_iter()
        .map(|hit| {
            let later = &rules[hit.later];
            let earlier = &rules[hit.earlier];
            let where_earlier = format!("{}:{}", earlier.location.file, earlier.location.line);
            let (id, message) = match hit.class {
                ShadowClass::DeadReject => (
                    "PGHBA013",
                    format!(
                        "reject rule is unreachable; earlier permissive rule at {where_earlier} matches every connection this rule would match"
                    ),
                ),
                ShadowClass::TlsBypass => (
                    "PGHBA014",
                    format!(
                        "earlier host rule at {where_earlier} matches these TLS clients, so this hostssl rule never runs"
                    ),
                ),
                ShadowClass::Shadowed => (
                    "PGHBA015",
                    format!(
                        "rule is unreachable; earlier rule at {where_earlier} matches every connection this rule would match"
                    ),
                ),
                ShadowClass::Duplicate => (
                    "PGHBA016",
                    format!("exact duplicate of the rule at {where_earlier}"),
                ),
            };
            with_related(
                emit(
                    id,
                    &later.location.file,
                    later.location.line,
                    later.location.column,
                    &later.raw,
                    message,
                ),
                &earlier.location.file,
                earlier.location.line,
                "earlier rule",
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lint_source, LintOptions};
    use std::fs;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn lint(source: &str) -> Vec<Finding> {
        lint_source(Path::new("pg_hba.conf"), source, &LintOptions::default())
    }

    fn has(source: &str, id: &str) -> bool {
        lint(source).iter().any(|finding| finding.rule_id == id)
    }

    fn temp_dir() -> std::path::PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "pghbaguard-rules-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn catalog_ids_are_stable_and_documented() {
        assert_eq!(RULES.len(), 32);
        for (index, rule) in RULES.iter().enumerate() {
            assert_eq!(rule.id, format!("PGHBA{:03}", index + 1));
            assert!(!rule.title.is_empty());
            assert!(!rule.description.is_empty());
            assert!(!rule.help.is_empty());
        }
        let readme = include_str!("../../README.md");
        for rule in RULES {
            assert!(readme.contains(rule.id), "README is missing {}", rule.id);
            assert!(
                readme.contains(rule.title),
                "README is missing title {}",
                rule.title
            );
        }
    }

    #[test]
    fn every_builtin_rule_fires() {
        assert!(has("foo all all trust\n", "PGHBA001"));
        assert!(has("local all all\n", "PGHBA002"));
        assert!(has("local all all 127.0.0.1/32 trust\n", "PGHBA003"));
        assert!(has("host all all not_an_ip/24 scram-sha-256\n", "PGHBA004"));
        assert!(has("host all all 10.1.2.15/24 scram-sha-256\n", "PGHBA005"));
        assert!(has(
            "host all all 10.0.0.0 255.0.255.0 scram-sha-256\n",
            "PGHBA006"
        ));
        assert!(has("host all all 10.0.0.0/8 notareal\n", "PGHBA007"));
        assert!(has("host all all 10.0.0.0/8 peer\n", "PGHBA008"));
        assert!(has(
            "host all all 10.0.0.0/8 scram-sha-256 nope=1\n",
            "PGHBA009"
        ));
        assert!(has("local all all peer \"unclosed\n", "PGHBA010"));

        let dir = temp_dir();
        let cycle_a = dir.join("a.conf");
        let cycle_b = dir.join("b.conf");
        fs::write(&cycle_a, "include b.conf\n").unwrap();
        fs::write(&cycle_b, "include a.conf\nlocal all all peer\n").unwrap();
        let cycle = crate::lint_path(&cycle_a, &LintOptions::default()).unwrap();
        assert!(cycle.iter().any(|finding| finding.rule_id == "PGHBA011"));

        assert!(has(
            "include definitely-missing-pghbaguard-target.conf\n",
            "PGHBA012"
        ));
        assert!(has(
            "\
host books bob 10.2.0.0/24 scram-sha-256
host books bob 10.2.0.0/24 reject
",
            "PGHBA013"
        ));
        assert!(has(
            "\
host app app 10.0.0.0/8 scram-sha-256
hostssl app app 10.1.0.0/16 scram-sha-256
",
            "PGHBA014"
        ));
        assert!(has(
            "\
host dogs dave 10.4.0.0/24 scram-sha-256
host dogs dave 10.4.0.0/24 md5
",
            "PGHBA015"
        ));
        assert!(has(
            "\
host cats carol 10.3.0.0/24 scram-sha-256
host cats carol 10.3.0.0/24 scram-sha-256
",
            "PGHBA016"
        ));
        assert!(has("host all app 10.1.0.0/24 trust\n", "PGHBA017"));
        assert!(has("local all all trust\n", "PGHBA018"));
        assert!(has("hostnossl app bob 10.3.0.0/24 password\n", "PGHBA019"));
        assert!(has("host db postgres 10.2.0.0/24 md5\n", "PGHBA020"));
        assert!(has("host app app 10.8.0.0/24 scram-sha-256\n", "PGHBA021"));
        assert!(has(
            "hostssl all heidi 0.0.0.0/0 scram-sha-256\n",
            "PGHBA022"
        ));
        assert!(has(
            "hostssl app postgres 0.0.0.0/0 scram-sha-256\n",
            "PGHBA023"
        ));
        assert!(has(
            "host replication repl 10.9.0.0/24 scram-sha-256\n",
            "PGHBA024"
        ));
        assert!(has(
            "hostssl app frank 10.7.0.0/24 ldap ldapserver=ldap.example.com ldapprefix=\"uid=\" ldapsuffix=\",dc=example,dc=com\"\n",
            "PGHBA025"
        ));
        assert!(has(
            "hostssl app grace 10.8.8.0/24 ldap ldapserver=ldap.example.com ldapprefix=\"uid=\" ldapsuffix=\",dc=example,dc=com\" ldaptls=1 ldapbindpasswd=s3cret\n",
            "PGHBA026"
        ));
        assert!(has("host app carol 10.4.0.0/24 ident\n", "PGHBA027"));
        assert!(has(
            "hostssl app dave 10.5.0.0/24 cert clientcert=verify-ca\n",
            "PGHBA028"
        ));
        assert!(has("hostssl app eve 10.6.0.0/24 cert\n", "PGHBA029"));
        assert!(has("local all all peer\r\n", "PGHBA030"));
        assert!(has("local all all peer", "PGHBA031"));
        assert!(has(
            "hostssl all all db.example.com scram-sha-256\n",
            "PGHBA032"
        ));
    }

    #[test]
    fn secure_baseline_has_no_findings() {
        let source = include_str!("../../tests/fixtures/secure.conf");
        assert!(
            lint(source).is_empty(),
            "unexpected findings: {:?}",
            lint(source)
                .iter()
                .map(|finding| (finding.rule_id, finding.message.clone()))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn ignored_rules_are_dropped() {
        let mut opts = LintOptions::default();
        opts.ignore.insert("PGHBA018".to_string());
        let findings = lint_source(Path::new("pg_hba.conf"), "local all all trust\n", &opts);
        assert!(findings.iter().all(|finding| finding.rule_id != "PGHBA018"));
    }
}
