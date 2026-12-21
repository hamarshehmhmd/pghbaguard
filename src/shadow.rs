//! First-match-wins subsumption.
//!
//! A later rule is unreachable when an earlier rule matches every connection
//! the later rule matches. Partial overlap is not reported: PostgreSQL still
//! uses the later rule for connections the earlier rule missed.

use crate::model::{
    regex_is_universal, regex_matches, AddressSpec, AuthMethod, AuthOption, ConnType, HbaRule,
    NameSpec,
};

/// Why a later rule cannot be reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowClass {
    /// A permissive rule already matches every connection this `reject` would match.
    DeadReject,
    /// A `host` rule accepts the TLS clients a later `hostssl` rule was meant to gate.
    TlsBypass,
    /// The later rule is covered by an earlier rule.
    Shadowed,
    /// Match criteria, method, and options are the same as an earlier rule.
    Duplicate,
}

/// One unreachable rule and the earlier rule that covers it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowHit {
    pub class: ShadowClass,
    pub earlier: usize,
    pub later: usize,
}

/// Earliest covering rule wins, matching PostgreSQL's scan order.
pub fn analyze(rules: &[HbaRule]) -> Vec<ShadowHit> {
    let mut hits = Vec::new();
    for (later_index, later) in rules.iter().enumerate() {
        let Some(earlier_index) = rules[..later_index]
            .iter()
            .position(|earlier| subsumes(earlier, later))
        else {
            continue;
        };
        let earlier = &rules[earlier_index];
        let class = if is_duplicate(earlier, later) {
            ShadowClass::Duplicate
        } else if later.method == AuthMethod::Reject && earlier.method.is_permissive() {
            ShadowClass::DeadReject
        } else if earlier.conn_type == ConnType::Host
            && later.conn_type == ConnType::HostSsl
            && earlier.method.is_permissive()
        {
            ShadowClass::TlsBypass
        } else {
            ShadowClass::Shadowed
        };
        hits.push(ShadowHit {
            class,
            earlier: earlier_index,
            later: later_index,
        });
    }
    hits
}

/// Every connection that matches `later` also matches `earlier`.
pub fn subsumes(earlier: &HbaRule, later: &HbaRule) -> bool {
    type_subsumes(earlier.conn_type, later.conn_type)
        && list_subsumes(&earlier.databases, &later.databases)
        && list_subsumes(&earlier.users, &later.users)
        && address_subsumes(&earlier.address, &later.address)
}

pub fn is_duplicate(earlier: &HbaRule, later: &HbaRule) -> bool {
    earlier.conn_type == later.conn_type
        && earlier.method == later.method
        && same_options(&earlier.options, &later.options)
        && subsumes(earlier, later)
        && subsumes(later, earlier)
}

fn type_subsumes(earlier: ConnType, later: ConnType) -> bool {
    match (earlier, later) {
        _ if earlier == later => true,
        (ConnType::Local, _) | (_, ConnType::Local) => false,
        // `host` matches SSL, non-SSL, GSS, and plain TCP.
        (ConnType::Host, _) => true,
        // SSL is not GSSAPI encryption, so `hostnogssenc` covers `hostssl`.
        (ConnType::HostNoGssEnc, ConnType::HostSsl) => true,
        // GSSAPI encryption is not SSL, so `hostnossl` covers `hostgssenc`.
        (ConnType::HostNoSsl, ConnType::HostGssEnc) => true,
        _ => false,
    }
}

fn list_subsumes(earlier: &[NameSpec], later: &[NameSpec]) -> bool {
    !later.is_empty()
        && later.iter().all(|item| {
            earlier
                .iter()
                .any(|candidate| spec_subsumes(candidate, item))
        })
}

fn spec_subsumes(earlier: &NameSpec, later: &NameSpec) -> bool {
    match earlier {
        NameSpec::All => true,
        NameSpec::SameUser => matches!(later, NameSpec::SameUser),
        NameSpec::SameRole => matches!(later, NameSpec::SameRole),
        NameSpec::Replication => matches!(later, NameSpec::Replication),
        NameSpec::Exact(name) => matches!(later, NameSpec::Exact(other) if name == other),
        NameSpec::Group(group) => match later {
            NameSpec::Group(other) => group == other,
            NameSpec::Exact(name) => group == name,
            _ => false,
        },
        NameSpec::Regex(pattern) => {
            if regex_is_universal(pattern) {
                return true;
            }
            match later {
                NameSpec::Regex(other) => pattern == other,
                NameSpec::Exact(name) | NameSpec::Group(name) => regex_matches(pattern, name),
                NameSpec::Replication => regex_matches(pattern, "replication"),
                _ => false,
            }
        }
    }
}

fn address_subsumes(earlier: &Option<AddressSpec>, later: &Option<AddressSpec>) -> bool {
    match (earlier, later) {
        (None, None) => true,
        (Some(earlier), Some(later)) => addr_subsumes(earlier, later),
        _ => false,
    }
}

fn addr_subsumes(earlier: &AddressSpec, later: &AddressSpec) -> bool {
    match earlier {
        AddressSpec::All => true,
        AddressSpec::SameNet => {
            matches!(later, AddressSpec::SameNet | AddressSpec::SameHost)
        }
        AddressSpec::SameHost => matches!(later, AddressSpec::SameHost),
        AddressSpec::Cidr(cidr) => match later {
            AddressSpec::Cidr(other) => cidr.contains_cidr(*other),
            _ => false,
        },
        AddressSpec::Hostname(host) => match later {
            AddressSpec::Hostname(other) => host.eq_ignore_ascii_case(other),
            _ => false,
        },
        AddressSpec::DomainSuffix(suffix) => match later {
            AddressSpec::DomainSuffix(other) => {
                let suffix = suffix.to_ascii_lowercase();
                let other = other.to_ascii_lowercase();
                other == suffix || other.ends_with(&format!(".{suffix}"))
            }
            AddressSpec::Hostname(host) => {
                let host = host.to_ascii_lowercase();
                let suffix = suffix.to_ascii_lowercase();
                host.ends_with(&format!(".{suffix}"))
            }
            _ => false,
        },
    }
}

fn same_options(earlier: &[AuthOption], later: &[AuthOption]) -> bool {
    if earlier.len() != later.len() {
        return false;
    }
    let mut left: Vec<(&str, &str)> = earlier
        .iter()
        .map(|option| (option.key.as_str(), option.value.as_str()))
        .collect();
    let mut right: Vec<(&str, &str)> = later
        .iter()
        .map(|option| (option.key.as_str(), option.value.as_str()))
        .collect();
    left.sort_unstable();
    right.sort_unstable();
    left == right
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{analyze_source, ParseOptions};
    use std::path::Path;

    fn parsed(source: &str) -> Vec<HbaRule> {
        let text = if source.ends_with('\n') {
            source.to_string()
        } else {
            format!("{source}\n")
        };
        analyze_source(
            Path::new("pg_hba.conf"),
            &text,
            &ParseOptions {
                follow_includes: false,
            },
        )
        .rules
    }

    #[test]
    fn host_subsumes_each_tcp_variant() {
        let rules = parsed(
            "\
host all all 10.0.0.0/8 scram-sha-256
hostssl all all 10.1.0.0/16 scram-sha-256
hostnossl all all 10.1.0.0/16 scram-sha-256
hostgssenc all all 10.1.0.0/16 scram-sha-256
hostnogssenc all all 10.1.0.0/16 scram-sha-256
",
        );
        assert!(subsumes(&rules[0], &rules[1]));
        assert!(subsumes(&rules[0], &rules[2]));
        assert!(subsumes(&rules[0], &rules[3]));
        assert!(subsumes(&rules[0], &rules[4]));
        assert!(!subsumes(&rules[1], &rules[0]));
    }

    #[test]
    fn gss_and_ssl_cross_coverage() {
        let rules = parsed(
            "\
hostnogssenc all all 10.0.0.0/8 scram-sha-256
hostssl app app 10.1.0.0/16 scram-sha-256
hostnossl all all 10.0.0.0/8 scram-sha-256
hostgssenc app app 10.1.0.0/16 scram-sha-256
",
        );
        assert!(subsumes(&rules[0], &rules[1]));
        assert!(!subsumes(&rules[0], &rules[3]));
        assert!(subsumes(&rules[2], &rules[3]));
        assert!(!subsumes(&rules[2], &rules[1]));
    }

    #[test]
    fn names_addresses_and_duplicates() {
        let rules = parsed(
            "\
host all all 0.0.0.0/0 scram-sha-256
host app alice 10.1.0.0/16 scram-sha-256
host app alice 10.1.0.0/16 scram-sha-256
host app +admins 10.2.0.0/24 scram-sha-256
host app admins 10.2.0.0/24 scram-sha-256
host sameuser all samenet scram-sha-256
host sameuser all samehost scram-sha-256
host all all .example.com scram-sha-256
host all all db.example.com scram-sha-256
host all all 192.168.0.0 255.255.0.0 scram-sha-256
host all all 192.168.1.0/24 scram-sha-256
",
        );
        assert!(subsumes(&rules[0], &rules[1]));
        assert!(is_duplicate(&rules[1], &rules[2]));
        assert!(subsumes(&rules[3], &rules[4]));
        assert!(!subsumes(&rules[4], &rules[3]));
        assert!(subsumes(&rules[5], &rules[6]));
        assert!(!subsumes(&rules[6], &rules[5]));
        assert!(subsumes(&rules[7], &rules[8]));
        assert!(subsumes(&rules[9], &rules[10]));
        assert!(!subsumes(&rules[10], &rules[9]));
    }

    #[test]
    fn specific_rule_before_broad_rule_is_reachable() {
        let rules = parsed(
            "\
hostssl app app 10.1.1.0/24 scram-sha-256
host app app 10.0.0.0/8 scram-sha-256
",
        );
        assert!(analyze(&rules).is_empty());
    }

    #[test]
    fn classifies_reject_tls_duplicate_and_shadow() {
        let rules = parsed(
            "\
host app app 10.0.0.0/8 scram-sha-256
hostssl app app 10.1.0.0/16 scram-sha-256
host books bob 10.2.0.0/24 scram-sha-256
host books bob 10.2.0.0/24 reject
host cats carol 10.3.0.0/24 scram-sha-256
host cats carol 10.3.0.0/24 scram-sha-256
host dogs dave 10.4.0.0/24 scram-sha-256
host dogs dave 10.4.0.0/24 md5
",
        );
        let hits = analyze(&rules);
        assert_eq!(
            hits.iter().map(|hit| hit.class).collect::<Vec<_>>(),
            vec![
                ShadowClass::TlsBypass,
                ShadowClass::DeadReject,
                ShadowClass::Duplicate,
                ShadowClass::Shadowed,
            ]
        );
    }
}
