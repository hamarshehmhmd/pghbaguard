//! Offline first-match simulation of a PostgreSQL connection.
//!
//! Role membership and DNS are not available. `+role` matches only the role
//! itself, `samerole` matches only when the database name equals the user
//! name, and `samehost` / `samenet` match only loopback addresses and the
//! hostname `localhost`.

use crate::model::{
    format_names, regex_matches, AddressSpec, AuthMethod, ConnType, HbaRule, NameSpec, Transport,
};
use std::net::IpAddr;

/// A connection attempt to evaluate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Connection {
    pub conn_type: ConnType,
    pub database: String,
    pub user: String,
    pub address: Option<TargetAddr>,
}

/// Client address supplied to `pghbaguard test`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetAddr {
    Ip(IpAddr),
    Host(String),
}

impl TargetAddr {
    pub fn parse(text: &str) -> Self {
        match text.parse::<IpAddr>() {
            Ok(ip) => TargetAddr::Ip(ip),
            Err(_) => TargetAddr::Host(text.to_string()),
        }
    }

    pub fn as_str(&self) -> String {
        match self {
            TargetAddr::Ip(ip) => ip.to_string(),
            TargetAddr::Host(host) => host.clone(),
        }
    }
}

/// A rule, projected for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleView {
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub conn_type: ConnType,
    pub method: AuthMethod,
    pub options: Vec<(String, String)>,
    pub raw: String,
    pub address: String,
    pub databases: String,
    pub users: String,
}

impl RuleView {
    fn from_rule(rule: &HbaRule) -> Self {
        Self {
            file: rule.location.file.clone(),
            line: rule.location.line,
            column: rule.location.column,
            conn_type: rule.conn_type,
            method: rule.method,
            options: rule
                .options
                .iter()
                .map(|option| (option.key.clone(), option.value.clone()))
                .collect(),
            raw: rule.raw.clone(),
            address: rule
                .address
                .as_ref()
                .map(|address| address.to_string())
                .unwrap_or_else(|| "(none)".to_string()),
            databases: format_names(&rule.databases),
            users: format_names(&rule.users),
        }
    }
}

/// What PostgreSQL would do with this connection, ignoring the success of the
/// authentication method itself. `reject` and a miss are both denials.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow(RuleView),
    Reject(RuleView),
    DefaultDeny,
}

/// Result of walking `pg_hba.conf` in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Simulation {
    pub connection: Connection,
    pub decision: Decision,
    pub later_matches: Vec<RuleView>,
    pub notes: Vec<String>,
}

impl Simulation {
    pub fn method(&self) -> Option<AuthMethod> {
        match &self.decision {
            Decision::Allow(rule) | Decision::Reject(rule) => Some(rule.method),
            Decision::DefaultDeny => None,
        }
    }

    pub fn result_label(&self) -> &'static str {
        match self.decision {
            Decision::Allow(_) => "allow",
            Decision::Reject(_) => "reject",
            Decision::DefaultDeny => "default-deny",
        }
    }
}

/// Evaluate `rules` in file order.
pub fn simulate(rules: &[HbaRule], connection: &Connection) -> Simulation {
    let transport = connection.conn_type.simulated_transport();
    let mut matched = Vec::new();
    for rule in rules {
        if rule_matches(rule, connection, transport) {
            matched.push(RuleView::from_rule(rule));
        }
    }
    let decision = match matched.first().cloned() {
        Some(rule) if rule.method == AuthMethod::Reject => Decision::Reject(rule),
        Some(rule) => Decision::Allow(rule),
        None => Decision::DefaultDeny,
    };
    let later_matches = if matched.is_empty() {
        Vec::new()
    } else {
        matched.into_iter().skip(1).collect()
    };
    Simulation {
        notes: notes(rules, connection),
        connection: connection.clone(),
        decision,
        later_matches,
    }
}

fn rule_matches(rule: &HbaRule, connection: &Connection, transport: Transport) -> bool {
    if !rule.conn_type.matches_transport(transport) {
        return false;
    }
    if !names_match(
        &rule.databases,
        &connection.database,
        &connection.user,
        true,
    ) {
        return false;
    }
    if !names_match(&rule.users, &connection.user, &connection.database, false) {
        return false;
    }
    match (&rule.address, transport) {
        (None, Transport::Local) => true,
        (Some(_), Transport::Local) | (None, _) => false,
        (Some(address), _) => match &connection.address {
            Some(target) => address_matches(address, target),
            None => false,
        },
    }
}

fn names_match(specs: &[NameSpec], name: &str, other: &str, database_field: bool) -> bool {
    specs
        .iter()
        .any(|spec| name_matches(spec, name, other, database_field))
}

fn name_matches(spec: &NameSpec, name: &str, other: &str, database_field: bool) -> bool {
    match spec {
        NameSpec::All => true,
        NameSpec::Exact(exact) => exact == name,
        NameSpec::Group(group) => !database_field && group == name,
        NameSpec::Regex(pattern) => regex_matches(pattern, name),
        NameSpec::SameUser | NameSpec::SameRole => {
            database_field && name == other && name != "replication"
        }
        NameSpec::Replication => database_field && name == "replication",
    }
}

fn address_matches(spec: &AddressSpec, target: &TargetAddr) -> bool {
    match (spec, target) {
        (AddressSpec::All, _) => true,
        (AddressSpec::Cidr(cidr), TargetAddr::Ip(ip)) => cidr.contains_ip(*ip),
        (AddressSpec::Cidr(_), TargetAddr::Host(_)) => false,
        (AddressSpec::Hostname(host), TargetAddr::Host(name)) => host.eq_ignore_ascii_case(name),
        (AddressSpec::Hostname(_), TargetAddr::Ip(_)) => false,
        (AddressSpec::DomainSuffix(suffix), TargetAddr::Host(name)) => {
            let name = name.to_ascii_lowercase();
            let suffix = suffix.to_ascii_lowercase();
            name.ends_with(&format!(".{suffix}"))
        }
        (AddressSpec::DomainSuffix(_), TargetAddr::Ip(_)) => false,
        (AddressSpec::SameHost | AddressSpec::SameNet, TargetAddr::Ip(ip)) => ip.is_loopback(),
        (AddressSpec::SameHost | AddressSpec::SameNet, TargetAddr::Host(name)) => {
            name.eq_ignore_ascii_case("localhost")
        }
    }
}

fn notes(rules: &[HbaRule], connection: &Connection) -> Vec<String> {
    let mut notes = Vec::new();
    if rules.iter().any(|rule| {
        rule.users
            .iter()
            .any(|spec| matches!(spec, NameSpec::Group(_)))
    }) {
        notes.push(
            "role membership is unknown offline; +role matches only the role itself".to_string(),
        );
    }
    if rules.iter().any(|rule| {
        rule.databases
            .iter()
            .any(|spec| matches!(spec, NameSpec::SameRole))
    }) {
        notes.push(
            "samerole matches only when the database name equals the user name; other memberships are unknown offline"
                .to_string(),
        );
    }
    if rules.iter().any(|rule| {
        matches!(
            rule.address,
            Some(AddressSpec::SameHost | AddressSpec::SameNet)
        )
    }) {
        notes.push(
            "samehost and samenet match only loopback addresses and localhost; server interfaces are unknown offline"
                .to_string(),
        );
    }
    let dns_rule = rules
        .iter()
        .any(|rule| rule.address.as_ref().is_some_and(AddressSpec::uses_dns));
    if dns_rule && matches!(connection.address, Some(TargetAddr::Ip(_))) {
        notes.push(
            "hostname and domain rules were not compared to this IP address because pghbaguard does not perform DNS lookups"
                .to_string(),
        );
    }
    if matches!(&connection.address, Some(TargetAddr::Host(name)) if name.eq_ignore_ascii_case("localhost"))
    {
        notes.push(
            "localhost is matched as a hostname; pass 127.0.0.1 or ::1 to test CIDR rules"
                .to_string(),
        );
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{analyze_source, ParseOptions};
    use std::path::Path;

    fn rules(source: &str) -> Vec<HbaRule> {
        let text = if source.ends_with('\n') {
            source.to_string()
        } else {
            format!("{source}\n")
        };
        analyze_source(Path::new("pg_hba.conf"), &text, &ParseOptions::default()).rules
    }

    fn conn(kind: &str, db: &str, user: &str, address: Option<&str>) -> Connection {
        Connection {
            conn_type: ConnType::parse(kind).unwrap(),
            database: db.to_string(),
            user: user.to_string(),
            address: address.map(TargetAddr::parse),
        }
    }

    #[test]
    fn first_match_allow_reject_and_default_deny() {
        let loaded = rules(
            "\
host all all 10.0.0.0/8 scram-sha-256
host all all 10.1.0.0/16 reject
hostssl app app 10.1.0.0/16 cert
host app bob 192.168.0.0/16 md5
",
        );
        let allow = simulate(&loaded, &conn("host", "app", "app", Some("10.1.0.4")));
        assert_eq!(allow.result_label(), "allow");
        assert_eq!(allow.method(), Some(AuthMethod::ScramSha256));
        assert_eq!(allow.later_matches.len(), 1);
        assert_eq!(allow.later_matches[0].method, AuthMethod::Reject);

        let tls = simulate(&loaded, &conn("hostssl", "app", "app", Some("10.1.0.4")));
        assert_eq!(tls.later_matches.len(), 2);
        assert_eq!(tls.later_matches[1].method, AuthMethod::Cert);

        let plain_misses_ssl = simulate(&loaded, &conn("host", "app", "bob", Some("192.168.1.9")));
        assert_eq!(plain_misses_ssl.method(), Some(AuthMethod::Md5));

        let denied = simulate(&loaded, &conn("host", "nope", "nope", Some("11.0.0.1")));
        assert!(matches!(denied.decision, Decision::DefaultDeny));

        let gss = simulate(
            &rules(
                "hostnossl all all 10.0.0.0/8 scram-sha-256\nhostgssenc all all 10.0.0.0/8 gss\n",
            ),
            &conn("hostgssenc", "app", "app", Some("10.0.0.8")),
        );
        assert_eq!(gss.method(), Some(AuthMethod::ScramSha256));
        assert_eq!(gss.later_matches[0].method, AuthMethod::Gss);
    }

    #[test]
    fn names_regex_group_sameuser_and_domain() {
        let loaded = rules(
            "\
local sameuser all peer
local all +admins peer
host /app_.*/ all .example.com scram-sha-256
host all all db.example.com reject
",
        );
        let same = simulate(&loaded, &conn("local", "alice", "alice", None));
        assert_eq!(same.method(), Some(AuthMethod::Peer));
        assert_eq!(same.later_matches.len(), 0);

        let other = simulate(&loaded, &conn("local", "db", "alice", None));
        assert_eq!(other.method(), None);

        let group = simulate(&loaded, &conn("local", "db", "admins", None));
        assert_eq!(group.method(), Some(AuthMethod::Peer));
        assert!(group.notes.iter().any(|note| note.contains("+role")));

        let regex = simulate(
            &loaded,
            &conn("host", "app_api", "bob", Some("api.example.com")),
        );
        assert_eq!(regex.method(), Some(AuthMethod::ScramSha256));

        let exact_host = simulate(
            &loaded,
            &conn("host", "other", "bob", Some("db.example.com")),
        );
        assert_eq!(exact_host.method(), Some(AuthMethod::Reject));

        let suffix_miss = simulate(
            &loaded,
            &conn("host", "app_api", "bob", Some("example.com")),
        );
        assert!(matches!(suffix_miss.decision, Decision::DefaultDeny));

        let ip_skips_dns = simulate(&loaded, &conn("host", "app_api", "bob", Some("10.0.0.1")));
        assert!(matches!(ip_skips_dns.decision, Decision::DefaultDeny));
        assert!(ip_skips_dns.notes.iter().any(|note| note.contains("DNS")));
    }

    #[test]
    fn replication_is_not_sameuser() {
        let loaded = rules("host sameuser all 10.0.0.0/8 scram-sha-256\nhost replication repl 10.0.0.0/8 scram-sha-256\n");
        let sameuser_skips_replication = simulate(
            &loaded,
            &conn("host", "replication", "replication", Some("10.1.0.1")),
        );
        assert!(matches!(
            sameuser_skips_replication.decision,
            Decision::DefaultDeny
        ));
        let replication = simulate(
            &loaded,
            &conn("host", "replication", "repl", Some("10.1.0.1")),
        );
        match replication.decision {
            Decision::Allow(rule) => assert_eq!(rule.line, 2),
            other => panic!("expected the replication rule, got {other:?}"),
        }
    }
}
