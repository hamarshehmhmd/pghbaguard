//! Security and CIS-style checks on rules PostgreSQL would load.

use crate::model::{
    spec_matches_literal, AddressSpec, AuthMethod, ConnType, Finding, HbaRule, NameSpec,
};
use crate::rules::catalog::emit;

pub fn check_rules(rules: &[HbaRule]) -> Vec<Finding> {
    rules.iter().flat_map(check_rule).collect()
}

fn check_rule(rule: &HbaRule) -> Vec<Finding> {
    let mut findings = Vec::new();
    if rule.method.is_permissive() {
        findings.extend(permissive(rule));
    }
    if rule.address.as_ref().is_some_and(AddressSpec::uses_dns) {
        let address = rule
            .address
            .as_ref()
            .map(|addr| addr.to_string())
            .unwrap_or_default();
        findings.push(at_address(
            rule,
            "PGHBA032",
            format!("address {address} depends on DNS"),
        ));
    }
    findings
}

fn permissive(rule: &HbaRule) -> Vec<Finding> {
    let mut findings = Vec::new();
    match rule.method {
        AuthMethod::Trust if rule.conn_type == ConnType::Local => {
            findings.push(at_method(
                rule,
                "PGHBA018",
                "trust authentication on a local connection",
            ));
        }
        AuthMethod::Trust => {
            findings.push(at_method(
                rule,
                "PGHBA017",
                "trust authentication on a remote connection",
            ));
        }
        AuthMethod::Password => {
            let detail = if matches!(rule.conn_type, ConnType::HostSsl | ConnType::HostGssEnc) {
                "the password is still sent in cleartext to the server"
            } else {
                "the password is exposed on a connection that is not using TLS or GSS encryption"
            };
            findings.push(at_method(
                rule,
                "PGHBA019",
                format!("cleartext password authentication; {detail}"),
            ));
        }
        AuthMethod::Md5 => {
            findings.push(at_method(
                rule,
                "PGHBA020",
                "md5 authentication is deprecated; use scram-sha-256",
            ));
        }
        _ => {}
    }

    if matches!(rule.conn_type, ConnType::Host | ConnType::HostNoSsl) {
        if let Some(address) = &rule.address {
            if !address.is_local_client() {
                findings.push(at_address(
                    rule,
                    "PGHBA021",
                    format!(
                        "non-TLS {} rule on non-loopback address {address}",
                        rule.conn_type
                    ),
                ));
            }
        }
    }

    if let Some(address) = &rule.address {
        if address.is_overly_broad() {
            if rule.databases.iter().any(is_all_spec) || rule.users.iter().any(is_all_spec) {
                findings.push(at_address(
                    rule,
                    "PGHBA022",
                    format!(
                        "overly broad address {address} combined with all databases or all users"
                    ),
                ));
            }
            if grants_postgres(&rule.users) {
                findings.push(at_address(
                    rule,
                    "PGHBA023",
                    format!(
                        "overly broad address {address} grants access to the postgres superuser"
                    ),
                ));
            }
        }
    }

    if replication_exposed(rule) {
        findings.push(at_address(
            rule,
            "PGHBA024",
            "replication is exposed broadly by this rule",
        ));
    }

    if rule.method == AuthMethod::Ldap && !ldap_uses_tls(&rule.options) {
        findings.push(at_method(
            rule,
            "PGHBA025",
            "ldap authentication does not require TLS",
        ));
    }

    for option in &rule.options {
        if is_secret_key(&option.key) && !option.value.is_empty() {
            findings.push(emit(
                "PGHBA026",
                &rule.location.file,
                rule.location.line,
                option.column,
                &rule.raw,
                format!("inline secret in option \"{}\"", option.key),
            ));
        }
    }

    if rule.method == AuthMethod::Ident && rule.conn_type.is_tcp() {
        if let Some(address) = &rule.address {
            if !address.is_local_client() {
                findings.push(at_method(
                    rule,
                    "PGHBA027",
                    format!("ident authentication on non-loopback address {address}"),
                ));
            }
        }
    }

    if rule.option("clientcert") == Some("verify-ca") {
        let column = rule
            .options
            .iter()
            .find(|option| option.key == "clientcert")
            .map(|option| option.column)
            .unwrap_or(rule.method_column);
        findings.push(emit(
            "PGHBA028",
            &rule.location.file,
            rule.location.line,
            column,
            &rule.raw,
            "clientcert=verify-ca does not check the certificate name; use verify-full",
        ));
    }

    if rule.method == AuthMethod::Cert
        && rule.option("clientcert") != Some("verify-full")
        && rule.option("clientcert") != Some("verify-ca")
    {
        findings.push(at_method(
            rule,
            "PGHBA029",
            "cert authentication does not set clientcert=verify-full",
        ));
    }

    findings
}

fn replication_exposed(rule: &HbaRule) -> bool {
    if !allows_replication(&rule.databases) {
        return false;
    }
    let wide = rule
        .address
        .as_ref()
        .is_some_and(AddressSpec::is_overly_broad);
    let remote = rule.conn_type.is_tcp()
        && rule
            .address
            .as_ref()
            .is_some_and(|address| !address.is_local_client());
    let all_users_remote = rule.users.iter().any(is_all_spec) && remote;
    let non_tls_remote = matches!(rule.conn_type, ConnType::Host | ConnType::HostNoSsl) && remote;
    wide || all_users_remote || non_tls_remote
}

fn allows_replication(databases: &[NameSpec]) -> bool {
    databases.iter().any(|spec| match spec {
        NameSpec::All | NameSpec::Replication => true,
        NameSpec::Exact(name) => name == "replication",
        NameSpec::Regex(pattern) => {
            crate::model::regex_is_universal(pattern)
                || crate::model::regex_matches(pattern, "replication")
        }
        _ => false,
    })
}

fn grants_postgres(users: &[NameSpec]) -> bool {
    users
        .iter()
        .any(|spec| is_all_spec(spec) || spec_matches_literal(spec, "postgres"))
}

fn is_all_spec(spec: &NameSpec) -> bool {
    match spec {
        NameSpec::All => true,
        NameSpec::Regex(pattern) => crate::model::regex_is_universal(pattern),
        _ => false,
    }
}

fn ldap_uses_tls(options: &[crate::model::AuthOption]) -> bool {
    let value = |key: &str| {
        options
            .iter()
            .find(|option| option.key == key)
            .map(|option| option.value.as_str())
    };
    if let Some(url) = value("ldapurl") {
        if url.to_ascii_lowercase().starts_with("ldaps://") {
            return true;
        }
    }
    if let Some(scheme) = value("ldapscheme") {
        if scheme.eq_ignore_ascii_case("ldaps") {
            return true;
        }
    }
    if let Some(tls) = value("ldaptls") {
        return matches!(
            tls.to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        );
    }
    false
}

fn is_secret_key(key: &str) -> bool {
    matches!(key, "ldapbindpasswd" | "radiussecrets")
        || key.contains("passwd")
        || key.contains("password")
        || key.contains("secret")
}

fn at_method(rule: &HbaRule, id: &str, message: impl Into<String>) -> Finding {
    emit(
        id,
        &rule.location.file,
        rule.location.line,
        rule.method_column,
        &rule.raw,
        message,
    )
}

fn at_address(rule: &HbaRule, id: &str, message: impl Into<String>) -> Finding {
    emit(
        id,
        &rule.location.file,
        rule.location.line,
        rule.address_column.unwrap_or(rule.location.column),
        &rule.raw,
        message,
    )
}
