//! Method and option checks that cause PostgreSQL to reject a line at load.

use crate::model::{AuthMethod, ConnType, Finding, HbaRule};
use crate::rules::catalog::emit;

/// Findings that mean the line would not be loaded. Empty means the rule is usable.
pub fn validate(rule: &HbaRule) -> Vec<Finding> {
    if let Some(finding) = method_type_conflict(rule) {
        return vec![finding];
    }
    let mut findings = Vec::new();
    let mut seen = Vec::<&str>::new();
    for option in &rule.options {
        if seen.iter().any(|key| *key == option.key) {
            findings.push(option_finding(
                rule,
                option.column,
                format!("duplicate authentication option \"{}\"", option.key),
            ));
            continue;
        }
        seen.push(option.key.as_str());
        if !option_allowed(rule, option.key.as_str()) {
            let message = if option.key == "clientcert" {
                "clientcert is only valid on hostssl records".to_string()
            } else {
                format!(
                    "option \"{}\" is not valid for {} authentication",
                    option.key,
                    rule.method.as_str()
                )
            };
            findings.push(option_finding(rule, option.column, message));
            continue;
        }
        if let Some(message) = invalid_value(option.key.as_str(), option.value.as_str()) {
            findings.push(option_finding(rule, option.column, message));
        }
    }
    if findings.is_empty() {
        findings.extend(structure(rule));
    }
    findings
}

fn method_type_conflict(rule: &HbaRule) -> Option<Finding> {
    let message = if rule.method == AuthMethod::Peer && rule.conn_type != ConnType::Local {
        "peer authentication is only valid for local connections"
    } else if rule.method == AuthMethod::Cert && rule.conn_type != ConnType::HostSsl {
        "cert authentication is only valid for hostssl connections"
    } else {
        return None;
    };
    Some(emit(
        "PGHBA008",
        &rule.location.file,
        rule.location.line,
        rule.method_column,
        &rule.raw,
        message,
    ))
}

fn option_allowed(rule: &HbaRule, key: &str) -> bool {
    if key == "clientcert" && rule.conn_type == ConnType::HostSsl {
        return true;
    }
    allowed_keys(rule.method)
        .iter()
        .any(|candidate| *candidate == key)
}

fn allowed_keys(method: AuthMethod) -> &'static [&'static str] {
    match method {
        AuthMethod::Trust
        | AuthMethod::Reject
        | AuthMethod::ScramSha256
        | AuthMethod::Md5
        | AuthMethod::Password
        | AuthMethod::Bsd => &[],
        AuthMethod::Gss => &["include_realm", "krb_realm", "map"],
        AuthMethod::Sspi => &["include_realm", "compat_realm", "upn_username", "map"],
        AuthMethod::Ident | AuthMethod::Peer => &["map"],
        AuthMethod::Ldap => &[
            "ldapserver",
            "ldapport",
            "ldapscheme",
            "ldaptls",
            "ldapprefix",
            "ldapsuffix",
            "ldapbasedn",
            "ldapbinddn",
            "ldapbindpasswd",
            "ldapsearchattribute",
            "ldapsearchfilter",
            "ldapurl",
            "map",
        ],
        AuthMethod::Radius => &[
            "radiusservers",
            "radiussecrets",
            "radiusports",
            "radiusidentifiers",
            "map",
        ],
        AuthMethod::Cert => &["map", "clientcert"],
        AuthMethod::Pam => &["pamservice", "map"],
    }
}

fn invalid_value(key: &str, value: &str) -> Option<String> {
    let ok = match key {
        "include_realm" | "compat_realm" | "upn_username" | "ldaptls" => parse_bool(value),
        "ldapport" => parse_port(value),
        "radiusports" => valid_port_list(value),
        "ldapscheme" => {
            let scheme = value.to_ascii_lowercase();
            scheme == "ldap" || scheme == "ldaps"
        }
        "clientcert" => value == "verify-ca" || value == "verify-full",
        "map" => valid_map_name(value),
        "krb_realm"
        | "pamservice"
        | "ldapserver"
        | "ldapbasedn"
        | "ldapbinddn"
        | "ldapsearchattribute"
        | "ldapsearchfilter"
        | "radiusservers"
        | "radiussecrets"
        | "radiusidentifiers" => !value.is_empty() && !value.chars().any(char::is_control),
        "ldapprefix" | "ldapsuffix" | "ldapbindpasswd" => !value.chars().any(char::is_control),
        "ldapurl" => {
            let url = value.to_ascii_lowercase();
            url.starts_with("ldap://") || url.starts_with("ldaps://")
        }
        _ => !value.chars().any(char::is_control),
    };
    if ok {
        None
    } else {
        Some(format!("invalid value for option \"{key}\""))
    }
}

fn structure(rule: &HbaRule) -> Vec<Finding> {
    match rule.method {
        AuthMethod::Ldap => validate_ldap(rule),
        AuthMethod::Radius => validate_radius(rule),
        _ => Vec::new(),
    }
}

fn validate_ldap(rule: &HbaRule) -> Vec<Finding> {
    let individuals = [
        "ldapserver",
        "ldapport",
        "ldapscheme",
        "ldapprefix",
        "ldapsuffix",
        "ldapbasedn",
        "ldapbinddn",
        "ldapbindpasswd",
        "ldapsearchattribute",
        "ldapsearchfilter",
        "ldaptls",
    ];
    if rule.option("ldapurl").is_some() && individuals.iter().any(|key| rule.option(key).is_some())
    {
        return vec![method_finding(
            rule,
            "ldapurl cannot be combined with other ldap* options",
        )];
    }
    if rule.option("ldapurl").is_some() {
        return Vec::new();
    }
    if rule.option("ldapserver").is_none() {
        return vec![method_finding(rule, "ldap requires ldapserver or ldapurl")];
    }
    let simple = rule.option("ldapprefix").is_some() || rule.option("ldapsuffix").is_some();
    let search = rule.option("ldapbasedn").is_some();
    if simple && search {
        return vec![method_finding(
            rule,
            "ldap simple bind options cannot be combined with ldapbasedn",
        )];
    }
    if search {
        return Vec::new();
    }
    if simple {
        if rule.option("ldapprefix").is_some() && rule.option("ldapsuffix").is_some() {
            Vec::new()
        } else {
            vec![method_finding(
                rule,
                "ldap simple bind requires both ldapprefix and ldapsuffix",
            )]
        }
    } else {
        vec![method_finding(
            rule,
            "ldap requires ldapprefix and ldapsuffix, or ldapbasedn",
        )]
    }
}

fn validate_radius(rule: &HbaRule) -> Vec<Finding> {
    let mut findings = Vec::new();
    if rule.option("radiusservers").is_none() {
        findings.push(method_finding(rule, "radius requires radiusservers"));
    }
    if rule.option("radiussecrets").is_none() {
        findings.push(method_finding(rule, "radius requires radiussecrets"));
    }
    findings
}

fn option_finding(rule: &HbaRule, column: usize, message: impl Into<String>) -> Finding {
    emit(
        "PGHBA009",
        &rule.location.file,
        rule.location.line,
        column,
        &rule.raw,
        message,
    )
}

fn method_finding(rule: &HbaRule, message: impl Into<String>) -> Finding {
    emit(
        "PGHBA009",
        &rule.location.file,
        rule.location.line,
        rule.method_column,
        &rule.raw,
        message,
    )
}

fn parse_bool(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "1" | "0" | "true" | "false" | "yes" | "no" | "on" | "off"
    )
}

fn parse_port(value: &str) -> bool {
    value.parse::<u16>().ok().is_some_and(|port| port > 0)
}

fn valid_port_list(value: &str) -> bool {
    !value.is_empty() && value.split(',').all(parse_port)
}

fn valid_map_name(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(char::is_control)
}
