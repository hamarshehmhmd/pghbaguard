//! Stable rule catalog. IDs `PGHBA001` through `PGHBA032` do not change.

use crate::model::{Category, Finding, RelatedSpan, Severity};

/// Metadata for one built-in rule.
#[derive(Debug, Clone, Copy)]
pub struct RuleMeta {
    pub id: &'static str,
    pub severity: Severity,
    pub category: Category,
    pub title: &'static str,
    pub description: &'static str,
    pub help: &'static str,
}

/// Every built-in rule, in ID order.
pub const RULES: &[RuleMeta] = &[
    RuleMeta {
        id: "PGHBA001",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Unknown connection record type",
        description: "The first field is not a connection type PostgreSQL recognizes and is not an include directive.",
        help: "Use local, host, hostssl, hostnossl, hostgssenc, hostnogssenc, or an include directive.",
    },
    RuleMeta {
        id: "PGHBA002",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Missing or invalid required fields",
        description: "A record is missing a database, user, address, netmask, or auth method, or a name list or regular expression is malformed.",
        help: "A local record needs a database, a user, and an auth method. A TCP record also needs an address. Lists, regular expressions, and @files must be well formed.",
    },
    RuleMeta {
        id: "PGHBA003",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Address supplied on a local record",
        description: "local matches a Unix-domain socket and does not take an address. PostgreSQL would treat the address as the auth method or refuse the line.",
        help: "Remove the address field. local matches Unix-domain sockets and does not take a CIDR, hostname, or address keyword.",
    },
    RuleMeta {
        id: "PGHBA004",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Invalid IP address",
        description: "A CIDR or netmask field contains an address that is not a numeric IPv4 or IPv6 address.",
        help: "Write a numeric IPv4 address or an IPv6 address. Hostnames must not contain a slash.",
    },
    RuleMeta {
        id: "PGHBA005",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Invalid CIDR or host bits set",
        description: "The prefix length is outside 0-32 (IPv4) or 0-128 (IPv6), or the address has bits set below the mask. PostgreSQL refuses the line.",
        help: "Use a prefix length from 0 to 32 for IPv4 or 0 to 128 for IPv6, and zero the host bits. For example, 10.1.2.0/24 is valid and 10.1.2.15/24 is not.",
    },
    RuleMeta {
        id: "PGHBA006",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Invalid or non-contiguous netmask",
        description: "The netmask is not an IP mask, mixes address families, or has a zero bit followed by a one bit.",
        help: "A netmask must be an address of all-ones followed by all-zeroes, such as 255.255.255.0 or ffff:ffff::.",
    },
    RuleMeta {
        id: "PGHBA007",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Unknown authentication method",
        description: "The auth method is not one of the methods PostgreSQL 14 through 17 accept.",
        help: "Use trust, reject, scram-sha-256, md5, password, gss, sspi, ident, peer, ldap, radius, cert, pam, or bsd.",
    },
    RuleMeta {
        id: "PGHBA008",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Authentication method does not match connection type",
        description: "peer is only valid for local sockets, and cert is only valid for hostssl.",
        help: "peer is only valid on local records. cert is only valid on hostssl records.",
    },
    RuleMeta {
        id: "PGHBA009",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Unknown or malformed authentication option",
        description: "An option is missing '=', uses an unknown key for the method, has an illegal value, or breaks method-specific requirements such as LDAP bind mode.",
        help: "Options are key=value pairs and must be recognized for the authentication method. Quote values that contain spaces.",
    },
    RuleMeta {
        id: "PGHBA010",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Unclosed quoted field",
        description: "A double quote was opened and never closed. A literal quote inside a quoted field is written by doubling it.",
        help: "Close the double quote. A literal quote inside a quoted field is written as two double quotes (\"\").",
    },
    RuleMeta {
        id: "PGHBA011",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Include cycle detected",
        description: "include, include_if_exists, or include_dir refers back to a file already being loaded.",
        help: "Remove the include loop. include paths are resolved relative to the file that contains the directive.",
    },
    RuleMeta {
        id: "PGHBA012",
        severity: Severity::Error,
        category: Category::Syntax,
        title: "Include target does not exist",
        description: "include or include_dir names a path that is missing or is the wrong kind of filesystem object. include_if_exists is silent when the file is absent.",
        help: "Create the missing file or fix the path. Use include_if_exists when the file is optional. Paths are resolved relative to the file that contains the directive.",
    },
    RuleMeta {
        id: "PGHBA013",
        severity: Severity::Error,
        category: Category::Shadow,
        title: "Unreachable reject rule",
        description: "An earlier permissive rule matches every connection this reject rule would match, so the reject never runs.",
        help: "Move this reject rule above the broader permissive rule, or narrow the earlier rule. pg_hba.conf uses first-match-wins.",
    },
    RuleMeta {
        id: "PGHBA014",
        severity: Severity::Error,
        category: Category::Shadow,
        title: "host rule shadows a later hostssl rule",
        description: "An earlier host record matches TLS connections the later hostssl record was meant to handle, so the TLS requirement never applies.",
        help: "The earlier host rule accepts these clients without TLS, so this hostssl rule never runs. Use hostssl on the earlier rule or move this rule above it.",
    },
    RuleMeta {
        id: "PGHBA015",
        severity: Severity::Warning,
        category: Category::Shadow,
        title: "Unreachable shadowed rule",
        description: "An earlier rule matches every connection this rule would match, so this rule is dead.",
        help: "Remove the unreachable rule, or place the more specific rule before the broader one.",
    },
    RuleMeta {
        id: "PGHBA016",
        severity: Severity::Warning,
        category: Category::Shadow,
        title: "Exact duplicate rule",
        description: "This rule repeats an earlier rule's connection type, database, user, address, method, and options.",
        help: "Delete the duplicate rule.",
    },
    RuleMeta {
        id: "PGHBA017",
        severity: Severity::Error,
        category: Category::Security,
        title: "trust authentication on a remote connection",
        description: "trust on any TCP record, including loopback, accepts the connection without a credential.",
        help: "Replace trust with scram-sha-256 and restrict the client address. trust on any TCP record, including loopback, authenticates nobody.",
    },
    RuleMeta {
        id: "PGHBA018",
        severity: Severity::Warning,
        category: Category::Security,
        title: "trust authentication on a local connection",
        description: "trust on a local socket accepts the connection without a credential.",
        help: "Prefer peer for local sockets, or scram-sha-256 if the socket is shared.",
    },
    RuleMeta {
        id: "PGHBA019",
        severity: Severity::Error,
        category: Category::Security,
        title: "Cleartext password authentication",
        description: "The password method sends the password in cleartext. Transport encryption does not change the method.",
        help: "Replace password with scram-sha-256. The password method sends the secret in cleartext and is only protected when the transport itself is encrypted.",
    },
    RuleMeta {
        id: "PGHBA020",
        severity: Severity::Warning,
        category: Category::Security,
        title: "Deprecated md5 authentication",
        description: "md5 is deprecated. PostgreSQL recommends scram-sha-256.",
        help: "Load SCRAM verifiers for roles and switch the method to scram-sha-256. md5 is deprecated and is vulnerable to replay and hash theft.",
    },
    RuleMeta {
        id: "PGHBA021",
        severity: Severity::Warning,
        category: Category::Security,
        title: "Non-TLS rule on a non-loopback address",
        description: "A host or hostnossl record accepts clients that are not loopback, localhost, or samehost without requiring TLS.",
        help: "Use hostssl so remote clients must negotiate TLS. Loopback, localhost, and samehost are exempt.",
    },
    RuleMeta {
        id: "PGHBA022",
        severity: Severity::Warning,
        category: Category::Security,
        title: "Overly broad client address",
        description: "The address is all, 0.0.0.0/0, or ::/0 and the database or user field is all (or a regular expression that matches every name).",
        help: "Replace 0.0.0.0/0, ::/0, or all with a tight CIDR, and name the databases and roles instead of all.",
    },
    RuleMeta {
        id: "PGHBA023",
        severity: Severity::Error,
        category: Category::Security,
        title: "Superuser exposed on an overly broad address",
        description: "The address is all, 0.0.0.0/0, or ::/0 and the user field selects the postgres role, all users, or a pattern that matches postgres.",
        help: "Do not let the postgres superuser, or all users, authenticate from 0.0.0.0/0, ::/0, or all.",
    },
    RuleMeta {
        id: "PGHBA024",
        severity: Severity::Warning,
        category: Category::Security,
        title: "Replication exposed broadly",
        description: "The replication database (including via all) is reachable from a wide address, from all users on a non-local address, or without TLS from a non-local address.",
        help: "Limit replication to a specific role, a narrow CIDR, and hostssl.",
    },
    RuleMeta {
        id: "PGHBA025",
        severity: Severity::Error,
        category: Category::Security,
        title: "LDAP authentication without TLS",
        description: "An ldap rule does not set ldaptls=1, ldapscheme=ldaps, or an ldaps:// URL.",
        help: "Set ldaptls=1, ldapscheme=ldaps, or an ldaps:// LDAP URL.",
    },
    RuleMeta {
        id: "PGHBA026",
        severity: Severity::Error,
        category: Category::Security,
        title: "Inline secret in an authentication option",
        description: "ldapbindpasswd, radiussecrets, or another password or secret option stores a credential in the file.",
        help: "Remove ldapbindpasswd and radiussecrets from pg_hba.conf. Store those secrets outside the file and restrict permissions.",
    },
    RuleMeta {
        id: "PGHBA027",
        severity: Severity::Warning,
        category: Category::Security,
        title: "ident authentication on a non-loopback address",
        description: "ident on a non-local TCP address trusts the remote ident daemon.",
        help: "ident trusts a remote ident server, which is easy to spoof off-box. Use scram-sha-256. Loopback ident is not flagged.",
    },
    RuleMeta {
        id: "PGHBA028",
        severity: Severity::Warning,
        category: Category::Security,
        title: "clientcert does not verify the certificate name",
        description: "clientcert=verify-ca checks the issuing CA and does not check the certificate name.",
        help: "Set clientcert=verify-full so the certificate common name or SAN is checked. verify-ca only checks that a trusted CA signed the certificate.",
    },
    RuleMeta {
        id: "PGHBA029",
        severity: Severity::Info,
        category: Category::Security,
        title: "cert authentication omits clientcert=verify-full",
        description: "A cert rule does not set clientcert=verify-full explicitly. PostgreSQL defaults cert to verify-full; an explicit setting keeps that visible.",
        help: "Set clientcert=verify-full on cert rules so the name check is explicit. PostgreSQL defaults the cert method to verify-full.",
    },
    RuleMeta {
        id: "PGHBA030",
        severity: Severity::Info,
        category: Category::Hygiene,
        title: "CRLF line endings",
        description: "The file contains CR characters. PostgreSQL accepts CRLF, but LF keeps reviews and includes predictable.",
        help: "Convert the file to Unix LF line endings.",
    },
    RuleMeta {
        id: "PGHBA031",
        severity: Severity::Info,
        category: Category::Hygiene,
        title: "Missing trailing newline",
        description: "The file does not end with a newline, so the last line is easy to drop or to merge with the next include.",
        help: "End the file with a single newline character.",
    },
    RuleMeta {
        id: "PGHBA032",
        severity: Severity::Info,
        category: Category::Security,
        title: "Address depends on DNS",
        description: "A hostname or .domain suffix is resolved with DNS at connection time and can be slow or spoofed.",
        help: "Prefer a numeric CIDR. Hostname and .domain rules require DNS, slow down authentication, and are unsafe if DNS can be spoofed.",
    },
];

const _: () = assert!(RULES.len() == 32);

/// Look up a rule by its stable ID.
pub fn meta(id: &str) -> &'static RuleMeta {
    RULES
        .iter()
        .find(|rule| rule.id == id)
        .unwrap_or_else(|| panic!("unknown pghbaguard rule id {id}"))
}

/// Normalize a user-supplied rule id, or explain why it is unknown.
pub fn normalize_id(value: &str) -> Result<&'static str, String> {
    let upper = value.trim().to_ascii_uppercase();
    RULES
        .iter()
        .find(|rule| rule.id == upper)
        .map(|rule| rule.id)
        .ok_or_else(|| format!("unknown rule id \"{value}\""))
}

/// Build a finding from the catalog entry for `id`.
pub fn emit(
    id: &str,
    file: &str,
    line: usize,
    column: usize,
    snippet: &str,
    message: impl Into<String>,
) -> Finding {
    let rule = meta(id);
    Finding {
        rule_id: rule.id,
        severity: rule.severity,
        category: rule.category,
        message: message.into(),
        help: rule.help,
        file: file.to_string(),
        line,
        column,
        snippet: snippet.to_string(),
        related: None,
    }
}

/// Attach the earlier rule that made a later rule unreachable.
pub fn with_related(
    mut finding: Finding,
    file: &str,
    line: usize,
    message: impl Into<String>,
) -> Finding {
    finding.related = Some(RelatedSpan {
        file: file.to_string(),
        line,
        message: message.into(),
    });
    finding
}
