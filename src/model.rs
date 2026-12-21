//! Types that describe `pg_hba.conf` rules and lint findings.

use crate::cidr::Cidr;
use std::fmt;
use std::path::PathBuf;

/// Recoverable failure while reading input or configuration.
#[derive(Debug)]
pub enum Error {
    /// A file the user named directly could not be read.
    Io { path: PathBuf, message: String },
    /// `pghbaguard.toml` was present but invalid.
    Config(String),
    /// The invocation was structurally valid for clap but not for the tool.
    Usage(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { path, message } => write!(f, "{message}: {}", path.display()),
            Error::Config(message) | Error::Usage(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "error" => Some(Severity::Error),
            "warning" | "warn" => Some(Severity::Warning),
            "info" => Some(Severity::Info),
            _ => None,
        }
    }

    fn rank(self) -> u8 {
        match self {
            Severity::Info => 1,
            Severity::Warning => 2,
            Severity::Error => 3,
        }
    }

    /// Whether a finding of this severity should fail a run configured with `fail_on`.
    pub fn meets(self, fail_on: Self) -> bool {
        self.rank() >= fail_on.rank()
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Catalog grouping for a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    Syntax,
    Shadow,
    Security,
    Hygiene,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Syntax => "syntax",
            Category::Shadow => "shadow",
            Category::Security => "security",
            Category::Hygiene => "hygiene",
        }
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a token or rule was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSpan {
    pub file: String,
    pub line: usize,
    pub column: usize,
}

/// A second location, used when one rule shadows another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelatedSpan {
    pub file: String,
    pub line: usize,
    pub message: String,
}

/// One diagnostic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub category: Category,
    pub message: String,
    pub help: &'static str,
    pub file: String,
    pub line: usize,
    pub column: usize,
    pub snippet: String,
    pub related: Option<RelatedSpan>,
}

/// Connection record type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnType {
    Local,
    Host,
    HostSsl,
    HostNoSsl,
    HostGssEnc,
    HostNoGssEnc,
}

impl ConnType {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "local" => ConnType::Local,
            "host" => ConnType::Host,
            "hostssl" => ConnType::HostSsl,
            "hostnossl" => ConnType::HostNoSsl,
            "hostgssenc" => ConnType::HostGssEnc,
            "hostnogssenc" => ConnType::HostNoGssEnc,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ConnType::Local => "local",
            ConnType::Host => "host",
            ConnType::HostSsl => "hostssl",
            ConnType::HostNoSsl => "hostnossl",
            ConnType::HostGssEnc => "hostgssenc",
            ConnType::HostNoGssEnc => "hostnogssenc",
        }
    }

    pub fn is_tcp(self) -> bool {
        !matches!(self, ConnType::Local)
    }
}

impl fmt::Display for ConnType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What kind of connection the simulator is evaluating.
///
/// Record types are not the same thing as a concrete connection. `host`
/// matches every TCP connection, while a simulated `host` connection is plain
/// TCP (no TLS, no GSS encryption).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Local,
    Plain,
    Ssl,
    Gss,
}

impl ConnType {
    /// Map a CLI `--type` value onto a concrete connection.
    ///
    /// `host`, `hostnossl`, and `hostnogssenc` all describe a plain TCP
    /// connection. Use `hostssl` or `hostgssenc` to simulate the other two
    /// TCP transports.
    pub fn simulated_transport(self) -> Transport {
        match self {
            ConnType::Local => Transport::Local,
            ConnType::Host | ConnType::HostNoSsl | ConnType::HostNoGssEnc => Transport::Plain,
            ConnType::HostSsl => Transport::Ssl,
            ConnType::HostGssEnc => Transport::Gss,
        }
    }

    /// Whether a record of this type matches a concrete transport.
    pub fn matches_transport(self, transport: Transport) -> bool {
        match (self, transport) {
            (ConnType::Local, Transport::Local) => true,
            (ConnType::Local, _) | (_, Transport::Local) => false,
            (ConnType::Host, _) => true,
            (ConnType::HostSsl, Transport::Ssl) => true,
            (ConnType::HostNoSsl, Transport::Plain | Transport::Gss) => true,
            (ConnType::HostGssEnc, Transport::Gss) => true,
            (ConnType::HostNoGssEnc, Transport::Plain | Transport::Ssl) => true,
            _ => false,
        }
    }
}

/// Authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthMethod {
    Trust,
    Reject,
    ScramSha256,
    Md5,
    Password,
    Gss,
    Sspi,
    Ident,
    Peer,
    Ldap,
    Radius,
    Cert,
    Pam,
    Bsd,
}

impl AuthMethod {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "trust" => AuthMethod::Trust,
            "reject" => AuthMethod::Reject,
            "scram-sha-256" => AuthMethod::ScramSha256,
            "md5" => AuthMethod::Md5,
            "password" => AuthMethod::Password,
            "gss" => AuthMethod::Gss,
            "sspi" => AuthMethod::Sspi,
            "ident" => AuthMethod::Ident,
            "peer" => AuthMethod::Peer,
            "ldap" => AuthMethod::Ldap,
            "radius" => AuthMethod::Radius,
            "cert" => AuthMethod::Cert,
            "pam" => AuthMethod::Pam,
            "bsd" => AuthMethod::Bsd,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AuthMethod::Trust => "trust",
            AuthMethod::Reject => "reject",
            AuthMethod::ScramSha256 => "scram-sha-256",
            AuthMethod::Md5 => "md5",
            AuthMethod::Password => "password",
            AuthMethod::Gss => "gss",
            AuthMethod::Sspi => "sspi",
            AuthMethod::Ident => "ident",
            AuthMethod::Peer => "peer",
            AuthMethod::Ldap => "ldap",
            AuthMethod::Radius => "radius",
            AuthMethod::Cert => "cert",
            AuthMethod::Pam => "pam",
            AuthMethod::Bsd => "bsd",
        }
    }

    pub fn is_permissive(self) -> bool {
        !matches!(self, AuthMethod::Reject)
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One `key=value` authentication option.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthOption {
    pub key: String,
    pub value: String,
    pub column: usize,
}

/// A database or user name entry after lists and `@file`s are expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameSpec {
    All,
    SameUser,
    SameRole,
    Replication,
    Exact(String),
    Group(String),
    Regex(String),
}

impl fmt::Display for NameSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NameSpec::All => f.write_str("all"),
            NameSpec::SameUser => f.write_str("sameuser"),
            NameSpec::SameRole => f.write_str("samerole"),
            NameSpec::Replication => f.write_str("replication"),
            NameSpec::Exact(name) => f.write_str(name),
            NameSpec::Group(name) => write!(f, "+{name}"),
            NameSpec::Regex(pattern) => write!(f, "/{pattern}/"),
        }
    }
}

/// Display a name list the way it matches, after `@file` expansion.
pub fn format_names(names: &[NameSpec]) -> String {
    if names.is_empty() {
        return "(none)".to_string();
    }
    names
        .iter()
        .map(|name| name.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Client address on a TCP record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressSpec {
    All,
    SameHost,
    SameNet,
    Cidr(Cidr),
    Hostname(String),
    DomainSuffix(String),
}

impl AddressSpec {
    /// True when every address the rule can match is loopback, the name
    /// `localhost`, or PostgreSQL's `samehost` keyword.
    ///
    /// `samehost` is the server's own interfaces. Those connections originate
    /// on the database host, so the remote-transport rules treat them as local.
    /// `samenet` is not local: the server's subnets are unknown offline and may
    /// be large.
    pub fn is_local_client(&self) -> bool {
        match self {
            AddressSpec::Cidr(cidr) => cidr.is_loopback_only(),
            AddressSpec::Hostname(host) => host.eq_ignore_ascii_case("localhost"),
            AddressSpec::SameHost => true,
            AddressSpec::All | AddressSpec::SameNet | AddressSpec::DomainSuffix(_) => false,
        }
    }

    /// `all`, `0.0.0.0/0`, or `::/0`.
    pub fn is_overly_broad(&self) -> bool {
        match self {
            AddressSpec::All => true,
            AddressSpec::Cidr(cidr) => cidr.prefix == 0,
            _ => false,
        }
    }

    pub fn uses_dns(&self) -> bool {
        matches!(
            self,
            AddressSpec::Hostname(_) | AddressSpec::DomainSuffix(_)
        )
    }
}

impl fmt::Display for AddressSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddressSpec::All => f.write_str("all"),
            AddressSpec::SameHost => f.write_str("samehost"),
            AddressSpec::SameNet => f.write_str("samenet"),
            AddressSpec::Cidr(cidr) => write!(f, "{cidr}"),
            AddressSpec::Hostname(host) => f.write_str(host),
            AddressSpec::DomainSuffix(suffix) => write!(f, ".{suffix}"),
        }
    }
}

/// A rule PostgreSQL would keep while loading `pg_hba.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HbaRule {
    pub conn_type: ConnType,
    pub databases: Vec<NameSpec>,
    pub users: Vec<NameSpec>,
    pub address: Option<AddressSpec>,
    pub method: AuthMethod,
    pub options: Vec<AuthOption>,
    pub location: SourceSpan,
    pub method_column: usize,
    pub address_column: Option<usize>,
    /// Logical line, with continuations joined and the comment preserved.
    pub raw: String,
}

/// Parser output: loadable rules plus syntax and hygiene findings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    pub rules: Vec<HbaRule>,
    pub findings: Vec<Finding>,
}

impl HbaRule {
    pub fn option(&self, key: &str) -> Option<&str> {
        self.options
            .iter()
            .find(|option| option.key == key)
            .map(|option| option.value.as_str())
    }
}

/// A regular expression that matches every database or user name.
pub fn regex_is_universal(pattern: &str) -> bool {
    matches!(
        pattern,
        "" | ".*" | "^.*$" | "^.*" | ".*$" | "(.*)" | "^(.*)$"
    )
}

/// Linear-time match used for `/regex/` entries.
///
/// PostgreSQL compiles these as POSIX regular expressions. pghbaguard uses the
/// Rust `regex` engine, which is linear-time and accepts the common subset
/// (`^`, `$`, `.`, `*`, `+`, character classes, `\d`, groups).
pub fn regex_matches(pattern: &str, text: &str) -> bool {
    match regex::Regex::new(pattern) {
        Ok(re) => re.is_match(text),
        Err(_) => false,
    }
}

/// Whether `spec` can select the literal name `wanted`.
pub fn spec_matches_literal(spec: &NameSpec, wanted: &str) -> bool {
    match spec {
        NameSpec::All => true,
        NameSpec::Exact(name) => name == wanted,
        NameSpec::Group(group) => group == wanted,
        NameSpec::Regex(pattern) => regex_is_universal(pattern) || regex_matches(pattern, wanted),
        NameSpec::SameUser | NameSpec::SameRole | NameSpec::Replication => false,
    }
}
