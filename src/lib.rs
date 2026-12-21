//! Offline linter and connection simulator for PostgreSQL `pg_hba.conf`.
//!
//! pghbaguard parses `pg_hba.conf` the way PostgreSQL 14 through 17 load it,
//! then reports syntax errors, first-match shadowing, and security findings.
//! Nothing in this crate connects to a database.

#![forbid(unsafe_code)]

pub mod cidr;
pub mod cli;
pub mod config;
pub mod model;
pub mod output;
pub mod parser;
pub mod rules;
pub mod shadow;
pub mod simulator;

pub use config::{Config, LintOptions};
pub use model::{
    AddressSpec, Analysis, AuthMethod, AuthOption, Category, ConnType, Error, Finding, HbaRule,
    NameSpec, RelatedSpan, Severity, SourceSpan,
};
pub use parser::{analyze_path, analyze_source, ParseOptions};
pub use rules::{lint_rules, RULES};
pub use shadow::subsumes;

/// Crate version, taken from `Cargo.toml`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

use std::path::{Path, PathBuf};

/// Lint one file from disk.
///
/// The top-level path must exist and be readable. Failures inside `include`
/// directives become findings rather than a hard error.
pub fn lint_path(path: &Path, opts: &LintOptions) -> Result<Vec<Finding>, Error> {
    let analysis = analyze_path(path, &opts.parse_options())?;
    Ok(finish(analysis, opts))
}

/// Lint `pg_hba.conf` text. `display_path` is used in findings and to resolve
/// relative includes and `@file` references.
pub fn lint_source(display_path: &Path, source: &str, opts: &LintOptions) -> Vec<Finding> {
    let analysis = analyze_source(display_path, source, &opts.parse_options());
    finish(analysis, opts)
}

/// Lint several inputs. `path == "-"` reads `stdin_text` instead of the disk.
pub fn lint_inputs(
    paths: &[PathBuf],
    stdin_text: Option<&str>,
    opts: &LintOptions,
) -> Result<Vec<Finding>, Error> {
    let mut findings = Vec::new();
    for path in paths {
        if path.as_os_str() == "-" {
            let text = stdin_text.unwrap_or("");
            findings.extend(lint_source(Path::new("<stdin>"), text, opts));
        } else {
            findings.extend(lint_path(path, opts)?);
        }
    }
    sort_findings(&mut findings);
    Ok(findings)
}

fn finish(analysis: Analysis, opts: &LintOptions) -> Vec<Finding> {
    let mut findings = analysis.findings;
    findings.extend(lint_rules(&analysis.rules));
    if !opts.ignore.is_empty() {
        findings.retain(|finding| !opts.ignore.contains(finding.rule_id));
    }
    sort_findings(&mut findings);
    findings
}

/// Stable order: file, line, column, rule id, message.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        (&a.file, a.line, a.column, a.rule_id, a.message.as_str()).cmp(&(
            &b.file,
            b.line,
            b.column,
            b.rule_id,
            b.message.as_str(),
        ))
    });
}

/// Exit status for a lint run.
///
/// `0` when no finding meets `fail_on`, `1` when one does.
pub fn exit_status(findings: &[Finding], fail_on: Severity) -> i32 {
    if findings
        .iter()
        .any(|finding| finding.severity.meets(fail_on))
    {
        1
    } else {
        0
    }
}

/// Count findings by severity: errors, warnings, infos.
pub fn severity_counts(findings: &[Finding]) -> (usize, usize, usize) {
    let mut errors = 0;
    let mut warnings = 0;
    let mut infos = 0;
    for finding in findings {
        match finding.severity {
            Severity::Error => errors += 1,
            Severity::Warning => warnings += 1,
            Severity::Info => infos += 1,
        }
    }
    (errors, warnings, infos)
}
