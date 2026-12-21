//! GitHub Actions workflow commands.
//!
//! See <https://docs.github.com/en/actions/reference/workflow-commands-for-github-actions>.

use crate::model::{Finding, Severity};

pub fn render(findings: &[Finding]) -> String {
    let mut out = String::new();
    for finding in findings {
        let level = match finding.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
            Severity::Info => "notice",
        };
        let file = escape_property(&finding.file);
        let title = escape_property(finding.rule_id);
        let message = escape_message(&finding.message);
        out.push_str(&format!(
            "::{level} file={file},line={},col={},title={title}::{message}\n",
            finding.line.max(1),
            finding.column.max(1)
        ));
    }
    out
}

fn escape_message(value: &str) -> String {
    value
        .replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

fn escape_property(value: &str) -> String {
    escape_message(value)
        .replace(':', "%3A")
        .replace(',', "%2C")
        .replace(' ', "%20")
}
