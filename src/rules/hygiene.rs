//! File-level hygiene findings.

use crate::model::Finding;
use crate::rules::catalog::emit;

pub fn check(file: &str, source: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    if source.contains('\r') {
        findings.push(emit(
            "PGHBA030",
            file,
            1,
            1,
            "",
            "file contains CRLF line endings",
        ));
    }
    let body = source.trim_start_matches('\u{feff}');
    if !body.is_empty() && !source.ends_with('\n') {
        let line = body.lines().count().max(1);
        findings.push(emit(
            "PGHBA031",
            file,
            line,
            1,
            "",
            "file is missing a trailing newline",
        ));
    }
    findings
}
