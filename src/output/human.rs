//! Plain-text output for humans and terminals.

use crate::model::Finding;
use crate::rules::RULES;
use crate::severity_counts;
use crate::simulator::{Decision, Simulation};

pub fn render_findings(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "no findings\n".to_string();
    }
    let mut out = String::new();
    for (index, finding) in findings.iter().enumerate() {
        if index > 0 {
            out.push('\n');
        }
        writeln(
            &mut out,
            &format!(
                "{}:{}:{}: {}[{}]: {}",
                finding.file,
                finding.line,
                finding.column,
                finding.severity,
                finding.rule_id,
                finding.message
            ),
        );
        if !finding.snippet.is_empty() {
            push(&mut out, "  |");
            push(&mut out, &format!("  | {}", finding.snippet));
            push(&mut out, "  |");
        }
        if !finding.help.is_empty() {
            push(&mut out, &format!("  = help: {}", finding.help));
        }
        if let Some(related) = &finding.related {
            push(
                &mut out,
                &format!(
                    "  = related: {}:{} {}",
                    related.file, related.line, related.message
                ),
            );
        }
    }
    let (errors, warnings, infos) = severity_counts(findings);
    out.push('\n');
    push(
        &mut out,
        &format!(
            "{}, {}, {}",
            count(errors, "error", "errors"),
            count(warnings, "warning", "warnings"),
            count(infos, "info", "infos")
        ),
    );
    out
}

pub fn render_rules() -> String {
    let mut out = String::from("ID        SEVERITY  CATEGORY  TITLE\n");
    for rule in RULES {
        push(
            &mut out,
            &format!(
                "{:<8}  {:<8}  {:<8}  {}",
                rule.id, rule.severity, rule.category, rule.title
            ),
        );
        push(&mut out, &format!("          {}", rule.description));
    }
    out.push('\n');
    push(&mut out, &format!("{} rules", RULES.len()));
    out
}

pub fn render_simulation(simulation: &Simulation) -> String {
    let address = simulation
        .connection
        .address
        .as_ref()
        .map(|addr| addr.as_str())
        .unwrap_or_else(|| "(none)".to_string());
    let mut out = String::new();
    push(
        &mut out,
        &format!(
            "connection: type={} database={} user={} address={address}",
            simulation.connection.conn_type,
            simulation.connection.database,
            simulation.connection.user
        ),
    );
    push(&mut out, &format!("result: {}", simulation.result_label()));
    match &simulation.decision {
        Decision::Allow(rule) | Decision::Reject(rule) => {
            push(&mut out, &format!("method: {}", rule.method));
            push(&mut out, &format!("file: {}", rule.file));
            push(&mut out, &format!("line: {}", rule.line));
            push(&mut out, &format!("column: {}", rule.column));
            push(&mut out, &format!("rule_type: {}", rule.conn_type));
            push(&mut out, &format!("database: {}", rule.databases));
            push(&mut out, &format!("user: {}", rule.users));
            push(&mut out, &format!("address: {}", rule.address));
            push(
                &mut out,
                &format!("options: {}", format_options(&rule.options)),
            );
            push(&mut out, &format!("raw: {}", rule.raw));
        }
        Decision::DefaultDeny => {
            push(
                &mut out,
                "reason: no rule matched; PostgreSQL rejects the connection",
            );
        }
    }
    push(&mut out, "later_matches:");
    if simulation.later_matches.is_empty() {
        push(&mut out, "  (none)");
    } else {
        for rule in &simulation.later_matches {
            push(
                &mut out,
                &format!(
                    "  {}:{} {} {}",
                    rule.file, rule.line, rule.conn_type, rule.method
                ),
            );
        }
    }
    push(&mut out, "notes:");
    if simulation.notes.is_empty() {
        push(&mut out, "  (none)");
    } else {
        for note in &simulation.notes {
            push(&mut out, &format!("  {note}"));
        }
    }
    out
}

fn format_options(options: &[(String, String)]) -> String {
    if options.is_empty() {
        return "(none)".to_string();
    }
    options
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(", ")
}

fn count(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("{n} {one}")
    } else {
        format!("{n} {many}")
    }
}

fn push(out: &mut String, line: &str) {
    out.push_str(line);
    out.push('\n');
}

fn writeln(out: &mut String, line: &str) {
    push(out, line);
}
