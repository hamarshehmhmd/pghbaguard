//! JSON output for `check`, `test`, and `rules`.

use crate::model::Finding;
use crate::rules::RULES;
use crate::severity_counts;
use crate::simulator::{Decision, RuleView, Simulation};
use serde::Serialize;
use serde_json::json;

pub fn render_findings(findings: &[Finding]) -> String {
    let (errors, warnings, infos) = severity_counts(findings);
    let report = JsonReport {
        version: crate::VERSION,
        findings: findings.iter().map(JsonFinding::from).collect(),
        summary: Summary {
            errors,
            warnings,
            infos,
            total: findings.len(),
        },
    };
    pretty(&report)
}

pub fn render_rules() -> String {
    let body = json!({
        "version": crate::VERSION,
        "rules": RULES.iter().map(|rule| json!({
            "id": rule.id,
            "severity": rule.severity.as_str(),
            "category": rule.category.as_str(),
            "title": rule.title,
            "description": rule.description,
            "help": rule.help,
        })).collect::<Vec<_>>(),
    });
    pretty(&body)
}

pub fn render_simulation(simulation: &Simulation) -> String {
    let address = simulation
        .connection
        .address
        .as_ref()
        .map(|addr| addr.as_str());
    let (method, rule) = match &simulation.decision {
        Decision::Allow(rule) | Decision::Reject(rule) => {
            (Some(rule.method.as_str()), Some(json_rule(rule)))
        }
        Decision::DefaultDeny => (None, None),
    };
    let body = json!({
        "connection": {
            "type": simulation.connection.conn_type.as_str(),
            "database": simulation.connection.database,
            "user": simulation.connection.user,
            "address": address,
        },
        "result": simulation.result_label(),
        "method": method,
        "rule": rule,
        "later_matches": simulation.later_matches.iter().map(json_rule).collect::<Vec<_>>(),
        "notes": simulation.notes,
    });
    pretty(&body)
}

fn json_rule(rule: &RuleView) -> serde_json::Value {
    json!({
        "file": rule.file,
        "line": rule.line,
        "column": rule.column,
        "type": rule.conn_type.as_str(),
        "method": rule.method.as_str(),
        "database": rule.databases,
        "user": rule.users,
        "address": rule.address,
        "options": rule.options.iter().map(|(key, value)| json!({
            "key": key,
            "value": value,
        })).collect::<Vec<_>>(),
        "raw": rule.raw,
    })
}

fn pretty(value: &impl Serialize) -> String {
    let mut text = serde_json::to_string_pretty(value).expect("json serialization");
    text.push('\n');
    text
}

#[derive(Serialize)]
struct JsonReport {
    version: &'static str,
    findings: Vec<JsonFinding>,
    summary: Summary,
}

#[derive(Serialize)]
struct Summary {
    errors: usize,
    warnings: usize,
    infos: usize,
    total: usize,
}

#[derive(Serialize)]
struct JsonFinding {
    rule_id: &'static str,
    severity: &'static str,
    category: &'static str,
    message: String,
    help: &'static str,
    file: String,
    line: usize,
    column: usize,
    snippet: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    related: Option<JsonRelated>,
}

#[derive(Serialize)]
struct JsonRelated {
    file: String,
    line: usize,
    message: String,
}

impl From<&Finding> for JsonFinding {
    fn from(finding: &Finding) -> Self {
        Self {
            rule_id: finding.rule_id,
            severity: finding.severity.as_str(),
            category: finding.category.as_str(),
            message: finding.message.clone(),
            help: finding.help,
            file: finding.file.clone(),
            line: finding.line,
            column: finding.column,
            snippet: finding.snippet.clone(),
            related: finding.related.as_ref().map(|related| JsonRelated {
                file: related.file.clone(),
                line: related.line,
                message: related.message.clone(),
            }),
        }
    }
}
