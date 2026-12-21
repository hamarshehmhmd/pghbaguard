//! SARIF 2.1.0 for GitHub code scanning and other consumers.

use crate::model::{Finding, Severity};
use crate::rules::RULES;
use serde_json::{json, Value};

pub fn render(findings: &[Finding]) -> String {
    let report = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pghbaguard",
                    "version": crate::VERSION,
                    "informationUri": "https://github.com/hamarshehmhmd/pghbaguard",
                    "rules": RULES.iter().map(rule_descriptor).collect::<Vec<_>>(),
                }
            },
            "results": findings.iter().map(result).collect::<Vec<_>>(),
        }]
    });
    let mut text = serde_json::to_string_pretty(&report).expect("sarif serialization");
    text.push('\n');
    text
}

fn rule_descriptor(rule: &crate::rules::catalog::RuleMeta) -> Value {
    json!({
        "id": rule.id,
        "name": rule.id,
        "shortDescription": {"text": rule.title},
        "fullDescription": {"text": rule.description},
        "help": {"text": rule.help},
        "helpUri": "https://github.com/hamarshehmhmd/pghbaguard#rule-catalog",
        "defaultConfiguration": {"level": sarif_level(rule.severity)},
        "properties": {
            "category": rule.category.as_str(),
            "tags": [rule.category.as_str()],
        }
    })
}

fn result(finding: &Finding) -> Value {
    let mut value = json!({
        "ruleId": finding.rule_id,
        "level": sarif_level(finding.severity),
        "message": {"text": finding.message},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": sarif_uri(&finding.file)},
                "region": region(finding.line, finding.column, &finding.snippet),
            }
        }],
    });
    if let Some(related) = &finding.related {
        value["relatedLocations"] = json!([{
            "message": {"text": related.message},
            "physicalLocation": {
                "artifactLocation": {"uri": sarif_uri(&related.file)},
                "region": {"startLine": related.line.max(1)},
            }
        }]);
    }
    value
}

fn region(line: usize, column: usize, snippet: &str) -> Value {
    let mut region = json!({
        "startLine": line.max(1),
        "startColumn": column.max(1),
    });
    if !snippet.is_empty() {
        region["snippet"] = json!({"text": snippet});
    }
    region
}

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Info => "note",
    }
}

fn sarif_uri(path: &str) -> String {
    if path == "<stdin>" {
        return "stdin".to_string();
    }
    let mut out = String::new();
    for ch in path.replace('\\', "/").chars() {
        match ch {
            ' ' => out.push_str("%20"),
            '%' => out.push_str("%25"),
            '#' => out.push_str("%23"),
            '?' => out.push_str("%3F"),
            other => out.push(other),
        }
    }
    out
}
