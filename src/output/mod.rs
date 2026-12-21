//! Renderers for human, JSON, SARIF, and GitHub Actions output.

mod github;
mod human;
mod json;
mod sarif;

pub use github::render as render_github;
pub use human::{
    render_findings as render_human, render_rules as render_rules_human,
    render_simulation as render_simulation_human,
};
pub use json::{
    render_findings as render_json, render_rules as render_rules_json,
    render_simulation as render_simulation_json,
};
pub use sarif::render as render_sarif;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lint_source;
    use crate::rules::catalog::emit;
    use crate::LintOptions;
    use std::path::Path;

    #[test]
    fn json_sarif_and_github_shapes() {
        let findings = lint_source(
            Path::new("pg_hba.conf"),
            "host all all 0.0.0.0/0 trust\nhostssl app app 10.1.0.0/16 scram-sha-256\n",
            &LintOptions::default(),
        );
        let json: serde_json::Value = serde_json::from_str(&render_json(&findings)).unwrap();
        assert_eq!(json["version"], "0.1.0");
        assert!(json["summary"]["errors"].as_u64().unwrap() >= 1);
        assert!(json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["rule_id"] == "PGHBA014"));
        assert!(json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["related"]["line"].is_number()));

        let sarif: serde_json::Value = serde_json::from_str(&render_sarif(&findings)).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "pghbaguard");
        assert_eq!(
            sarif["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .unwrap()
                .len(),
            32
        );
        assert!(sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|result| result["ruleId"] == "PGHBA017" && result["level"] == "error"));

        let github = render_github(&findings);
        assert!(github.contains("::error "));
        assert!(github.contains("title=PGHBA017::"));

        let odd = emit("PGHBA001", "a b.conf", 2, 3, "line", "bad % thing\nnext");
        let escaped = render_github(&[odd]);
        assert!(escaped.contains("file=a%20b.conf"));
        assert!(escaped.contains("bad %25 thing%0Anext"));
        assert!(escaped.starts_with("::error "));
    }

    #[test]
    fn rules_json_lists_the_catalog() {
        let json: serde_json::Value = serde_json::from_str(&render_rules_json()).unwrap();
        assert_eq!(json["rules"].as_array().unwrap().len(), 32);
        assert_eq!(json["rules"][0]["id"], "PGHBA001");
        assert_eq!(json["rules"][31]["id"], "PGHBA032");
        let human = render_rules_human();
        assert!(human.contains("PGHBA014"));
        assert!(human.contains("32 rules"));
    }
}
