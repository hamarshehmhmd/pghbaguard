//! Optional `pghbaguard.toml` configuration.
//!
//! When `--config` is omitted, `pghbaguard check` and `pghbaguard test` load
//! `./pghbaguard.toml` if that file exists.

use crate::model::{Error, Severity};
use crate::parser::ParseOptions;
use crate::rules::catalog::normalize_id;
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Resolved configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Config {
    pub fail_on: Option<Severity>,
    pub no_includes: bool,
    pub ignore: BTreeSet<String>,
}

/// Options that apply while linting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LintOptions {
    pub follow_includes: bool,
    pub ignore: BTreeSet<String>,
}

impl Default for LintOptions {
    fn default() -> Self {
        Self {
            follow_includes: true,
            ignore: BTreeSet::new(),
        }
    }
}

impl LintOptions {
    pub fn parse_options(&self) -> ParseOptions {
        ParseOptions {
            follow_includes: self.follow_includes,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    fail_on: Option<String>,
    #[serde(default)]
    no_includes: bool,
    #[serde(default)]
    ignore: Vec<String>,
}

/// Load configuration.
///
/// `explicit` is the `--config` path. When it is absent and `auto_discover`
/// is set, `./pghbaguard.toml` is used if it exists.
pub fn resolve(explicit: Option<&Path>, auto_discover: bool) -> Result<Config, Error> {
    let path = if let Some(path) = explicit {
        Some(path.to_path_buf())
    } else if auto_discover && Path::new("pghbaguard.toml").is_file() {
        Some(PathBuf::from("pghbaguard.toml"))
    } else {
        None
    };
    let Some(path) = path else {
        return Ok(Config::default());
    };
    if !path.is_file() {
        return Err(Error::Config(format!(
            "cannot read {}: not a file",
            path.display()
        )));
    }
    let text = fs::read_to_string(&path)
        .map_err(|err| Error::Config(format!("cannot read {}: {err}", path.display())))?;
    parse_toml(&text).map_err(|err| Error::Config(format!("{}: {err}", path.display())))
}

pub fn parse_toml(text: &str) -> Result<Config, String> {
    let raw: RawConfig = toml::from_str(text).map_err(|err| err.to_string())?;
    let fail_on = match raw.fail_on.as_deref() {
        None => None,
        Some(value) => Some(parse_fail_on(value)?),
    };
    let mut ignore = BTreeSet::new();
    for id in raw.ignore {
        if id.trim().is_empty() {
            return Err("ignore list contains an empty rule id".to_string());
        }
        ignore.insert(normalize_id(&id)?.to_string());
    }
    Ok(Config {
        fail_on,
        no_includes: raw.no_includes,
        ignore,
    })
}

fn parse_fail_on(value: &str) -> Result<Severity, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "error" => Ok(Severity::Error),
        "warning" => Ok(Severity::Warning),
        "info" => Ok(Severity::Info),
        other => Err(format!(
            "fail_on must be error, warning, or info (got \"{other}\")"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_rejects_config() {
        let config = parse_toml(
            "\
fail_on = \"warning\"
no_includes = true
ignore = [\"pghba030\", \"PGHBA031\"]
",
        )
        .unwrap();
        assert_eq!(config.fail_on, Some(Severity::Warning));
        assert!(config.no_includes);
        assert!(config.ignore.contains("PGHBA030"));
        assert!(config.ignore.contains("PGHBA031"));
        assert!(parse_toml("fail_on = \"critical\"\n").is_err());
        assert!(parse_toml("ignore = [\"PGHBA999\"]\n").is_err());
        assert!(parse_toml("unknown = true\n").is_err());
    }
}
