//! Command-line interface for `check`, `test`, and `rules`.

use crate::config::{self, LintOptions};
use crate::model::{ConnType, Error, Severity};
use crate::output::{
    render_github, render_human, render_json, render_rules_human, render_rules_json, render_sarif,
    render_simulation_human, render_simulation_json,
};
use crate::rules::catalog::normalize_id;
use crate::simulator::{simulate, Connection, TargetAddr};
use crate::{analyze_path, analyze_source, exit_status, lint_inputs, ParseOptions};
use clap::{ColorChoice, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use std::ffi::OsString;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Captured result of one invocation. `main` prints it and exits with `code`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Run pghbaguard. `args` includes the program name.
pub fn run<I, T>(args: I) -> RunOutput
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    run_with_stdin(args, None)
}

/// Like [`run`], but use `stdin` instead of the process stdin when a path is `-`.
pub fn run_with_stdin<I, T>(args: I, stdin: Option<&str>) -> RunOutput
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match parse(args) {
        Ok(cli) => dispatch(cli, stdin),
        Err(err) => clap_output(err),
    }
}

fn parse<I, T>(args: I) -> Result<Cli, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let command = Cli::command().color(ColorChoice::Never);
    let matches = command.try_get_matches_from(args)?;
    Cli::from_arg_matches(&matches)
}

fn clap_output(err: clap::Error) -> RunOutput {
    let code = if err.use_stderr() { 2 } else { 0 };
    let mut text = err.to_string();
    if !text.ends_with('\n') {
        text.push('\n');
    }
    if err.use_stderr() {
        RunOutput {
            code,
            stdout: String::new(),
            stderr: text,
        }
    } else {
        RunOutput {
            code,
            stdout: text,
            stderr: String::new(),
        }
    }
}

fn dispatch(cli: Cli, stdin: Option<&str>) -> RunOutput {
    match cli.command {
        Command::Check(args) => cmd_check(args, stdin),
        Command::Test(args) => cmd_test(args, stdin),
        Command::Rules(args) => cmd_rules(args),
    }
}

#[derive(Parser)]
#[command(
    name = "pghbaguard",
    version,
    about = "Fast offline security linter and connection simulator for PostgreSQL pg_hba.conf",
    arg_required_else_help = true
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Lint pg_hba.conf files.
    Check(CheckArgs),
    /// Simulate first-match-wins for one connection.
    Test(TestArgs),
    /// List built-in rules.
    Rules(RulesArgs),
}

#[derive(Parser)]
struct CheckArgs {
    /// Files to lint. Use `-` to read stdin. Defaults to `pg_hba.conf`.
    #[arg(value_name = "PATH")]
    paths: Vec<PathBuf>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
    format: OutputFormat,
    /// Minimum severity that produces exit code 1.
    #[arg(long, value_enum)]
    fail_on: Option<SeverityArg>,
    /// Rule IDs to suppress. Repeat the flag or separate IDs with commas.
    #[arg(long = "ignore", value_name = "RULE_ID", value_delimiter = ',')]
    ignore: Vec<String>,
    /// TOML config file. `./pghbaguard.toml` is used when this is omitted and the file exists.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Do not follow include, include_if_exists, or include_dir.
    #[arg(long)]
    no_includes: bool,
}

#[derive(Parser)]
struct TestArgs {
    /// pg_hba.conf file. Use `-` to read stdin.
    #[arg(value_name = "FILE")]
    file: PathBuf,
    /// Connection type: local, host, hostssl, hostnossl, hostgssenc, or hostnogssenc.
    ///
    /// `host`, `hostnossl`, and `hostnogssenc` simulate plain TCP. `hostssl` simulates TLS.
    /// `hostgssenc` simulates GSSAPI encryption.
    #[arg(long = "type", value_enum, value_name = "TYPE")]
    kind: ConnArg,
    /// Database name the client requested.
    #[arg(long, value_name = "DB")]
    db: String,
    /// User name the client requested.
    #[arg(long, value_name = "USER")]
    user: String,
    /// Client IP or hostname. Required for TCP connections.
    #[arg(long, value_name = "IP_OR_HOST")]
    address: Option<String>,
    /// Output format.
    #[arg(long, value_enum, default_value_t = SimFormat::Human)]
    format: SimFormat,
    /// TOML config file. Only `no_includes` is used.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Do not follow include directives.
    #[arg(long)]
    no_includes: bool,
}

#[derive(Parser)]
struct RulesArgs {
    /// Output format.
    #[arg(long, value_enum, default_value_t = RulesFormat::Human)]
    format: RulesFormat,
}

#[derive(Clone, Copy, ValueEnum)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
    Github,
}

impl fmt::Display for OutputFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            OutputFormat::Human => "human",
            OutputFormat::Json => "json",
            OutputFormat::Sarif => "sarif",
            OutputFormat::Github => "github",
        })
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum SimFormat {
    Human,
    Json,
}

impl fmt::Display for SimFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SimFormat::Human => "human",
            SimFormat::Json => "json",
        })
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum RulesFormat {
    Human,
    Json,
}

impl fmt::Display for RulesFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RulesFormat::Human => "human",
            RulesFormat::Json => "json",
        })
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum SeverityArg {
    Error,
    Warning,
    Info,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Error => Severity::Error,
            SeverityArg::Warning => Severity::Warning,
            SeverityArg::Info => Severity::Info,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum ConnArg {
    Local,
    Host,
    Hostssl,
    Hostnossl,
    Hostgssenc,
    Hostnogssenc,
}

impl ConnArg {
    fn conn_type(self) -> ConnType {
        match self {
            ConnArg::Local => ConnType::Local,
            ConnArg::Host => ConnType::Host,
            ConnArg::Hostssl => ConnType::HostSsl,
            ConnArg::Hostnossl => ConnType::HostNoSsl,
            ConnArg::Hostgssenc => ConnType::HostGssEnc,
            ConnArg::Hostnogssenc => ConnType::HostNoGssEnc,
        }
    }
}

fn cmd_check(args: CheckArgs, stdin: Option<&str>) -> RunOutput {
    let config = match config::resolve(args.config.as_deref(), true) {
        Ok(config) => config,
        Err(err) => return fail(err),
    };
    let fail_on = args
        .fail_on
        .map(Severity::from)
        .unwrap_or(config.fail_on.unwrap_or(Severity::Error));
    let ignore = match merge_ignore(&config.ignore, &args.ignore) {
        Ok(ignore) => ignore,
        Err(err) => return fail(err),
    };
    let opts = LintOptions {
        follow_includes: !args.no_includes && !config.no_includes,
        ignore,
    };
    let paths = if args.paths.is_empty() {
        vec![PathBuf::from("pg_hba.conf")]
    } else {
        args.paths
    };
    let stdin_text = if paths.iter().any(|path| path.as_os_str() == "-") {
        match take_stdin(stdin) {
            Ok(text) => Some(text),
            Err(err) => return usage(format!("cannot read stdin: {err}")),
        }
    } else {
        None
    };
    match lint_inputs(&paths, stdin_text.as_deref(), &opts) {
        Ok(findings) => {
            let stdout = match args.format {
                OutputFormat::Human => render_human(&findings),
                OutputFormat::Json => render_json(&findings),
                OutputFormat::Sarif => render_sarif(&findings),
                OutputFormat::Github => render_github(&findings),
            };
            RunOutput {
                code: exit_status(&findings, fail_on),
                stdout,
                stderr: String::new(),
            }
        }
        Err(err) => fail(err),
    }
}

fn cmd_test(args: TestArgs, stdin: Option<&str>) -> RunOutput {
    if args.db.is_empty() || args.user.is_empty() {
        return usage("--db and --user must be non-empty".to_string());
    }
    let conn_type = args.kind.conn_type();
    let address = match args.address.as_deref() {
        Some("") => return usage("--address must be non-empty".to_string()),
        Some(value) => Some(TargetAddr::parse(value)),
        None if conn_type.is_tcp() => {
            return usage("--address is required for TCP connections".to_string());
        }
        None => None,
    };
    let config = match config::resolve(args.config.as_deref(), true) {
        Ok(config) => config,
        Err(err) => return fail(err),
    };
    let parse_opts = ParseOptions {
        follow_includes: !args.no_includes && !config.no_includes,
    };
    let analysis = if args.file.as_os_str() == "-" {
        let text = match take_stdin(stdin) {
            Ok(text) => text,
            Err(err) => return usage(format!("cannot read stdin: {err}")),
        };
        analyze_source(Path::new("<stdin>"), &text, &parse_opts)
    } else {
        match analyze_path(&args.file, &parse_opts) {
            Ok(analysis) => analysis,
            Err(err) => return fail(err),
        }
    };
    let connection = Connection {
        conn_type,
        database: args.db,
        user: args.user,
        address,
    };
    let mut simulation = simulate(&analysis.rules, &connection);
    let skipped = analysis
        .findings
        .iter()
        .filter(|finding| finding.severity == Severity::Error)
        .count();
    if skipped > 0 {
        simulation.notes.push(format!(
            "{skipped} line(s) were skipped because PostgreSQL would refuse to load them"
        ));
    }
    if conn_type == ConnType::Local && args.address.is_some() {
        simulation
            .notes
            .push("address is ignored for local connections".to_string());
    }
    let stdout = match args.format {
        SimFormat::Human => render_simulation_human(&simulation),
        SimFormat::Json => render_simulation_json(&simulation),
    };
    RunOutput {
        code: 0,
        stdout,
        stderr: String::new(),
    }
}

fn cmd_rules(args: RulesArgs) -> RunOutput {
    let stdout = match args.format {
        RulesFormat::Human => render_rules_human(),
        RulesFormat::Json => render_rules_json(),
    };
    RunOutput {
        code: 0,
        stdout,
        stderr: String::new(),
    }
}

fn merge_ignore(
    config: &std::collections::BTreeSet<String>,
    extra: &[String],
) -> Result<std::collections::BTreeSet<String>, Error> {
    let mut ignore = config.clone();
    for id in extra {
        let normalized = normalize_id(id).map_err(Error::Usage)?;
        ignore.insert(normalized.to_string());
    }
    Ok(ignore)
}

fn take_stdin(provided: Option<&str>) -> Result<String, String> {
    if let Some(text) = provided {
        return Ok(text.to_string());
    }
    let mut buf = String::new();
    std::io::stdin()
        .read_to_string(&mut buf)
        .map_err(|err| err.to_string())?;
    Ok(buf)
}

fn fail(err: Error) -> RunOutput {
    RunOutput {
        code: 2,
        stdout: String::new(),
        stderr: format!("error: {err}\n"),
    }
}

fn usage(message: String) -> RunOutput {
    fail(Error::Usage(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_and_usage_exit_codes() {
        let rules = run(["pghbaguard", "rules"]);
        assert_eq!(rules.code, 0);
        assert!(rules.stdout.contains("PGHBA001"));
        assert!(rules.stdout.contains("32 rules"));

        let help = run(["pghbaguard", "--help"]);
        assert_eq!(help.code, 0);
        assert!(help.stdout.contains("check"));
        assert!(help.stderr.is_empty());

        let missing = run(["pghbaguard", "test"]);
        assert_eq!(missing.code, 2);
        assert!(!missing.stderr.is_empty());

        let bad_ignore = run(["pghbaguard", "check", "--ignore", "PGHBA999", "pg_hba.conf"]);
        assert_eq!(bad_ignore.code, 2);
        assert!(bad_ignore.stderr.contains("PGHBA999"));
    }

    #[test]
    fn stdin_check_respects_fail_on_and_ignore() {
        let output = run_with_stdin(
            [
                "pghbaguard",
                "check",
                "-",
                "--format",
                "json",
                "--fail-on",
                "warning",
                "--ignore",
                "PGHBA018",
            ],
            Some("local all all trust\n"),
        );
        assert_eq!(output.code, 0, "{}", output.stderr);
        let json: serde_json::Value = serde_json::from_str(&output.stdout).unwrap();
        assert_eq!(json["summary"]["total"], 0);
    }
}
