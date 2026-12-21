//! PostgreSQL 14–17 `pg_hba.conf` parser.
//!
//! The tokenizer follows the server: backslash-newline continuations are
//! joined, `#` starts a comment outside double quotes, `""` is a literal
//! quote, and fields are whitespace-separated. Database and user fields are
//! then split on commas, with quotes and `/regex/` entries kept intact.

use crate::cidr::{Cidr, CidrError, MaskError};
use crate::model::{
    AddressSpec, Analysis, AuthMethod, AuthOption, ConnType, Error, Finding, HbaRule, NameSpec,
    SourceSpan,
};
use crate::rules::catalog::emit;
use crate::rules::hygiene;
use crate::rules::syntax;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Controls include expansion. `@file` name lists are always read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    pub follow_includes: bool,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            follow_includes: true,
        }
    }
}

const MAX_INCLUDE_DEPTH: usize = 32;

/// Parse a file from disk. A missing top-level file is an error.
///
/// Missing `include` targets become [`Finding`]s (`PGHBA012`) instead.
pub fn analyze_path(path: &Path, opts: &ParseOptions) -> Result<Analysis, Error> {
    if path.is_dir() {
        return Err(Error::Usage(format!(
            "{} is a directory; pass a pg_hba.conf file",
            path.display()
        )));
    }
    let source = read_utf8(path).map_err(|message| Error::Io {
        path: path.to_path_buf(),
        message,
    })?;
    Ok(analyze_source(path, &source, opts))
}

/// Parse `source` as if it came from `display_path`.
///
/// Relative includes and `@file` references resolve against the parent of
/// `display_path`. The display path `<stdin>` resolves them against the
/// current directory.
pub fn analyze_source(display_path: &Path, source: &str, opts: &ParseOptions) -> Analysis {
    let mut ctx = Context::new(*opts);
    ctx.parse_string(display_path, source);
    Analysis {
        rules: ctx.rules,
        findings: ctx.findings,
    }
}

struct Context {
    opts: ParseOptions,
    stack: Vec<PathBuf>,
    hygiene_done: Vec<PathBuf>,
    rules: Vec<HbaRule>,
    findings: Vec<Finding>,
}

impl Context {
    fn new(opts: ParseOptions) -> Self {
        Self {
            opts,
            stack: Vec::new(),
            hygiene_done: Vec::new(),
            rules: Vec::new(),
            findings: Vec::new(),
        }
    }

    fn parse_string(&mut self, display: &Path, source: &str) {
        let id = path_id(display);
        if self.stack.iter().any(|path| path == &id) {
            return;
        }
        self.stack.push(id.clone());
        if !self.hygiene_done.iter().any(|path| path == &id) {
            self.hygiene_done.push(id);
            let file = display_name(display);
            self.findings.extend(hygiene::check(&file, source));
        }
        let mut text = source.replace('\r', "");
        if text.starts_with('\u{feff}') {
            text = text.trim_start_matches('\u{feff}').to_string();
        }
        let lines = logical_lines(&text);
        for (line_no, logical) in lines {
            self.parse_logical(display, line_no, &logical);
        }
        self.stack.pop();
    }

    fn parse_logical(&mut self, display: &Path, line_no: usize, logical: &str) {
        let snippet = logical.trim_end().to_string();
        let file = display_name(display);
        let tokens = match strip_comment(logical) {
            Err(column) => {
                self.findings.push(emit(
                    "PGHBA010",
                    &file,
                    line_no,
                    column,
                    &snippet,
                    "unclosed double quote",
                ));
                return;
            }
            Ok(code) => {
                if code.trim().is_empty() {
                    return;
                }
                match tokenize(code) {
                    Ok(tokens) => tokens,
                    Err(column) => {
                        self.findings.push(emit(
                            "PGHBA010",
                            &file,
                            line_no,
                            column,
                            &snippet,
                            "unclosed double quote",
                        ));
                        return;
                    }
                }
            }
        };
        if tokens.is_empty() {
            return;
        }
        match tokens[0].text.as_str() {
            "include" | "include_if_exists" | "include_dir" => {
                self.parse_include(display, line_no, &snippet, &tokens);
            }
            other => {
                if ConnType::parse(other).is_some() {
                    self.parse_record(display, line_no, &snippet, &tokens);
                } else {
                    self.findings.push(emit(
                        "PGHBA001",
                        &file,
                        line_no,
                        tokens[0].column,
                        &snippet,
                        format!("unknown connection record type \"{other}\""),
                    ));
                }
            }
        }
    }

    fn parse_include(&mut self, display: &Path, line_no: usize, snippet: &str, tokens: &[Token]) {
        let file = display_name(display);
        let directive = tokens[0].text.as_str();
        if tokens.len() < 2 {
            self.findings.push(emit(
                "PGHBA002",
                &file,
                line_no,
                tokens[0].column,
                snippet,
                format!("{directive} requires a path"),
            ));
            return;
        }
        if tokens.len() > 2 {
            self.findings.push(emit(
                "PGHBA002",
                &file,
                line_no,
                tokens[2].column,
                snippet,
                format!("{directive} has an unexpected extra field"),
            ));
            return;
        }
        let path_text = match unquote_entire(&tokens[1].text) {
            Ok(path) if !path.is_empty() => path,
            Ok(_) => {
                self.findings.push(emit(
                    "PGHBA002",
                    &file,
                    line_no,
                    tokens[1].column,
                    snippet,
                    format!("{directive} path is empty"),
                ));
                return;
            }
            Err(message) => {
                self.findings.push(emit(
                    "PGHBA010",
                    &file,
                    line_no,
                    tokens[1].column,
                    snippet,
                    message,
                ));
                return;
            }
        };
        if !self.opts.follow_includes {
            return;
        }
        let child = resolve_relative(display, &path_text);
        let optional = directive == "include_if_exists";
        let is_dir = directive == "include_dir";
        self.load_include(
            &child,
            optional,
            is_dir,
            Site {
                file: &file,
                line: line_no,
                column: tokens[1].column,
                snippet,
            },
        );
    }

    fn load_include(&mut self, child: &Path, optional: bool, is_dir: bool, site: Site<'_>) {
        if self.stack.len() >= MAX_INCLUDE_DEPTH {
            self.findings
                .push(site.finding("PGHBA011", "include depth exceeded"));
            return;
        }
        if !child.exists() {
            if optional && !is_dir {
                return;
            }
            self.findings.push(site.finding(
                "PGHBA012",
                format!("include target does not exist: {}", child.display()),
            ));
            return;
        }
        let id = path_id(child);
        if self.stack.iter().any(|path| path == &id) {
            self.findings.push(site.finding(
                "PGHBA011",
                format!("include cycle involving {}", child.display()),
            ));
            return;
        }
        if is_dir {
            if !child.is_dir() {
                self.findings.push(site.finding(
                    "PGHBA012",
                    format!("include_dir target is not a directory: {}", child.display()),
                ));
                return;
            }
            self.stack.push(id);
            match conf_files(child) {
                Ok(files) => {
                    for included in files {
                        self.read_included(&included, site);
                    }
                }
                Err(message) => self.findings.push(site.finding(
                    "PGHBA012",
                    format!(
                        "cannot read include directory {}: {message}",
                        child.display()
                    ),
                )),
            }
            self.stack.pop();
            return;
        }
        if child.is_dir() {
            self.findings.push(site.finding(
                "PGHBA012",
                format!(
                    "include target is a directory; use include_dir: {}",
                    child.display()
                ),
            ));
            return;
        }
        self.read_included(child, site);
    }

    fn read_included(&mut self, path: &Path, site: Site<'_>) {
        match read_utf8(path) {
            Ok(text) => self.parse_string(path, &text),
            Err(message) => self.findings.push(site.finding(
                "PGHBA012",
                format!("cannot read include {}: {message}", path.display()),
            )),
        }
    }

    fn parse_record(&mut self, display: &Path, line_no: usize, snippet: &str, tokens: &[Token]) {
        let file = display_name(display);
        let conn_type = match ConnType::parse(&tokens[0].text) {
            Some(conn_type) => conn_type,
            None => return,
        };
        if tokens.len() < 3 {
            self.findings.push(emit(
                "PGHBA002",
                &file,
                line_no,
                tokens[0].column,
                snippet,
                "missing database or user field",
            ));
            return;
        }
        let databases = match expand_names(
            &tokens[1],
            NameKind::Database,
            display,
            &file,
            line_no,
            snippet,
        ) {
            Ok(names) => names,
            Err(finding) => {
                self.findings.push(finding);
                return;
            }
        };
        let users = match expand_names(&tokens[2], NameKind::User, display, &file, line_no, snippet)
        {
            Ok(names) => names,
            Err(finding) => {
                self.findings.push(finding);
                return;
            }
        };
        if databases.is_empty() || users.is_empty() {
            self.findings.push(emit(
                "PGHBA002",
                &file,
                line_no,
                tokens[1].column,
                snippet,
                "database and user fields must name at least one entry",
            ));
            return;
        }

        let mut index = 3usize;
        let (address, address_column) = if conn_type.is_tcp() {
            if index >= tokens.len() {
                self.findings.push(emit(
                    "PGHBA002",
                    &file,
                    line_no,
                    tokens[2].column,
                    snippet,
                    "missing address field",
                ));
                return;
            }
            let column = tokens[index].column;
            match parse_address(tokens, &mut index, &file, line_no, snippet) {
                Ok(address) => (Some(address), Some(column)),
                Err(finding) => {
                    self.findings.push(finding);
                    return;
                }
            }
        } else {
            if tokens.len() == 3 {
                self.findings.push(emit(
                    "PGHBA002",
                    &file,
                    line_no,
                    tokens[2].column,
                    snippet,
                    "missing authentication method",
                ));
                return;
            }
            let first = &tokens[3];
            if AuthMethod::parse(&first.text).is_none() {
                let later_method = tokens
                    .iter()
                    .skip(4)
                    .any(|token| AuthMethod::parse(&token.text).is_some());
                if later_method || looks_like_address(&first.text) {
                    self.findings.push(emit(
                        "PGHBA003",
                        &file,
                        line_no,
                        first.column,
                        snippet,
                        format!("address \"{}\" supplied on a local record", first.text),
                    ));
                } else {
                    self.findings.push(emit(
                        "PGHBA007",
                        &file,
                        line_no,
                        first.column,
                        snippet,
                        format!("unknown authentication method \"{}\"", first.text),
                    ));
                }
                return;
            }
            (None, None)
        };

        if index >= tokens.len() {
            self.findings.push(emit(
                "PGHBA002",
                &file,
                line_no,
                tokens.last().map(|token| token.column).unwrap_or(1),
                snippet,
                "missing authentication method",
            ));
            return;
        }
        let method_token = &tokens[index];
        let Some(method) = AuthMethod::parse(&method_token.text) else {
            self.findings.push(emit(
                "PGHBA007",
                &file,
                line_no,
                method_token.column,
                snippet,
                format!("unknown authentication method \"{}\"", method_token.text),
            ));
            return;
        };
        index += 1;

        let mut options = Vec::new();
        let mut option_errors = Vec::new();
        for token in &tokens[index..] {
            match parse_option(token) {
                Ok(option) => options.push(option),
                Err(message) => option_errors.push(emit(
                    "PGHBA009",
                    &file,
                    line_no,
                    token.column,
                    snippet,
                    message,
                )),
            }
        }
        if !option_errors.is_empty() {
            self.findings.extend(option_errors);
            return;
        }

        let rule = HbaRule {
            conn_type,
            databases,
            users,
            address,
            method,
            options,
            location: SourceSpan {
                file: file.clone(),
                line: line_no,
                column: tokens[0].column,
            },
            method_column: method_token.column,
            address_column,
            raw: snippet.to_string(),
        };
        let problems = syntax::validate(&rule);
        if problems.is_empty() {
            self.rules.push(rule);
        } else {
            self.findings.extend(problems);
        }
    }
}

#[derive(Clone, Copy)]
enum NameKind {
    Database,
    User,
}

impl NameKind {
    fn as_str(self) -> &'static str {
        match self {
            NameKind::Database => "database",
            NameKind::User => "user",
        }
    }
}

struct Token {
    text: String,
    column: usize,
}

#[derive(Clone, Copy)]
struct Site<'a> {
    file: &'a str,
    line: usize,
    column: usize,
    snippet: &'a str,
}

impl Site<'_> {
    fn finding(&self, id: &str, message: impl Into<String>) -> Finding {
        emit(id, self.file, self.line, self.column, self.snippet, message)
    }
}

#[allow(clippy::result_large_err)]
fn expand_names(
    token: &Token,
    kind: NameKind,
    base_file: &Path,
    file: &str,
    line_no: usize,
    snippet: &str,
) -> Result<Vec<NameSpec>, Finding> {
    let elements = split_elements(&token.text).map_err(|error| {
        let (id, message) = match error {
            SplitError::Empty => ("PGHBA002", format!("empty entry in {} list", kind.as_str())),
            SplitError::Junk => (
                "PGHBA002",
                format!("unexpected characters in {} list", kind.as_str()),
            ),
            SplitError::BadRegex => (
                "PGHBA002",
                "regular expression is missing its closing '/'".to_string(),
            ),
            SplitError::Unclosed => ("PGHBA010", "unclosed double quote".to_string()),
        };
        emit(id, file, line_no, token.column, snippet, message)
    })?;
    let mut names = Vec::new();
    for element in elements {
        names.extend(interpret_element(
            &element,
            kind,
            base_file,
            file,
            line_no,
            token.column,
            snippet,
        )?);
    }
    Ok(names)
}

struct RawElem {
    text: String,
    quoted: bool,
}

enum SplitError {
    Empty,
    Unclosed,
    Junk,
    BadRegex,
}

fn split_elements(field: &str) -> Result<Vec<RawElem>, SplitError> {
    if field.is_empty() {
        return Err(SplitError::Empty);
    }
    let chars: Vec<char> = field.chars().collect();
    let mut index = 0;
    let mut elements = Vec::new();
    loop {
        if index >= chars.len() {
            return Err(SplitError::Empty);
        }
        if chars[index] == '"' {
            index += 1;
            let mut text = String::new();
            let mut closed = false;
            while index < chars.len() {
                if chars[index] == '"' {
                    if index + 1 < chars.len() && chars[index + 1] == '"' {
                        text.push('"');
                        index += 2;
                        continue;
                    }
                    index += 1;
                    closed = true;
                    break;
                }
                text.push(chars[index]);
                index += 1;
            }
            if !closed {
                return Err(SplitError::Unclosed);
            }
            if index < chars.len() && chars[index] != ',' {
                return Err(SplitError::Junk);
            }
            elements.push(RawElem { text, quoted: true });
        } else if chars[index] == '/' {
            let start = index;
            index += 1;
            let mut closed = false;
            while index < chars.len() {
                if chars[index] == '/' {
                    index += 1;
                    closed = true;
                    break;
                }
                index += 1;
            }
            if !closed {
                return Err(SplitError::BadRegex);
            }
            if index < chars.len() && chars[index] != ',' {
                return Err(SplitError::Junk);
            }
            elements.push(RawElem {
                text: chars[start..index].iter().collect(),
                quoted: false,
            });
        } else {
            let start = index;
            while index < chars.len() && chars[index] != ',' {
                index += 1;
            }
            if start == index {
                return Err(SplitError::Empty);
            }
            elements.push(RawElem {
                text: chars[start..index].iter().collect(),
                quoted: false,
            });
        }
        if index >= chars.len() {
            break;
        }
        if chars[index] != ',' {
            return Err(SplitError::Junk);
        }
        index += 1;
    }
    if elements.is_empty() {
        return Err(SplitError::Empty);
    }
    Ok(elements)
}

#[allow(clippy::result_large_err)]
fn interpret_element(
    element: &RawElem,
    kind: NameKind,
    base_file: &Path,
    file: &str,
    line_no: usize,
    column: usize,
    snippet: &str,
) -> Result<Vec<NameSpec>, Finding> {
    let fail = |id: &str, message: String| emit(id, file, line_no, column, snippet, message);
    if element.quoted {
        if element.text.is_empty() {
            return Err(fail(
                "PGHBA002",
                format!("empty quoted {} name", kind.as_str()),
            ));
        }
        return Ok(vec![NameSpec::Exact(element.text.clone())]);
    }
    let text = element.text.as_str();
    if text == "all" {
        return Ok(vec![NameSpec::All]);
    }
    if matches!(kind, NameKind::Database) {
        match text {
            "sameuser" => return Ok(vec![NameSpec::SameUser]),
            "samerole" | "samegroup" => return Ok(vec![NameSpec::SameRole]),
            "replication" => return Ok(vec![NameSpec::Replication]),
            _ => {}
        }
    }
    if let Some(pattern) = text
        .strip_prefix('/')
        .and_then(|rest| rest.strip_suffix('/'))
    {
        if let Err(error) = regex::Regex::new(pattern) {
            return Err(fail(
                "PGHBA002",
                format!("invalid regular expression \"{pattern}\": {error}"),
            ));
        }
        return Ok(vec![NameSpec::Regex(pattern.to_string())]);
    }
    if let Some(rest) = text.strip_prefix('@') {
        let spec = if rest.starts_with('"') {
            unquote_entire(rest).map_err(|message| fail("PGHBA010", message))?
        } else {
            rest.to_string()
        };
        if spec.is_empty() {
            return Err(fail(
                "PGHBA002",
                format!("empty @file in {} list", kind.as_str()),
            ));
        }
        let path = resolve_relative(base_file, &spec);
        return load_name_file(&path, kind).map_err(|message| {
            fail(
                "PGHBA002",
                format!(
                    "cannot read {} name file {}: {message}",
                    kind.as_str(),
                    path.display()
                ),
            )
        });
    }
    if matches!(kind, NameKind::User) {
        if let Some(group) = text.strip_prefix('+') {
            if group.is_empty() {
                return Err(fail("PGHBA002", "empty +role group name".to_string()));
            }
            return Ok(vec![NameSpec::Group(group.to_string())]);
        }
    }
    if text.contains('"') {
        return Err(fail(
            "PGHBA002",
            format!("malformed {} name \"{text}\"", kind.as_str()),
        ));
    }
    Ok(vec![NameSpec::Exact(text.to_string())])
}

fn load_name_file(path: &Path, kind: NameKind) -> Result<Vec<NameSpec>, String> {
    if path.is_dir() {
        return Err("path is a directory".to_string());
    }
    let text = read_utf8(path)?;
    let mut names = Vec::new();
    for raw_line in text.split('\n') {
        let raw_line = raw_line.trim_end_matches('\r');
        let code = strip_comment(raw_line).map_err(|_| "unclosed quote".to_string())?;
        let code = code.trim();
        if code.is_empty() {
            continue;
        }
        let (body, quoted) = if code.starts_with('"') {
            (unquote_entire(code)?, true)
        } else {
            (code.to_string(), false)
        };
        if body.is_empty() {
            continue;
        }
        if quoted {
            names.push(NameSpec::Exact(body));
            continue;
        }
        if matches!(kind, NameKind::User) && body.starts_with('+') {
            if let Some(group) = body.strip_prefix('+') {
                if group.is_empty() {
                    return Err("empty +role group name".to_string());
                }
                names.push(NameSpec::Group(group.to_string()));
                continue;
            }
        }
        if let Some(pattern) = body
            .strip_prefix('/')
            .and_then(|rest| rest.strip_suffix('/'))
        {
            regex::Regex::new(pattern).map_err(|error| error.to_string())?;
            names.push(NameSpec::Regex(pattern.to_string()));
            continue;
        }
        names.push(NameSpec::Exact(body));
    }
    if names.is_empty() {
        return Err("file contains no names".to_string());
    }
    Ok(names)
}

#[allow(clippy::result_large_err)]
fn parse_address(
    tokens: &[Token],
    index: &mut usize,
    file: &str,
    line_no: usize,
    snippet: &str,
) -> Result<AddressSpec, Finding> {
    let token = tokens.get(*index).ok_or_else(|| {
        emit(
            "PGHBA002",
            file,
            line_no,
            1,
            snippet,
            "missing address field",
        )
    })?;
    let column = token.column;
    let text = token.text.clone();
    *index += 1;
    if text == "all" {
        return Ok(AddressSpec::All);
    }
    if text == "samehost" {
        return Ok(AddressSpec::SameHost);
    }
    if text == "samenet" {
        return Ok(AddressSpec::SameNet);
    }
    if text.contains('/') {
        return match Cidr::parse(&text) {
            Ok(cidr) => Ok(AddressSpec::Cidr(cidr)),
            Err(CidrError::InvalidIp) => Err(emit(
                "PGHBA004",
                file,
                line_no,
                column,
                snippet,
                format!("invalid IP address in \"{text}\""),
            )),
            Err(CidrError::InvalidPrefix) => Err(emit(
                "PGHBA005",
                file,
                line_no,
                column,
                snippet,
                format!("invalid CIDR prefix in \"{text}\""),
            )),
            Err(CidrError::HostBitsSet) => Err(emit(
                "PGHBA005",
                file,
                line_no,
                column,
                snippet,
                format!("address \"{text}\" has host bits set"),
            )),
        };
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        let Some(mask) = tokens.get(*index) else {
            return Err(emit(
                "PGHBA002",
                file,
                line_no,
                column,
                snippet,
                format!("IP address {text} requires a netmask"),
            ));
        };
        if AuthMethod::parse(&mask.text).is_some() {
            return Err(emit(
                "PGHBA002",
                file,
                line_no,
                column,
                snippet,
                format!("IP address {text} requires a netmask before the auth method"),
            ));
        }
        let mask_text = mask.text.clone();
        let mask_column = mask.column;
        *index += 1;
        return match Cidr::from_ip_and_mask(ip, &mask_text) {
            Ok(cidr) => Ok(AddressSpec::Cidr(cidr)),
            Err(MaskError::HostBitsSet) => Err(emit(
                "PGHBA005",
                file,
                line_no,
                column,
                snippet,
                format!("address {text} {mask_text} has host bits set"),
            )),
            Err(MaskError::NonContiguous) => Err(emit(
                "PGHBA006",
                file,
                line_no,
                mask_column,
                snippet,
                format!("netmask {mask_text} is not contiguous"),
            )),
            Err(MaskError::FamilyMismatch) => Err(emit(
                "PGHBA006",
                file,
                line_no,
                mask_column,
                snippet,
                format!("netmask {mask_text} does not match the address family of {text}"),
            )),
            Err(MaskError::InvalidMask) => Err(emit(
                "PGHBA006",
                file,
                line_no,
                mask_column,
                snippet,
                format!("invalid netmask \"{mask_text}\""),
            )),
        };
    }
    if let Some(suffix) = text.strip_prefix('.') {
        if suffix.is_empty() || suffix.contains('"') {
            return Err(emit(
                "PGHBA004",
                file,
                line_no,
                column,
                snippet,
                format!("invalid domain suffix \"{text}\""),
            ));
        }
        return Ok(AddressSpec::DomainSuffix(suffix.to_string()));
    }
    if text.contains('"') || text.contains(',') {
        return Err(emit(
            "PGHBA004",
            file,
            line_no,
            column,
            snippet,
            format!("invalid address \"{text}\""),
        ));
    }
    Ok(AddressSpec::Hostname(text))
}

fn looks_like_address(text: &str) -> bool {
    matches!(text, "all" | "samehost" | "samenet")
        || text.contains('/')
        || text.parse::<IpAddr>().is_ok()
        || text.starts_with('.')
}

fn parse_option(token: &Token) -> Result<AuthOption, String> {
    let Some((key, raw_value)) = token.text.split_once('=') else {
        return Err(format!(
            "authentication option \"{}\" is missing '='",
            token.text
        ));
    };
    if key.is_empty()
        || !key.chars().next().is_some_and(|ch| ch.is_ascii_lowercase())
        || !key
            .chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
    {
        return Err(format!("authentication option name \"{key}\" is malformed"));
    }
    let value = unquote_entire(raw_value)?;
    Ok(AuthOption {
        key: key.to_string(),
        value,
        column: token.column,
    })
}

fn unquote_entire(raw: &str) -> Result<String, String> {
    let chars: Vec<char> = raw.chars().collect();
    if chars.first() != Some(&'"') {
        if raw.contains('"') {
            return Err("unexpected quote in field".to_string());
        }
        return Ok(raw.to_string());
    }
    let mut index = 1;
    let mut out = String::new();
    while index < chars.len() {
        if chars[index] == '"' {
            if index + 1 < chars.len() && chars[index + 1] == '"' {
                out.push('"');
                index += 2;
                continue;
            }
            if index + 1 != chars.len() {
                return Err("trailing junk after quoted field".to_string());
            }
            return Ok(out);
        }
        out.push(chars[index]);
        index += 1;
    }
    Err("unclosed double quote".to_string())
}

fn strip_comment(line: &str) -> Result<&str, usize> {
    let mut in_quote = false;
    let mut quote_column = 1usize;
    let mut column = 0usize;
    let mut chars = line.char_indices().peekable();
    while let Some((byte_index, ch)) = chars.next() {
        column += 1;
        if ch == '"' {
            if in_quote {
                if matches!(chars.peek(), Some((_, '"'))) {
                    chars.next();
                    column += 1;
                    continue;
                }
                in_quote = false;
            } else {
                in_quote = true;
                quote_column = column;
            }
        } else if ch == '#' && !in_quote {
            return Ok(&line[..byte_index]);
        }
    }
    if in_quote {
        Err(quote_column)
    } else {
        Ok(line)
    }
}

fn tokenize(line: &str) -> Result<Vec<Token>, usize> {
    let chars: Vec<char> = line.chars().collect();
    let mut index = 0;
    let mut tokens = Vec::new();
    while index < chars.len() {
        while index < chars.len() && chars[index].is_whitespace() {
            index += 1;
        }
        if index >= chars.len() {
            break;
        }
        let start = index;
        let mut in_quote = false;
        let mut quote_column = start + 1;
        while index < chars.len() {
            let ch = chars[index];
            if in_quote {
                if ch == '"' {
                    if index + 1 < chars.len() && chars[index + 1] == '"' {
                        index += 2;
                        continue;
                    }
                    in_quote = false;
                    index += 1;
                    continue;
                }
                index += 1;
                continue;
            }
            if ch == '"' {
                in_quote = true;
                quote_column = index + 1;
                index += 1;
                continue;
            }
            if ch.is_whitespace() {
                break;
            }
            index += 1;
        }
        if in_quote {
            return Err(quote_column);
        }
        tokens.push(Token {
            text: chars[start..index].iter().collect(),
            column: start + 1,
        });
    }
    Ok(tokens)
}

fn logical_lines(source: &str) -> Vec<(usize, String)> {
    let mut lines: Vec<&str> = source.split('\n').collect();
    if source.ends_with('\n') && lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start = 1usize;
    let mut pending = false;
    for (idx, line) in lines.iter().enumerate() {
        let line_no = idx + 1;
        if !pending {
            start = line_no;
        }
        if let Some(prefix) = line.strip_suffix('\\') {
            buf.push_str(prefix);
            pending = true;
        } else {
            buf.push_str(line);
            out.push((start, std::mem::take(&mut buf)));
            pending = false;
        }
    }
    if pending {
        out.push((start, buf));
    }
    out
}

fn conf_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|err| err.to_string())? {
        let entry = entry.map_err(|err| err.to_string())?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.') || !name.ends_with(".conf") {
            continue;
        }
        let path = entry.path();
        if path.is_dir() {
            continue;
        }
        files.push(path);
    }
    files.sort_by(|left, right| {
        left.file_name()
            .cmp(&right.file_name())
            .then_with(|| left.cmp(right))
    });
    Ok(files)
}

fn resolve_relative(base_file: &Path, spec: &str) -> PathBuf {
    let spec_path = Path::new(spec);
    if spec_path.is_absolute() {
        return spec_path.to_path_buf();
    }
    if base_file.as_os_str() == "<stdin>" {
        return std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(spec_path);
    }
    match base_file.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(spec_path),
        _ => spec_path.to_path_buf(),
    }
}

fn path_id(path: &Path) -> PathBuf {
    fs::canonicalize(path)
        .unwrap_or_else(|_| std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf()))
}

fn display_name(path: &Path) -> String {
    path.display().to_string()
}

fn read_utf8(path: &Path) -> Result<String, String> {
    match fs::read(path) {
        Ok(bytes) => String::from_utf8(bytes).map_err(|_| "file is not valid UTF-8".to_string()),
        Err(err) => Err(format!("cannot read file: {err}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn parse(source: &str) -> Analysis {
        let text = if source.ends_with('\n') || source.is_empty() {
            source.to_string()
        } else {
            format!("{source}\n")
        };
        analyze_source(
            Path::new("pg_hba.conf"),
            &text,
            &ParseOptions {
                follow_includes: true,
            },
        )
    }

    fn temp_dir() -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "pghbaguard-parse-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn comments_continuations_quotes_and_lists() {
        let analysis = parse(
            "\
# comment with an embedded quote \"
local   \"app db\"   \"app user\"   peer   map=\"my map\"

host db1,\"a,b\",/app_.*/ +ops,alice \\
    10.0.0.0/8 \\
    scram-sha-256
",
        );
        assert!(analysis.findings.is_empty(), "{:?}", analysis.findings);
        assert_eq!(analysis.rules.len(), 2);
        assert_eq!(
            analysis.rules[0].databases,
            vec![NameSpec::Exact("app db".to_string())]
        );
        assert_eq!(analysis.rules[0].options[0].value, "my map");
        assert_eq!(analysis.rules[1].conn_type, ConnType::Host);
        assert!(analysis.rules[1]
            .databases
            .contains(&NameSpec::Exact("a,b".to_string())));
        assert!(matches!(
            analysis.rules[1].databases.last(),
            Some(NameSpec::Regex(pattern)) if pattern == "app_.*"
        ));
        assert!(analysis.rules[1]
            .users
            .contains(&NameSpec::Group("ops".to_string())));
        assert_eq!(
            analysis.rules[1]
                .address
                .as_ref()
                .map(|addr| addr.to_string()),
            Some("10.0.0.0/8".to_string())
        );
    }

    #[test]
    fn quoted_escape_and_cidr_forms() {
        let analysis = parse("local \"say \"\"hi\"\"\" all peer\nhost all all 192.168.0.0 255.255.255.0 scram-sha-256\nhost all all ::1/128 scram-sha-256\n");
        assert!(analysis.findings.is_empty(), "{:?}", analysis.findings);
        assert_eq!(
            analysis.rules[0].databases,
            vec![NameSpec::Exact("say \"hi\"".to_string())]
        );
        assert_eq!(
            analysis.rules[1].address.as_ref().unwrap().to_string(),
            "192.168.0.0/24"
        );
        assert_eq!(
            analysis.rules[2].address.as_ref().unwrap().to_string(),
            "::1/128"
        );
    }

    #[test]
    fn keywords_domain_and_samegroup_alias() {
        let analysis = parse(
            "\
host sameuser,samerole,samegroup,replication all all scram-sha-256
host all all .Example.COM scram-sha-256
host all all samehost scram-sha-256
host all all samenet scram-sha-256
",
        );
        assert!(analysis.findings.is_empty(), "{:?}", analysis.findings);
        assert_eq!(
            analysis.rules[0].databases,
            vec![
                NameSpec::SameUser,
                NameSpec::SameRole,
                NameSpec::SameRole,
                NameSpec::Replication,
            ]
        );
        assert!(matches!(
            &analysis.rules[1].address,
            Some(AddressSpec::DomainSuffix(suffix)) if suffix == "Example.COM"
        ));
    }

    #[test]
    fn name_file_and_includes() {
        let dir = temp_dir();
        fs::write(dir.join("users.txt"), "# comment\nalice\n+ops\n").unwrap();
        fs::write(
            dir.join("extra.conf"),
            "hostssl extra alice 10.9.0.0/24 scram-sha-256\n",
        )
        .unwrap();
        fs::write(dir.join("skip.txt"), "not a conf\n").unwrap();
        fs::write(
            dir.join("nested.conf"),
            "hostssl nested bob 10.9.1.0/24 scram-sha-256\n",
        )
        .unwrap();
        fs::create_dir(dir.join("conf.d")).unwrap();
        fs::write(
            dir.join("conf.d").join("b.conf"),
            "hostssl fromb cara 10.9.2.0/24 scram-sha-256\n",
        )
        .unwrap();
        fs::write(
            dir.join("conf.d").join("a.conf"),
            "hostssl froma dan 10.9.3.0/24 scram-sha-256\n",
        )
        .unwrap();
        let main = dir.join("pg_hba.conf");
        fs::write(
            &main,
            "\
include extra.conf
include_if_exists missing.conf
include_dir conf.d
host app @users.txt 10.8.0.0/24 scram-sha-256
",
        )
        .unwrap();
        let analysis = analyze_path(&main, &ParseOptions::default()).unwrap();
        assert!(analysis.findings.is_empty(), "{:?}", analysis.findings);
        assert_eq!(analysis.rules.len(), 4);
        assert_eq!(
            analysis.rules[0].databases,
            vec![NameSpec::Exact("extra".into())]
        );
        assert_eq!(
            analysis.rules[1].databases,
            vec![NameSpec::Exact("froma".into())]
        );
        assert_eq!(
            analysis.rules[2].databases,
            vec![NameSpec::Exact("fromb".into())]
        );
        assert!(analysis.rules[3]
            .users
            .contains(&NameSpec::Exact("alice".into())));
        assert!(analysis.rules[3]
            .users
            .contains(&NameSpec::Group("ops".into())));

        let no_includes = analyze_path(
            &main,
            &ParseOptions {
                follow_includes: false,
            },
        )
        .unwrap();
        assert_eq!(no_includes.rules.len(), 1);
        assert!(
            no_includes.findings.is_empty(),
            "{:?}",
            no_includes.findings
        );
    }

    #[test]
    fn include_if_exists_missing_directory_target_is_an_error_for_include_dir() {
        let analysis = parse("include_dir definitely-missing-pghbaguard-dir\n");
        assert!(analysis
            .findings
            .iter()
            .any(|finding| finding.rule_id == "PGHBA012"));
    }
}
