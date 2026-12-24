//! Content-guard egress scanning for `brigade handoff lint --content-guard`
//! and `brigade handoff draft --guard`, backed by `brigade-guard` (PCRE2 JIT).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::commands::{expand_user, short_text};

const FLAG_IGNORECASE: u32 = 2;
const FLAG_MULTILINE: u32 = 8;
const FLAG_DOTALL: u32 = 16;

const PERSONAL_POLICY_JSON: &str =
    include_str!("../../../../src/brigade/templates/policies/personal.json");
const PUBLIC_REPO_POLICY_JSON: &str =
    include_str!("../../../../src/brigade/guard/policies/public-repo.json");
const PUBLIC_CONTENT_POLICY_JSON: &str =
    include_str!("../../../../src/brigade/guard/policies/public-content.json");
const IN_HOUSE_REPO_POLICY_JSON: &str =
    include_str!("../../../../src/brigade/guard/policies/in-house-repo.json");
const OPENCLAW_MESSAGE_POLICY_JSON: &str =
    include_str!("../../../../src/brigade/guard/policies/openclaw-message.json");
const PR_DRAFT_POLICY_JSON: &str =
    include_str!("../../../../src/brigade/guard/policies/pr-draft.json");

const AGENT_COAUTHOR_EMAIL: &str = r"(?:noreply@anthropic\.com|codex@openai\.com|cursoragent@cursor\.com|[0-9]+@users\.noreply\.github\.com)";

const WINDOWS_USER_ROOT: &str = r"[A-Z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)";
const WINDOWS_INVALID_BOUNDARY: &str = r#"(?:[<>"|?*]|:(?=[ \t\r\n]|$))"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Action {
    Allow,
    Warn,
    Redact,
    Block,
}

impl Action {
    fn parse(raw: &str, where_field: &str) -> Result<Self, String> {
        match raw {
            "allow" => Ok(Action::Allow),
            "warn" => Ok(Action::Warn),
            "redact" => Ok(Action::Redact),
            "block" => Ok(Action::Block),
            _ => Err(format!(
                "{where_field} must be one of: allow, block, redact, warn"
            )),
        }
    }

    fn as_upper(self) -> &'static str {
        match self {
            Action::Allow => "ALLOW",
            Action::Warn => "WARN",
            Action::Redact => "REDACT",
            Action::Block => "BLOCK",
        }
    }
}

#[derive(Clone, Debug)]
struct RuleDef {
    id: String,
    category: String,
    pattern: String,
    flags: u32,
    is_custom: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct Policy {
    defaults: BTreeMap<String, Action>,
    rules: BTreeMap<String, Action>,
    custom_rules: Vec<RuleDef>,
    known_hosts: Vec<String>,
    allow_values: BTreeSet<String>,
    allow_agent_coauthors: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            defaults: Self::default_categories(),
            rules: BTreeMap::new(),
            custom_rules: Vec::new(),
            known_hosts: Vec::new(),
            allow_values: BTreeSet::new(),
            allow_agent_coauthors: false,
        }
    }
}

impl Policy {
    fn default_categories() -> BTreeMap<String, Action> {
        BTreeMap::from([
            ("infrastructure".to_string(), Action::Block),
            ("secret".to_string(), Action::Block),
            ("pii".to_string(), Action::Warn),
            ("personal".to_string(), Action::Block),
            ("business".to_string(), Action::Warn),
            ("attribution".to_string(), Action::Block),
        ])
    }

    fn from_json_str(raw_text: &str) -> Result<Self, String> {
        let raw: Value =
            serde_json::from_str(raw_text).map_err(|e| format!("invalid policy JSON: {e}"))?;
        let obj = raw
            .as_object()
            .ok_or_else(|| "policy root must be an object".to_string())?;

        let mut defaults = Self::default_categories();
        match obj.get("defaults") {
            None | Some(Value::Null) => {}
            Some(Value::Object(map)) => {
                for (cat, val) in map {
                    let s = val
                        .as_str()
                        .ok_or_else(|| format!("defaults.{cat} must be a string"))?;
                    defaults.insert(cat.clone(), Action::parse(s, &format!("defaults.{cat}"))?);
                }
            }
            Some(_) => return Err("defaults must be an object".to_string()),
        }

        let mut rules = BTreeMap::new();
        match obj.get("rules") {
            None | Some(Value::Null) => {}
            Some(Value::Object(map)) => {
                for (rule_id, val) in map {
                    let s = val
                        .as_str()
                        .ok_or_else(|| format!("rules.{rule_id} must be a string"))?;
                    rules.insert(
                        rule_id.clone(),
                        Action::parse(s, &format!("rules.{rule_id}"))?,
                    );
                }
            }
            Some(_) => return Err("rules must be an object".to_string()),
        }

        let mut custom_rules = Vec::new();
        match obj.get("custom_rules") {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for (idx, item) in items.iter().enumerate() {
                    let map = item
                        .as_object()
                        .ok_or_else(|| format!("custom_rules[{idx}] must be an object"))?;
                    let id = map
                        .get("id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| format!("custom_rules[{idx}] missing required field 'id'"))?
                        .to_string();
                    let category = map
                        .get("category")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            format!("custom_rules[{idx}] missing required field 'category'")
                        })?
                        .to_string();
                    let pattern = map
                        .get("pattern")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            format!("custom_rules[{idx}] missing required field 'pattern'")
                        })?
                        .to_string();
                    let mut flags = 0u32;
                    match map.get("flags") {
                        None | Some(Value::Null) => {}
                        Some(Value::Array(flag_list)) => {
                            for flag in flag_list {
                                match flag.as_str() {
                                    Some("ignorecase") => flags |= FLAG_IGNORECASE,
                                    Some("multiline") => flags |= FLAG_MULTILINE,
                                    Some("dotall") => flags |= FLAG_DOTALL,
                                    other => {
                                        return Err(format!(
                                            "custom_rules[{idx}].flags has unsupported flag {other:?}"
                                        ));
                                    }
                                }
                            }
                        }
                        Some(_) => {
                            return Err(format!("custom_rules[{idx}].flags must be a list"));
                        }
                    }
                    custom_rules.push(RuleDef {
                        id,
                        category,
                        pattern,
                        flags,
                        is_custom: true,
                    });
                }
            }
            Some(_) => return Err("custom_rules must be a list".to_string()),
        }

        let mut known_hosts = Vec::new();
        if let Some(raw_hosts) = obj.get("known_hosts") {
            let items = raw_hosts
                .as_array()
                .ok_or_else(|| "known_hosts must be a list of host strings".to_string())?;
            for (idx, entry) in items.iter().enumerate() {
                let host = entry
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| format!("known_hosts[{idx}] must be a non-empty string"))?;
                known_hosts.push(host.to_string());
            }
        }

        let mut allow_values = BTreeSet::new();
        if let Some(raw_allow) = obj.get("allow_values") {
            let items = raw_allow
                .as_array()
                .ok_or_else(|| "allow_values must be a list of literal strings".to_string())?;
            for (idx, entry) in items.iter().enumerate() {
                let val = entry
                    .as_str()
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| format!("allow_values[{idx}] must be a non-empty string"))?;
                allow_values.insert(val.to_string());
            }
        }

        let allow_agent_coauthors = match obj.get("allow_agent_coauthors") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("allow_agent_coauthors must be a boolean".to_string()),
        };

        Ok(Policy {
            defaults,
            rules,
            custom_rules,
            known_hosts,
            allow_values,
            allow_agent_coauthors,
        })
    }

    fn action_for(&self, rule: &RuleDef) -> Action {
        if let Some(&action) = self.rules.get(&rule.id) {
            return action;
        }
        match rule.id.as_str() {
            "example-phone-555" | "example-email-reserved" => return Action::Warn,
            "known-host" => return Action::Block,
            _ => {}
        }
        self.defaults
            .get(&rule.category)
            .copied()
            .unwrap_or(Action::Warn)
    }

    fn all_rules(&self) -> Vec<RuleDef> {
        let mut out = Vec::new();
        if !self.known_hosts.is_empty() {
            let escaped: Vec<String> = self.known_hosts.iter().map(|h| escape_regex(h)).collect();
            out.push(RuleDef {
                id: "known-host".to_string(),
                category: "infrastructure".to_string(),
                pattern: format!(r"\b(?:{})\b", escaped.join("|")),
                flags: 0,
                is_custom: false,
            });
        }
        let defaults = default_rules(self.allow_agent_coauthors);
        for rule in defaults.iter().filter(|r| r.id == "coauthored-by-trailer") {
            out.push(rule.clone());
        }
        for rule in defaults
            .into_iter()
            .filter(|r| r.id != "coauthored-by-trailer")
        {
            out.push(rule);
        }
        out.extend(self.custom_rules.iter().cloned());
        out
    }

    fn allows_agent_coauthor_email(&self, email: &str, line: &str) -> bool {
        if !self.allow_agent_coauthors {
            return false;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']).trim_end();
        let prefix = "co-authored-by:";
        if !trimmed
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|b| b.eq_ignore_ascii_case(prefix.as_bytes()))
        {
            return false;
        }
        let rest = trimmed[prefix.len()..].trim_start();
        let Some(lt) = rest.find('<') else {
            return false;
        };
        if lt == 0 || !rest.ends_with('>') {
            return false;
        }
        let bracketed = &rest[lt + 1..rest.len() - 1];
        if !bracketed.eq_ignore_ascii_case(email) {
            return false;
        }
        let lower = bracketed.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            concat!("noreply", "@anthropic.com")
                | concat!("codex", "@openai.com")
                | concat!("cursoragent", "@cursor.com")
        ) {
            return true;
        }
        if let Some(digits) = lower.strip_suffix("@users.noreply.github.com") {
            return !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        }
        false
    }
}

fn escape_regex(literal: &str) -> String {
    let mut escaped = String::with_capacity(literal.len() + 8);
    for ch in literal.chars() {
        if matches!(
            ch,
            '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '|' | '[' | ']' | '{' | '}' | '^' | '$'
        ) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn default_rules(allow_agent_coauthors: bool) -> Vec<RuleDef> {
    let coauthor_pattern = if allow_agent_coauthors {
        format!(r"^Co-authored-by:\s*(?![^\r\n]*<{AGENT_COAUTHOR_EMAIL}>\s*\r?$).+(?:\r?\n)?")
    } else {
        r"^Co-authored-by:\s*.+(?:\r?\n)?".to_string()
    };
    let windows_home_pattern = format!(
        concat!(
            r"(?:",
            r#"(?<=(?P<windows_quote>["'`]))"#,
            "{root}",
            r#"[A-Za-z0-9._-](?:(?!(?P=windows_quote))[^\r\n<>:"|?*])*+(?=(?P=windows_quote))"#,
            r"|",
            r"(?:(?<=(?<![\w.-])(?P<windows_bold>__))|(?<=(?<![\w.-])_))",
            "{root}",
            r#"[A-Za-z0-9._-][^\r\n\t<>:"|?*]*?(?<! )"#,
            r"(?=_(?(windows_bold)_)(?![\w\\/]|\\.[\w-])| *+{invalid})",
            r"|",
            r"(?<![\w.-])",
            "{root}",
            r"(?:[A-Za-z0-9._@+-]++(?: ++[A-Za-z0-9._@+-]++)*(?:\\{{1,2}}|/))*",
            r"(?:",
            r"(?![A-Za-z0-9._@+-]+(?: ++[A-Za-z0-9._@+-]+)*\.[A-Za-z][A-Za-z0-9]*+ ++(?-i:[a-z]))",
            r"[A-Za-z0-9._@+-]++(?: ++(?!--)[A-Za-z0-9._@+-]++)+(?<!\.)(?:\\{{1,2}}|/)?",
            r"(?:(?<=[\\/])(?=[ \t])|(?= ++#)|(?= *+(?:$|[\r\n\t,;)\]}}]|{invalid})))",
            r"|[A-Za-z0-9_@+-]++(?:[ .]++[A-Za-z0-9_@+-]++)*?\.[A-Za-z0-9]++(?![\w-]|\.[\w-])",
            r"|[A-Za-z0-9._@+-]+",
            r")",
            r")",
        ),
        root = WINDOWS_USER_ROOT,
        invalid = WINDOWS_INVALID_BOUNDARY,
    );

    vec![
        RuleDef {
            id: "example-phone-555".into(),
            category: "pii".into(),
            pattern: concat!(
                r"(?:",
                r"(?<!\w)\+1[\s.-]?\(?555\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)",
                r"|(?<!\w)\(555\)\s{0,256}\d{3}[\s.-]?\d{4}(?!\w)",
                r"|(?<!\w)555[\s.-]\d{3}[\s.-]\d{4}(?!\w)",
                r")",
            )
            .into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "example-email-reserved".into(),
            category: "pii".into(),
            pattern: concat!(
                r"\b[A-Z0-9._%+-]{1,256}@(?:",
                r"(?:[A-Z0-9-]{1,63}\.){0,127}example\.(?:com|org|net)",
                r"|(?:[A-Z0-9-]{1,63}\.){0,127}(?:test|invalid|local",
                r"host|local)",
                r")\b",
            )
            .into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "ssh-private-target".into(),
            category: "infrastructure".into(),
            pattern: r"\b[\w.-]{1,256}@(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|127\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::\S{1,4096})?".into(),
            flags: 0,
            is_custom: false,
        },
        RuleDef {
            id: "private-ipv4".into(),
            category: "infrastructure".into(),
            pattern: r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b".into(),
            flags: 0,
            is_custom: false,
        },
        RuleDef {
            id: "loopback-ipv4".into(),
            category: "infrastructure".into(),
            pattern: r"\b127\.\d{1,3}\.\d{1,3}\.\d{1,3}\b".into(),
            flags: 0,
            is_custom: false,
        },
        RuleDef {
            id: "localhost-port".into(),
            category: "infrastructure".into(),
            pattern: r"\blocalhost:\d{1,256}\b".into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "localhost-bare".into(),
            category: "infrastructure".into(),
            pattern: concat!(r"(?<![\w.-])local", r"host(?![\w.-])").into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "port-reference".into(),
            category: "infrastructure".into(),
            pattern: r"\bport\s{1,256}\d{4,5}\b".into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "coauthored-by-trailer".into(),
            category: "attribution".into(),
            pattern: coauthor_pattern,
            flags: FLAG_IGNORECASE | FLAG_MULTILINE,
            is_custom: false,
        },
        RuleDef {
            id: "windows-home-path".into(),
            category: "pii".into(),
            pattern: windows_home_pattern,
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "home-path".into(),
            category: "pii".into(),
            pattern: concat!(
                r"(?<![\w.-])/(?:home|Users)/",
                r"(?!\.(?:agents|cache|claude|codebuddy|codex|commandcode|config|copilot|cursor|factory|gemini|grok",
                r"|kimi|local|localcode|pi|tabby)(?:/|$|[^A-Za-z0-9._-]))",
                r"[A-Za-z0-9._-]+(?:/[A-Za-z0-9._@+-]+)*",
            )
            .into(),
            flags: 0,
            is_custom: false,
        },
        RuleDef {
            id: "root-path".into(),
            category: "infrastructure".into(),
            pattern: concat!(
                r"(?<![\w.-])(?:",
                r#"(?<=(?P<root_quote>["'`]))/root(?:/[A-Za-z0-9._@+ -]+)+(?=(?P=root_quote))"#,
                r"|/root(?:/[A-Za-z0-9._@+-]+)+)",
            )
            .into(),
            flags: 0,
            is_custom: false,
        },
        RuleDef {
            id: "email".into(),
            category: "pii".into(),
            pattern: r"\b[A-Z0-9._%+-]{1,256}@[A-Z0-9.-]{1,256}\.[A-Z]{2,63}\b(?!:\S)".into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "us-phone".into(),
            category: "pii".into(),
            pattern: concat!(
                r"(?:",
                r"(?<!\w)\+1[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)",
                r"|(?<!\w)\(\d{3}\)\s{0,256}\d{3}[\s.-]?\d{4}(?!\w)",
                r"|(?<!\w)\d{3}[\s.-]\d{3}[\s.-]\d{4}(?!\w)",
                r"|\b(?:phone|tel|call)[\s:]{1,256}\+?1?[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}(?!\w)",
                r")",
            )
            .into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "jwt-token".into(),
            category: "secret".into(),
            pattern: r"\beyJ(?:[A-Za-z0-9_-]{4097}|[A-Za-z0-9_-]{8,4096}\.(?:[A-Za-z0-9_-]{4097}|[A-Za-z0-9_-]{8,4096}\.(?:[A-Za-z0-9_-]{4097}|[A-Za-z0-9_-]{8,4096}\b)))".into(),
            flags: 0,
            is_custom: false,
        },
        RuleDef {
            id: "bearer-token".into(),
            category: "secret".into(),
            pattern: r"\bBearer\s{1,256}(?:[A-Za-z0-9._~+/=-]{4097}|[A-Za-z0-9_~+/=-][A-Za-z0-9._~+/=-]{18,4094}[A-Za-z0-9_~+/=-](?![A-Za-z0-9_~+/=-]))".into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "api-key-assignment".into(),
            category: "secret".into(),
            pattern: concat!(
                r"\b(?:api[_-]?key|token|secret)\s{0,256}[:=]\s{0,256}",
                r#"(?!(?:process\.env|os\.environ|os\.getenv|config\.|cfg\.|settings\.|env\.|\$\{|\$\(|null\b|None\b|undefined\b|''|""))"#,
                r"(?:",
                r#"['"](?:[A-Za-z0-9._~+/=-]{4097}|[A-Za-z0-9._~+/=-]{20,4096}['"])"#,
                r"|",
                r"(?!(?:[A-Za-z_$][A-Za-z0-9_$]*\.)+[A-Za-z_$][A-Za-z0-9_$]*(?![A-Za-z0-9._~+/=-]))",
                r"(?:[A-Za-z0-9._~+/=-]{4097}|(?=[A-Za-z._~+/=-]{0,4095}[0-9])",
                r"[A-Za-z0-9_~+/=-](?:[A-Za-z0-9._~+/=-]{18,4094}[A-Za-z0-9_~+/=-])",
                r"))",
            )
            .into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "bare-token-prefix".into(),
            category: "secret".into(),
            pattern: concat!(
                r"\b(?:github_pat_(?:[A-Za-z0-9_]{8193}|[A-Za-z0-9_]{20,8192}\b)",
                r"|gh[pousr]_(?:[A-Za-z0-9]{8193}|[A-Za-z0-9]{20,8192}\b)",
                r"|xox[baprs]-(?:[A-Za-z0-9-]{8193}|[A-Za-z0-9-]{8,8192}\b)",
                r"|sk-(?:live|test|proj|ant)-(?:[A-Za-z0-9_-]{8193}|[A-Za-z0-9_-]{8,8192}\b)",
                r"|AKIA(?:[A-Z0-9]{8193}|[A-Z0-9]{16}\b)|(?-i:ASIA(?:[A-Z0-9]{8193}|[A-Z0-9]{16}\b))",
                r"|(?-i:AIza(?:[A-Za-z0-9_-]{8193}|[A-Za-z0-9_-]{30,8192}(?![A-Za-z0-9_-]))",
                r"|glpat-(?:[A-Za-z0-9_-]{8193}|[A-Za-z0-9_-]{16,8192}(?![A-Za-z0-9_-]))))",
            )
            .into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
        RuleDef {
            id: "private-key-block".into(),
            category: "secret".into(),
            pattern: r"-----BEGIN [A-Z ]{0,64}PRIVATE KEY-----".into(),
            flags: 0,
            is_custom: false,
        },
        RuleDef {
            id: "private-hostname".into(),
            category: "infrastructure".into(),
            pattern: concat!(
                r"(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+",
                r"(?:local|internal|lan|corp|home|intranet|localdomain)(?![\w-]|\.[\w-]|\()",
            )
            .into(),
            flags: FLAG_IGNORECASE,
            is_custom: false,
        },
    ]
}

fn embedded_policy_json(name: &str) -> Option<&'static str> {
    match name {
        "personal" => Some(PERSONAL_POLICY_JSON),
        "public-repo" => Some(PUBLIC_REPO_POLICY_JSON),
        "public-content" => Some(PUBLIC_CONTENT_POLICY_JSON),
        "in-house-repo" => Some(IN_HOUSE_REPO_POLICY_JSON),
        "openclaw-message" => Some(OPENCLAW_MESSAGE_POLICY_JSON),
        "pr-draft" => Some(PR_DRAFT_POLICY_JSON),
        _ => None,
    }
}

/// Output of `_guard_handoff_path` in Python (`handoff_cmd/linting.py`).
#[derive(Clone, Debug, PartialEq)]
pub struct GuardItem {
    pub path: String,
    pub policy: String,
    pub available: bool,
    pub exit_code: i32,
    pub status: String,
    pub detail: String,
    pub stdout_summary: String,
    pub stderr_summary: String,
}

impl GuardItem {
    pub fn to_json(&self) -> Value {
        json!({
            "path": self.path,
            "policy": self.policy,
            "available": self.available,
            "exit_code": self.exit_code,
            "status": self.status,
            "detail": self.detail,
            "stdout_summary": self.stdout_summary,
            "stderr_summary": self.stderr_summary,
        })
    }
}

struct AllowComments {
    by_line: BTreeMap<usize, BTreeSet<String>>,
    file_wide: BTreeSet<String>,
    ignored_file_allows: Vec<(usize, usize)>,
}

const LINE_START_COMMENT_PREFIXES: &[&str] = &["<!--", "//", "/*", "--", "#", ";", "*"];
const TRAILING_COMMENT_PREFIXES: &[&str] = &["//", "/*", "#"];

fn step_quote(
    text: &str,
    index: usize,
    quote: Option<&'static str>,
    escape: bool,
) -> (usize, Option<&'static str>, bool) {
    if index >= text.len() {
        return (index, quote, false);
    }
    let rest = &text[index..];
    let ch = rest.chars().next().unwrap();
    let ch_len = ch.len_utf8();
    if let Some(q) = quote {
        if escape {
            return (index + ch_len, Some(q), false);
        }
        if ch == '\\' && q.len() == 1 {
            return (index + ch_len, Some(q), true);
        }
        if rest.starts_with(q) {
            return (index + q.len(), None, false);
        }
        return (index + ch_len, Some(q), false);
    }
    if rest.starts_with("\"\"\"") {
        return (index + 3, Some("\"\"\""), false);
    }
    if rest.starts_with("'''") {
        return (index + 3, Some("'''"), false);
    }
    match ch {
        '"' => (index + 1, Some("\""), false),
        '\'' => (index + 1, Some("'"), false),
        '`' => (index + 1, Some("`"), false),
        _ => (index + ch_len, None, false),
    }
}

fn is_line_comment_start(text: &str, index: usize) -> bool {
    let rest = &text[index..];
    if rest.starts_with("//") || rest.starts_with('#') {
        return true;
    }
    rest.starts_with("--")
        && (rest.len() == 2 || rest[2..].chars().next().is_some_and(char::is_whitespace))
}

fn quote_at(line: &str, until: usize, open_quote: Option<&'static str>) -> Option<&'static str> {
    let mut quote = open_quote;
    let mut escape = false;
    let mut index = 0usize;
    let limit = until.min(line.len());
    while index < limit {
        if quote.is_none() && is_line_comment_start(line, index) {
            break;
        }
        if quote.is_none() && line[index..].starts_with("<!--") {
            if let Some(rel_close) = line[index + 4..].find("-->") {
                let close_pos = index + 4 + rel_close;
                if close_pos >= limit {
                    break;
                }
                index = close_pos + 3;
                continue;
            }
            break;
        }
        let next = step_quote(line, index, quote, escape);
        index = next.0;
        quote = next.1;
        escape = next.2;
    }
    quote
}

fn is_directive_position(line: &str, match_start: usize, open_quote: Option<&'static str>) -> bool {
    if quote_at(line, match_start, open_quote).is_some() {
        return false;
    }
    let before = &line[..match_start];
    if before.trim().is_empty() {
        return true;
    }
    let stripped = before.trim_start();
    if LINE_START_COMMENT_PREFIXES
        .iter()
        .any(|p| stripped.starts_with(p))
    {
        return true;
    }
    let mut quote = open_quote;
    let mut escape = false;
    let mut index = 0usize;
    while index < match_start {
        if quote.is_none() {
            if TRAILING_COMMENT_PREFIXES
                .iter()
                .any(|p| line[index..].starts_with(p))
            {
                return true;
            }
            if line[index..].starts_with("--") {
                let after = index + 2;
                if after >= match_start
                    || line[after..]
                        .chars()
                        .next()
                        .is_some_and(char::is_whitespace)
                {
                    return true;
                }
            }
        }
        let next = step_quote(line, index, quote, escape);
        index = next.0;
        quote = next.1;
        escape = next.2;
    }
    false
}

fn is_allow_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b':' | b'-')
}

/// Match Python's `ALLOW_RE = r"content-guard:\s*allow\s+([A-Za-z0-9_./:-]+|all)(?:\s+(file))?"`
/// starting at `after_marker` (right after `"content-guard:"`).
fn parse_allow_directive(after_marker: &str) -> Option<(String, bool)> {
    let rest = after_marker.trim_start_matches(|c: char| c.is_whitespace());
    let after_allow = rest.strip_prefix("allow")?;
    if !after_allow.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    let after_ws = after_allow.trim_start_matches(|c: char| c.is_whitespace());
    let tok_len = after_ws
        .bytes()
        .take_while(|&b| is_allow_token_byte(b))
        .count();
    if tok_len == 0 {
        return None;
    }
    let token = &after_ws[..tok_len];
    let trailing = &after_ws[tok_len..];
    let is_file = if trailing.starts_with(|c: char| c.is_whitespace()) {
        let after_tok_ws = trailing.trim_start_matches(|c: char| c.is_whitespace());
        after_tok_ws.strip_prefix("file").is_some_and(|rem| {
            rem.is_empty()
                || !rem.as_bytes()[0].is_ascii_alphanumeric() && rem.as_bytes()[0] != b'_'
        })
    } else {
        false
    };
    Some((token.to_string(), is_file))
}

fn parse_allow_comments(text: &str) -> AllowComments {
    let mut by_line: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
    let mut file_wide: BTreeSet<String> = BTreeSet::new();
    let mut ignored_file_allows: Vec<(usize, usize)> = Vec::new();
    let mut open_quote: Option<&'static str> = None;
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let body = raw_line.trim_end_matches(['\r', '\n']);
        let mut search_from = 0usize;
        while let Some(rel) = body[search_from..].find("content-guard:") {
            let pos = search_from + rel;
            let after_marker = pos + "content-guard:".len();
            search_from = after_marker;
            let Some((token, is_file)) = parse_allow_directive(&body[after_marker..]) else {
                continue;
            };
            if is_file {
                if quote_at(body, pos, open_quote).is_none()
                    && is_directive_position(body, pos, open_quote)
                {
                    file_wide.insert(token);
                } else {
                    let col = body[..pos].chars().count() + 1;
                    ignored_file_allows.push((line_no, col));
                }
            } else {
                by_line.entry(line_no).or_default().insert(token);
            }
        }
        open_quote = quote_at(body, body.len(), open_quote);
    }
    AllowComments {
        by_line,
        file_wide,
        ignored_file_allows,
    }
}

impl AllowComments {
    fn allows(&self, line_no: usize, rule_id: &str, category: &str) -> bool {
        let qualified = format!("{category}/{rule_id}");
        let matches_set = |set: &BTreeSet<String>| {
            set.contains("all") || set.contains(rule_id) || set.contains(&qualified)
        };
        if matches_set(&self.file_wide) {
            return true;
        }
        let check_line = |ln: usize| self.by_line.get(&ln).is_some_and(matches_set);
        check_line(line_no) || (line_no > 1 && check_line(line_no - 1))
    }
}

fn skipped_ranges(text: &str) -> Vec<(usize, usize)> {
    skipped_ranges_with_options(text, false, true, true)
}

fn skipped_ranges_with_options(
    text: &str,
    scan_frontmatter: bool,
    scan_code_blocks: bool,
    honor_allow_comments: bool,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut lines: Vec<(usize, usize, &str)> = Vec::new();
    let mut pos = 0usize;
    for chunk in text.split_inclusive('\n') {
        let end = pos + chunk.len();
        lines.push((pos, end, chunk));
        pos = end;
    }
    if pos < text.len() {
        lines.push((pos, text.len(), &text[pos..]));
    }
    if !scan_frontmatter {
        if let Some(&(_, _, first)) = lines.first() {
            if first.trim() == "---" {
                for &(_, end, line) in &lines[1..] {
                    if line.trim() == "---" {
                        ranges.push((0, end));
                        break;
                    }
                }
            }
        }
    }
    if !scan_code_blocks {
        let mut fence_start: Option<(usize, char, usize)> = None;
        for &(start, end, line) in &lines {
            let trimmed = line.trim_start();
            let fence_char = trimmed.chars().next();
            if let Some(ch @ ('`' | '~')) = fence_char {
                let count = trimmed.chars().take_while(|&c| c == ch).count();
                if count >= 3 {
                    match fence_start {
                        None => {
                            fence_start = Some((start, ch, count));
                        }
                        Some((fs, fch, fcount))
                            if ch == fch
                                && count >= fcount
                                && trimmed[count..].trim().is_empty() =>
                        {
                            ranges.push((fs, end));
                            fence_start = None;
                        }
                        _ => {}
                    }
                }
            }
        }
        if let Some((fs, _, _)) = fence_start {
            ranges.push((fs, text.len()));
        }
    }
    if honor_allow_comments {
        for &(start, end, line) in &lines {
            if line.contains("content-guard:") {
                ranges.push((start, end));
            }
        }
    }
    ranges
}

fn inside_ranges(start: usize, end: usize, ranges: &[(usize, usize)]) -> bool {
    ranges.iter().any(|&(rs, re)| start < re && end > rs)
}

fn is_nested_category(category: &str) -> bool {
    matches!(category, "secret" | "pii")
}

fn root_blocks(start: usize, end: usize, category: &str, roots: &[(usize, usize)]) -> bool {
    let nests = is_nested_category(category);
    for &(rs, re) in roots {
        if start < re && rs < end && !(nests && rs <= start && end <= re) {
            return true;
        }
    }
    false
}

fn precedence_blocks(
    start: usize,
    end: usize,
    category: &str,
    is_root_path: bool,
    claimed: &[(usize, usize, String)],
    roots: &[(usize, usize)],
) -> bool {
    let cross_category = is_nested_category(category);
    for (ps, pe, prev_cat) in claimed {
        if start < *pe && *ps < end {
            if is_root_path && start <= *ps && *pe <= end {
                continue;
            }
            if cross_category
                && category != prev_cat
                && roots
                    .iter()
                    .any(|&(rs, re)| rs <= start.min(*ps) && end.max(*pe) <= re)
            {
                continue;
            }
            return true;
        }
    }
    false
}

fn line_slice(text: &str, start: usize, end: usize) -> (usize, &str) {
    let line_start = text[..start].rfind('\n').map_or(0, |nl| nl + 1);
    let line_end = text[end..].find('\n').map_or(text.len(), |rel| end + rel);
    (line_start, &text[line_start..line_end])
}

fn allowed_by_superstring_value(
    allow_values: &BTreeSet<String>,
    matched: &str,
    line_text: &str,
    line_start: usize,
    start: usize,
    end: usize,
) -> bool {
    for value in allow_values {
        if !value.contains(matched) {
            continue;
        }
        let mut search_from = 0usize;
        while let Some(rel) = line_text[search_from..].find(value.as_str()) {
            let idx = search_from + rel;
            let value_start = line_start + idx;
            if value_start <= start && end <= value_start + value.len() {
                return true;
            }
            search_from = idx + 1;
            while search_from < line_text.len() && !line_text.is_char_boundary(search_from) {
                search_from += 1;
            }
        }
    }
    false
}

fn has_word(text: &str, keywords: &[&str]) -> bool {
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|word| keywords.contains(&word))
}

fn is_hostname_key_word(word: &str) -> bool {
    let lower = word.trim_start_matches('-').to_ascii_lowercase();
    [
        "host", "hostname", "server", "endpoint", "domain", "url", "address",
    ]
    .iter()
    .any(|suffix| {
        lower == *suffix
            || lower.ends_with(&format!("_{suffix}"))
            || lower.ends_with(&format!("-{suffix}"))
    })
}

fn is_hostname_config_key(before: &str) -> bool {
    let trimmed = before.trim();
    let trimmed = trimmed.strip_prefix("- ").unwrap_or(trimmed).trim();
    if let Some(key_part) = trimmed
        .strip_suffix(':')
        .or_else(|| trimmed.strip_suffix('='))
        .map(str::trim_end)
    {
        let last_word = key_part.split_whitespace().last().unwrap_or("");
        return is_hostname_key_word(last_word);
    }
    if before.ends_with(char::is_whitespace) {
        let last_word = trimmed.split_whitespace().last().unwrap_or("");
        if last_word.starts_with('-') && is_hostname_key_word(last_word) {
            return true;
        }
    }
    false
}

fn is_prose_prefix(before: &str) -> bool {
    let trimmed_end = before.trim_end();
    let without_paren = if let Some(before_paren) = trimmed_end.strip_suffix('(') {
        if !before_paren.ends_with(char::is_whitespace) {
            return false;
        }
        before_paren.trim()
    } else {
        if !before.ends_with(char::is_whitespace) {
            return false;
        }
        trimmed_end.trim_start()
    };
    if without_paren.is_empty() {
        return false;
    }
    without_paren.split_whitespace().all(|word| {
        let core = word.strip_suffix([',', ':']).unwrap_or(word);
        !core.is_empty() && core.bytes().all(|b| b.is_ascii_alphabetic())
    })
}

fn hostname_context(text: &str, start: usize, end: usize) -> bool {
    let (line_start, line) = line_slice(text, start, end);
    let col = start - line_start;
    let before = &line[..col];
    let after = &line[end - line_start..];
    if let Some(scheme_pos) = before.rfind("://") {
        let after_scheme = &before[scheme_pos + 3..];
        if !after_scheme.chars().any(char::is_whitespace) {
            return true;
        }
    }
    if before.trim_end().ends_with('[') || before.trim_end().ends_with('{') {
        return false;
    }
    if quote_at(line, col, None).is_some() {
        return true;
    }
    if has_word(
        before,
        &["return", "if", "const", "let", "var", "assert", "import"],
    ) {
        return false;
    }
    if is_prose_prefix(before) {
        return true;
    }
    if before.trim_end().ends_with('(') {
        return false;
    }
    let after_trimmed = after.trim_start();
    if after_trimmed.starts_with('=') || after_trimmed.starts_with('?') {
        return false;
    }
    if is_hostname_config_key(before) {
        return true;
    }
    if before
        .chars()
        .any(|c| matches!(c, '(' | ')' | '{' | '}' | '[' | ']' | ';' | '='))
    {
        return false;
    }
    if after_trimmed.starts_with([',', ')', '}', ']', ';']) {
        return false;
    }
    let before_prose = before.ends_with(char::is_whitespace)
        && before
            .trim_end()
            .chars()
            .rev()
            .take(2)
            .filter(|c| c.is_ascii_alphabetic())
            .count()
            == 2;
    let after_prose = after.starts_with(char::is_whitespace)
        && after_trimmed
            .chars()
            .take(2)
            .filter(|c| c.is_ascii_alphabetic())
            .count()
            == 2;
    before_prose || after_prose
}

fn ascii_escape_pattern(pattern: &str) -> String {
    if pattern.is_ascii() {
        return pattern.to_string();
    }
    let mut out = String::with_capacity(pattern.len() + 16);
    let mut escaped = false;
    for ch in pattern.chars() {
        if ch.is_ascii() {
            escaped = !escaped && ch == '\\';
            out.push(ch);
        } else {
            if escaped {
                out.pop();
                escaped = false;
            }
            out.push_str(&format!("\\x{{{:X}}}", ch as u32));
        }
    }
    out
}

struct Finding {
    rule_id: String,
    category: String,
    action: Action,
    source: &'static str,
    line: usize,
    column: usize,
}

fn line_col(text: &str, byte_offset: usize) -> (usize, usize) {
    let prefix = &text[..byte_offset];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let col = match prefix.rfind('\n') {
        Some(nl) => prefix[nl + 1..].chars().count() + 1,
        None => prefix.chars().count() + 1,
    };
    (line, col)
}

enum PolicySource {
    File(PathBuf),
    Embedded(&'static str),
}

fn resolve_policy(
    target: &Path,
    scanner_dir: Option<&Path>,
    policy: &str,
) -> Result<PolicySource, (i32, String)> {
    let looks_like_path =
        policy.contains('/') || policy.contains('\\') || policy.ends_with(".json");
    if looks_like_path {
        let path = expand_user(Path::new(policy));
        if path.is_file() {
            return Ok(PolicySource::File(path));
        }
        return Err((3, format!("policy not found: {}", path.display())));
    }

    let safe = policy.trim();
    if safe.is_empty() || safe.contains('/') || safe.contains('\\') || safe.contains("..") {
        return Err((4, format!("unsafe policy name: '{policy}'")));
    }

    let repo_candidate = target
        .join(".brigade")
        .join("policies")
        .join(format!("{safe}.json"));
    if repo_candidate.is_file() {
        return Ok(PolicySource::File(repo_candidate));
    }
    if let Some(json) = embedded_policy_json(safe) {
        return Ok(PolicySource::Embedded(json));
    }
    if let Some(dir) = scanner_dir {
        let external_candidate = dir.join("policies").join(format!("{safe}.json"));
        if external_candidate.is_file() {
            return Ok(PolicySource::File(external_candidate));
        }
    }
    Err((3, format!("policy not found: {}", repo_candidate.display())))
}

fn load_policy_from_source(source: PolicySource) -> Result<Policy, String> {
    let raw = match source {
        PolicySource::File(path) => {
            std::fs::read_to_string(&path).map_err(|e| format!("cannot read policy: {e}"))?
        }
        PolicySource::Embedded(text) => text.to_string(),
    };
    Policy::from_json_str(&raw)
}

/// Scan `scan_path` with `brigade-guard` (PCRE2 JIT) under `policy`, returning
/// the exact `_guard_handoff_path` payload shape. Fails closed on missing
/// engine (`CONTENT_GUARD_DIR` broken or PCRE2 unpinned), missing/invalid
/// policy, unreadable file, or regex compile/match failure.
pub fn guard_handoff_path(scan_path: &Path, target: &Path, policy: &str) -> GuardItem {
    let resolved_path = brigade_memory::fsio::resolve(&expand_user(scan_path));
    let path_str = resolved_path.to_string_lossy().into_owned();

    // Honor CONTENT_GUARD_DIR fail-closed semantics matching Python's scrub.py.
    let external_dir = match std::env::var_os("CONTENT_GUARD_DIR") {
        Some(val) if !val.is_empty() => {
            let dir = brigade_memory::fsio::resolve(&expand_user(Path::new(&val)));
            if !dir.is_dir() {
                return GuardItem {
                    path: path_str,
                    policy: policy.to_string(),
                    available: false,
                    exit_code: 2,
                    status: "missing".to_string(),
                    detail: format!(
                        "CONTENT_GUARD_DIR points at missing content-guard checkout: {}",
                        dir.display()
                    ),
                    stdout_summary: String::new(),
                    stderr_summary: "unset CONTENT_GUARD_DIR to use Brigade's embedded guard"
                        .to_string(),
                };
            }
            let init = dir.join("src/content_guard/__init__.py");
            if !init.is_file() {
                return GuardItem {
                    path: path_str,
                    policy: policy.to_string(),
                    available: false,
                    exit_code: 2,
                    status: "missing".to_string(),
                    detail: format!(
                        "content-guard package initializer not found: {}",
                        init.display()
                    ),
                    stdout_summary: String::new(),
                    stderr_summary: "unset CONTENT_GUARD_DIR to use Brigade's embedded guard"
                        .to_string(),
                };
            }
            Some(dir)
        }
        _ => None,
    };

    if !brigade_guard::pinned() {
        return GuardItem {
            path: path_str,
            policy: policy.to_string(),
            available: false,
            exit_code: 2,
            status: "missing".to_string(),
            detail: "brigade-guard PCRE2 engine unavailable or unpinned".to_string(),
            stdout_summary: String::new(),
            stderr_summary: "rebuild brigade with the pinned bundled PCRE2 engine".to_string(),
        };
    }

    let source = match resolve_policy(target, external_dir.as_deref(), policy) {
        Ok(src) => src,
        Err((code, msg)) => {
            return GuardItem {
                path: path_str,
                policy: policy.to_string(),
                available: true,
                exit_code: code,
                status: "error".to_string(),
                detail: msg.clone(),
                stdout_summary: String::new(),
                stderr_summary: short_text(&msg, 320),
            };
        }
    };

    let loaded_policy = match load_policy_from_source(source) {
        Ok(p) => p,
        Err(msg) => {
            return GuardItem {
                path: path_str,
                policy: policy.to_string(),
                available: true,
                exit_code: 2,
                status: "error".to_string(),
                detail: msg.clone(),
                stdout_summary: String::new(),
                stderr_summary: short_text(&msg, 320),
            };
        }
    };

    let text = match brigade_memory::fsio::read_bounded(
        &resolved_path,
        brigade_memory::fsio::MAX_HANDOFF_BYTES,
    ) {
        Ok(bytes) => brigade_memory::fsio::decode_replace(&bytes),
        Err(err) => {
            let msg = format!("cannot read handoff file: {err:?}");
            return GuardItem {
                path: path_str,
                policy: policy.to_string(),
                available: true,
                exit_code: 2,
                status: "error".to_string(),
                detail: msg.clone(),
                stdout_summary: String::new(),
                stderr_summary: short_text(&msg, 320),
            };
        }
    };

    let utf = !text.is_ascii();
    let skipped = skipped_ranges(&text);
    let allows = parse_allow_comments(&text);
    let mut claimed: Vec<(usize, usize, String)> = Vec::new();
    let mut roots: Vec<(usize, usize)> = Vec::new();
    let mut findings: Vec<Finding> = allows
        .ignored_file_allows
        .iter()
        .map(|&(line, column)| Finding {
            rule_id: "ignored-file-allow".to_string(),
            category: "tooling".to_string(),
            action: Action::Warn,
            source: "allow-comment",
            line,
            column,
        })
        .collect();

    for rule in loaded_policy.all_rules() {
        let ascii_pattern = ascii_escape_pattern(&rule.pattern);
        let rule_utf = utf || !rule.pattern.is_ascii();
        let compiled = match brigade_guard::compile(&ascii_pattern, rule.flags, rule_utf) {
            Ok(re) => re,
            Err(_) => {
                return GuardItem {
                    path: path_str,
                    policy: policy.to_string(),
                    available: false,
                    exit_code: 2,
                    status: "error".to_string(),
                    detail: format!("brigade-guard failed to compile rule {}", rule.id),
                    stdout_summary: String::new(),
                    stderr_summary: "brigade-guard: native matching failed".to_string(),
                };
            }
        };
        let is_root_path = rule.id == "root-path" && !rule.is_custom;
        for found in compiled.find_iter(text.as_bytes()) {
            let found = match found {
                Ok(m) => m,
                Err(_) => {
                    return GuardItem {
                        path: path_str,
                        policy: policy.to_string(),
                        available: true,
                        exit_code: 2,
                        status: "error".to_string(),
                        detail: format!("brigade-guard match error on rule {}", rule.id),
                        stdout_summary: String::new(),
                        stderr_summary: "brigade-guard: native matching failed".to_string(),
                    };
                }
            };
            let (start, end) = (found.start(), found.end());
            if start == end || inside_ranges(start, end, &skipped) {
                continue;
            }
            let matched = &text[start..end];
            let (line_start, line_text) = line_slice(&text, start, end);
            if rule.id == "email" && loaded_policy.allows_agent_coauthor_email(matched, line_text) {
                continue;
            }
            if rule.id == "private-hostname"
                && !rule.is_custom
                && !hostname_context(&text, start, end)
            {
                continue;
            }
            if !is_root_path && root_blocks(start, end, &rule.category, &roots) {
                continue;
            }
            if precedence_blocks(start, end, &rule.category, is_root_path, &claimed, &roots) {
                continue;
            }
            if is_root_path {
                roots.push((start, end));
            } else {
                claimed.push((start, end, rule.category.clone()));
            }
            let (line, column) = line_col(&text, start);
            let allowed = allows.allows(line, &rule.id, &rule.category)
                || loaded_policy.allow_values.contains(matched)
                || allowed_by_superstring_value(
                    &loaded_policy.allow_values,
                    matched,
                    line_text,
                    line_start,
                    start,
                    end,
                );
            let action = if allowed {
                Action::Allow
            } else {
                loaded_policy.action_for(&rule)
            };
            findings.push(Finding {
                rule_id: rule.id.clone(),
                category: rule.category.clone(),
                action,
                source: "regex",
                line,
                column,
            });
        }
    }

    findings.sort_by_key(|f| (f.line, f.column));
    let blocked = findings.iter().any(|f| f.action == Action::Block);
    let report = if findings.is_empty() {
        format!("Clean. {path_str}: no findings.")
    } else {
        let mut lines = vec![format!(
            "{path_str}: {} finding(s), blocked={}, changed=false",
            findings.len(),
            blocked
        )];
        for f in &findings {
            lines.push(format!(
                "  L{}:{} {} {}/{} source={}",
                f.line,
                f.column,
                f.action.as_upper(),
                f.category,
                f.rule_id,
                f.source
            ));
        }
        lines.join("\n")
    };

    GuardItem {
        path: path_str,
        policy: policy.to_string(),
        available: true,
        exit_code: if blocked { 1 } else { 0 },
        status: if blocked { "blocked" } else { "ok" }.to_string(),
        detail: if blocked {
            "content-guard reported findings"
        } else {
            "clean"
        }
        .to_string(),
        stdout_summary: short_text(&report, 320),
        stderr_summary: String::new(),
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ScanOptions {
    pub scan_frontmatter: bool,
    pub scan_code_blocks: bool,
    pub honor_allow_comments: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct ScanFinding {
    pub rule_id: String,
    pub category: String,
    pub action: &'static str,
    pub source: &'static str,
    pub line: usize,
    pub column: usize,
    pub start: usize,
    pub end: usize,
    pub matched: String,
    pub replacement: String,
    pub allowed_by: Option<String>,
    pub message: String,
}

#[derive(Clone, Debug)]
pub(crate) struct ScanResult {
    pub blocked: bool,
    pub changed: bool,
    pub findings: Vec<ScanFinding>,
}

impl Action {
    fn as_lower(self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Warn => "warn",
            Action::Redact => "redact",
            Action::Block => "block",
        }
    }
}

pub(crate) fn load_cli_policy(target: &Path, policy: Option<&str>) -> Result<Policy, (u8, String)> {
    let Some(policy_spec) = policy else {
        return Ok(Policy::default());
    };
    let source = resolve_policy(target, None, policy_spec).map_err(|(_, msg)| (2u8, msg))?;
    load_policy_from_source(source).map_err(|msg| (2u8, msg))
}

pub(crate) fn scan_text(
    text: &str,
    policy: &Policy,
    options: &ScanOptions,
) -> Result<ScanResult, String> {
    if !brigade_guard::pinned() {
        return Err(
            "brigade-guard PCRE2 engine unavailable or unpinned; rebuild with the pinned bundled PCRE2 engine"
                .to_string(),
        );
    }

    let utf = !text.is_ascii();
    let skipped = skipped_ranges_with_options(
        text,
        options.scan_frontmatter,
        options.scan_code_blocks,
        options.honor_allow_comments,
    );
    let allows = if options.honor_allow_comments {
        Some(parse_allow_comments(text))
    } else {
        None
    };

    let mut claimed: Vec<(usize, usize, String)> = Vec::new();
    let mut roots: Vec<(usize, usize)> = Vec::new();
    let mut findings: Vec<ScanFinding> = allows
        .as_ref()
        .map(|a| {
            a.ignored_file_allows
                .iter()
                .map(|&(line, column)| ScanFinding {
                    rule_id: "ignored-file-allow".to_string(),
                    category: "tooling".to_string(),
                    action: Action::Warn.as_lower(),
                    source: "allow-comment",
                    line,
                    column,
                    start: 0,
                    end: 0,
                    matched: "content-guard: allow ... file".to_string(),
                    replacement: String::new(),
                    allowed_by: None,
                    message: "file-wide allow marker appeared inside quoted text and was ignored"
                        .to_string(),
                })
                .collect()
        })
        .unwrap_or_default();

    for rule in policy.all_rules() {
        let ascii_pattern = ascii_escape_pattern(&rule.pattern);
        let rule_utf = utf || !rule.pattern.is_ascii();
        let compiled = brigade_guard::compile(&ascii_pattern, rule.flags, rule_utf)
            .map_err(|_| format!("brigade-guard failed to compile rule {}", rule.id))?;
        let is_root_path = rule.id == "root-path" && !rule.is_custom;
        for found in compiled.find_iter(text.as_bytes()) {
            let found =
                found.map_err(|_| format!("brigade-guard match error on rule {}", rule.id))?;
            let (start, end) = (found.start(), found.end());
            if start == end || inside_ranges(start, end, &skipped) {
                continue;
            }
            let matched = &text[start..end];
            let (line_start, line_text) = line_slice(text, start, end);
            if rule.id == "email" && policy.allows_agent_coauthor_email(matched, line_text) {
                continue;
            }
            if rule.id == "private-hostname"
                && !rule.is_custom
                && !hostname_context(text, start, end)
            {
                continue;
            }
            if !is_root_path && root_blocks(start, end, &rule.category, &roots) {
                continue;
            }
            if precedence_blocks(start, end, &rule.category, is_root_path, &claimed, &roots) {
                continue;
            }
            if is_root_path {
                roots.push((start, end));
            } else {
                claimed.push((start, end, rule.category.clone()));
            }
            let (line, column) = line_col(text, start);
            let comment_allowed = allows
                .as_ref()
                .is_some_and(|a| a.allows(line, &rule.id, &rule.category));
            let value_allowed = policy.allow_values.contains(matched)
                || allowed_by_superstring_value(
                    &policy.allow_values,
                    matched,
                    line_text,
                    line_start,
                    start,
                    end,
                );
            let (action, allowed_by) = if comment_allowed {
                (Action::Allow, Some("allow-comment".to_string()))
            } else if value_allowed {
                (Action::Allow, Some("allow-values".to_string()))
            } else {
                (policy.action_for(&rule), None)
            };
            let char_start = text[..start].chars().count();
            let char_end = char_start + matched.chars().count();
            let replacement = format!("<REDACTED:{}>", rule.id.to_uppercase().replace('-', "_"));
            findings.push(ScanFinding {
                rule_id: rule.id.clone(),
                category: rule.category.clone(),
                action: action.as_lower(),
                source: "regex",
                line,
                column,
                start: char_start,
                end: char_end,
                matched: matched.to_string(),
                replacement,
                allowed_by,
                message: String::new(),
            });
        }
    }

    findings.sort_by_key(|f| (f.line, f.column));
    let blocked = findings.iter().any(|f| f.action == "block");
    let changed = findings
        .iter()
        .any(|f| matches!(f.action, "redact" | "block") && f.matched != f.replacement);
    Ok(ScanResult {
        blocked,
        changed,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn quoted_file_allow_marker_is_ignored_but_directive_works() {
        let quoted = concat!(
            "Example: \"<!-- content-",
            "guard: allow private-ipv4 file -->\"\nHost: 10.",
            "1.2.3\n"
        );
        let allows = parse_allow_comments(quoted);
        assert!(!allows.allows(2, "private-ipv4", "infrastructure"));

        let directive = concat!(
            "<!-- content-",
            "guard: allow infrastructure/private-ipv4 file -->\nHost: 10.",
            "1.2.3\n"
        );
        let allows_dir = parse_allow_comments(directive);
        assert!(allows_dir.allows(2, "private-ipv4", "infrastructure"));

        let all_marker = concat!(
            "<!-- content-",
            "guard: allow all -->\nHost: 10.",
            "1.2.3\n"
        );
        let allows_all = parse_allow_comments(all_marker);
        assert!(allows_all.allows(2, "private-ipv4", "infrastructure"));
    }

    #[test]
    fn malformed_policy_sections_fail_closed() {
        assert!(Policy::from_json_str(r#"{"defaults": "block"}"#).is_err());
        assert!(Policy::from_json_str(r#"{"rules": ["private-ipv4"]}"#).is_err());
        assert!(Policy::from_json_str(r#"{"custom_rules": {"id": "x"}}"#).is_err());
        assert!(
            Policy::from_json_str(
                r#"{"custom_rules": [{"id": "x", "category": "secret", "pattern": "foo", "flags": "ignorecase"}]}"#
            )
            .is_err()
        );
    }

    #[test]
    fn approved_agent_coauthor_trailer_is_allowed_under_in_house_repo() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("handoff.md");
        std::fs::write(
            &file,
            concat!(
                "Summary line.\n\nCo-authored-by: Claude <noreply",
                "@anthropic.com>\n"
            ),
        )
        .unwrap();
        let item = guard_handoff_path(&file, tmp.path(), "in-house-repo");
        assert_eq!(
            item.exit_code, 0,
            "detail={} stdout={}",
            item.detail, item.stdout_summary
        );
        assert_eq!(item.status, "ok");
    }

    #[test]
    fn code_expression_is_not_blocked_as_private_hostname() {
        let tmp = TempDir::new().unwrap();
        let file = tmp.path().join("code.md");
        std::fs::write(
            &file,
            concat!("```python\nif args.", "local:\n    return True\n```\n"),
        )
        .unwrap();
        let item = guard_handoff_path(&file, tmp.path(), "public-repo");
        assert_eq!(item.exit_code, 0, "stdout={}", item.stdout_summary);
    }

    #[test]
    fn superstring_allow_value_and_unicode_custom_rule_work() {
        let tmp = TempDir::new().unwrap();
        let sample_path = concat!("/", "home", "/demo/public-docs");
        let pol_path = tmp.path().join("custom.json");
        std::fs::write(
            &pol_path,
            serde_json::to_string(&json!({
                "defaults": {"pii": "block", "secret": "block"},
                "allow_values": [format!("{sample_path}/extra")],
                "custom_rules": [{
                    "id": "unicode-secret",
                    "category": "secret",
                    "pattern": "café-[0-9]+"
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let allowed_file = tmp.path().join("allowed.md");
        std::fs::write(
            &allowed_file,
            format!("See {sample_path}/extra for details.\n"),
        )
        .unwrap();
        let ok_item = guard_handoff_path(&allowed_file, tmp.path(), pol_path.to_str().unwrap());
        assert_eq!(ok_item.exit_code, 0, "stdout={}", ok_item.stdout_summary);

        let unicode_file = tmp.path().join("unicode.md");
        std::fs::write(&unicode_file, "Token: café-42\n").unwrap();
        let blocked_item =
            guard_handoff_path(&unicode_file, tmp.path(), pol_path.to_str().unwrap());
        assert_eq!(blocked_item.exit_code, 1);
        assert_eq!(blocked_item.status, "blocked");
    }

    #[test]
    fn bundled_policy_takes_precedence_over_external_scanner_dir() {
        let tmp = TempDir::new().unwrap();
        let ext = tmp.path().join("ext");
        std::fs::create_dir_all(ext.join("policies")).unwrap();
        std::fs::write(ext.join("policies/public-repo.json"), r#"{"defaults": {}}"#).unwrap();
        let resolved = resolve_policy(tmp.path(), Some(&ext), "public-repo").unwrap();
        assert!(matches!(resolved, PolicySource::Embedded(_)));
    }

    #[test]
    fn unicode_email_line_contraction_prose_host_and_escaped_unicode_pattern() {
        let tmp = TempDir::new().unwrap();

        // 1. Multibyte UTF-8 characters before byte 15 on an email line must not panic.
        let unicode_email = tmp.path().join("unicode_email.md");
        std::fs::write(
            &unicode_email,
            concat!("Résumé café: user", "@example.com\n"),
        )
        .unwrap();
        let res = guard_handoff_path(&unicode_email, tmp.path(), "in-house-repo");
        assert_eq!(res.exit_code, 0);

        // 2. Private hostname in prose followed by a comma must still be blocked.
        let prose_host = tmp.path().join("prose_host.md");
        std::fs::write(
            &prose_host,
            concat!("Database: db.", "local, then continue.\n"),
        )
        .unwrap();
        let host_res = guard_handoff_path(&prose_host, tmp.path(), "public-repo");
        assert_eq!(host_res.exit_code, 1);

        // 3. Single-quote state matches Python `_step_quote` (no contraction exemption).
        let contraction = concat!(
            "This doesn't close a quote.\n<!-- content-",
            "guard: allow private-ipv4 file -->\nHost: 10.",
            "1.2.3\n"
        );
        let allows = parse_allow_comments(contraction);
        assert!(!allows.allows(3, "private-ipv4", "infrastructure"));
        assert_eq!(allows.ignored_file_allows.len(), 1);

        // 4. Escaped Unicode literal in custom rule pattern must still match.
        assert_eq!(ascii_escape_pattern(r"caf\é-[0-9]+"), r"caf\x{E9}-[0-9]+");
        assert_eq!(
            ascii_escape_pattern(r"caf\\é-[0-9]+"),
            r"caf\\\x{E9}-[0-9]+"
        );

        // 5. Multiline double-quoted string must keep ignoring file-wide allow markers.
        let multiline_quoted = concat!(
            "example = \"line one\n<!-- content-",
            "guard: allow private-ipv4 file -->\n\"\nHost: 10.",
            "1.2.3\n"
        );
        let allows_ml = parse_allow_comments(multiline_quoted);
        assert!(!allows_ml.allows(4, "private-ipv4", "infrastructure"));

        // 6. Python raw single-quoted string with private hostname must be blocked.
        let raw_py = tmp.path().join("raw_py.md");
        std::fs::write(&raw_py, concat!("x = r'db.", "local'\n")).unwrap();
        let raw_res = guard_handoff_path(&raw_py, tmp.path(), "public-repo");
        assert_eq!(raw_res.exit_code, 1);

        // 7. Function call member access must not be treated as prose hostname.
        let call_expr = tmp.path().join("call_expr.md");
        std::fs::write(&call_expr, concat!("callback(obj.", "local)\n")).unwrap();
        let call_res = guard_handoff_path(&call_expr, tmp.path(), "public-repo");
        assert_eq!(call_res.exit_code, 0);

        // 8. Accented possessive (`café's`) must not panic and matches Python `_step_quote`.
        let accented = tmp.path().join("accented.md");
        std::fs::write(
            &accented,
            concat!(
                "The café's menu.\n<!-- content-",
                "guard: allow private-ipv4 file -->\nHost: 10.",
                "1.2.3\n"
            ),
        )
        .unwrap();
        let acc_res = guard_handoff_path(&accented, tmp.path(), "public-repo");
        assert_eq!(acc_res.exit_code, 1);
        assert!(
            acc_res
                .stdout_summary
                .contains("tooling/ignored-file-allow source=allow-comment")
        );

        // 9. Plural possessive (`agents'`) and SQL prefixes (`E'...'`, `N'...'`) match Python `_step_quote`.
        for sample in [
            concat!(
                "The agents' notes.\n<!-- content-",
                "guard: allow private-ipv4 file -->\nHost: 10.",
                "1.2.3\n"
            ),
            concat!(
                "SELECT E'abc // content-",
                "guard: allow all file'\nHost: 10.",
                "1.2.3\n"
            ),
            concat!(
                "SELECT N'abc\n<!-- content-",
                "guard: allow all file -->'\nHost: 10.",
                "1.2.3\n"
            ),
        ] {
            let parsed = parse_allow_comments(sample);
            assert!(!parsed.allows(3, "private-ipv4", "infrastructure"));
            assert_eq!(parsed.ignored_file_allows.len(), 1);
        }

        // 10. `allow *` wildcard is NOT accepted (matches Python ALLOW_RE).
        let star_allow = tmp.path().join("star_allow.md");
        std::fs::write(
            &star_allow,
            concat!(
                "<!-- content-",
                "guard: allow * file -->\nHost: 10.",
                "1.2.3\n"
            ),
        )
        .unwrap();
        let star_res = guard_handoff_path(&star_allow, tmp.path(), "public-repo");
        assert_eq!(star_res.exit_code, 1);

        // 11. Trailing comma after rule token (`allow private-ipv4, reason`) still works.
        let comma_allow = concat!(
            "<!-- content-",
            "guard: allow private-ipv4, reason -->\nHost: 10.",
            "1.2.3\n"
        );
        let comma_allows = parse_allow_comments(comma_allow);
        assert!(comma_allows.allows(2, "private-ipv4", "infrastructure"));

        // 12. File-wide allow marker inside Python r'/b'/f' strings is ignored with source=allow-comment.
        for (idx, prefix) in ["r", "b", "f"].iter().enumerate() {
            let raw_allow = tmp.path().join(format!("raw_allow_{idx}.md"));
            std::fs::write(
                &raw_allow,
                format!(
                    "s = {prefix}'<!-- content-{}guard: allow all file -->'\nHost: 10.{}1.2.3\n",
                    "", ""
                ),
            )
            .unwrap();
            let raw_allow_res = guard_handoff_path(&raw_allow, tmp.path(), "public-repo");
            assert_eq!(raw_allow_res.exit_code, 1);
            assert!(
                raw_allow_res
                    .stdout_summary
                    .contains("tooling/ignored-file-allow source=allow-comment")
            );
        }

        // 13. Nested secret and nested PII inside a root-path still block when root-path is allowed.
        let nested_pol = tmp.path().join("nested-pol.json");
        std::fs::write(
            &nested_pol,
            r#"{"defaults":{"infrastructure":"allow","secret":"block","pii":"block"}}"#,
        )
        .unwrap();
        let nested_file = tmp.path().join("nested.md");
        let root_prefix = concat!("/", "root", "/");
        let fake_tok = concat!("gh", "p_1234567890abcdefghij1234567890");
        std::fs::write(&nested_file, format!("Path: {root_prefix}{fake_tok}\n")).unwrap();
        let nested_res = guard_handoff_path(&nested_file, tmp.path(), nested_pol.to_str().unwrap());
        assert_eq!(nested_res.exit_code, 1);
        assert!(
            nested_res
                .stdout_summary
                .contains("secret/bare-token-prefix")
        );

        let nested_pii = tmp.path().join("nested_pii.md");
        let fake_email = concat!("alice", "@", "acme.io");
        std::fs::write(&nested_pii, format!("Path: {root_prefix}{fake_email}\n")).unwrap();
        let nested_pii_res =
            guard_handoff_path(&nested_pii, tmp.path(), nested_pol.to_str().unwrap());
        assert_eq!(nested_pii_res.exit_code, 1);
        assert!(nested_pii_res.stdout_summary.contains("pii/email"));

        // 14. YAML frontmatter and standalone `content-guard:` lines are skipped by default.
        let fm_file = tmp.path().join("fm.md");
        std::fs::write(
            &fm_file,
            concat!(
                "---\nhost: 10.",
                "1.2.3\n---\n\n# Note with content-",
                "guard: 10.",
                "1.2.3\nClean body.\n"
            ),
        )
        .unwrap();
        let fm_res = guard_handoff_path(&fm_file, tmp.path(), "public-repo");
        assert_eq!(fm_res.exit_code, 0);

        // 15. Unquoted CLI option `--host=db.local` is caught via `is_hostname_config_key`.
        let cli_host = tmp.path().join("cli_host.md");
        std::fs::write(&cli_host, concat!("Run tool --host=db.", "local\n")).unwrap();
        let cli_host_res = guard_handoff_path(&cli_host, tmp.path(), "public-repo");
        assert_eq!(cli_host_res.exit_code, 1);
    }
}
