//! Credential redaction for output captured from station tools.

use serde_json::Value as JsonValue;

use crate::commands::security_models::redact_tokens;

const REDACTED: &str = "[REDACTED]";
const MIN_ENV_SECRET_LEN: usize = 6;

/// Whether a field, header or variable name holds a credential. Plural token
/// counters such as `total_tokens` are not credentials.
fn is_secret_name(name: &str) -> bool {
    let normalized: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    [
        "token",
        "apikey",
        "secret",
        "secretkey",
        "accesskey",
        "privatekey",
        "password",
        "passwd",
        "authorization",
        "credential",
        "credentials",
        "cookie",
    ]
    .iter()
    .any(|suffix| normalized.ends_with(suffix))
}

fn env_secrets() -> Vec<String> {
    let mut values: Vec<String> = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
        .filter(|(name, _)| is_secret_name(name))
        .map(|(_, value)| value.trim().to_string())
        .filter(|value| value.len() >= MIN_ENV_SECRET_LEN)
        .collect();
    // Longest first, so a secret that contains another is replaced whole.
    values.sort_by_key(|value| std::cmp::Reverse(value.len()));
    values
}

/// Replace `user:password@` in every URL.
pub(crate) fn redact_url_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find("://") {
        let (before, after) = rest.split_at(index + 3);
        out.push_str(before);
        let end = after
            .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\''))
            .unwrap_or(after.len());
        rest = match after[..end].rfind('@') {
            Some(at) => {
                out.push_str(REDACTED);
                &after[at..]
            }
            None => after,
        };
    }
    out.push_str(rest);
    out
}

const AUTH_SCHEMES: [&str; 3] = ["bearer", "basic", "token"];

/// The length of the credential at the start of `text`, or 0 when there is none.
fn value_length(name: &str, text: &str) -> usize {
    let line = text.find(['\r', '\n']).unwrap_or(text.len());
    let unescaped = text.trim_start_matches('\\');
    if unescaped.starts_with(['"', '\'']) {
        // The closing quote has the opening quote's backslashes. Each literal
        // backslash before it adds `2 * (depth + 1)`; other runs are escaped quotes.
        let depth = text.len() - unescaped.len();
        let quote = &unescaped[..1];
        return unescaped
            .match_indices(quote)
            .skip(1)
            .map(|(index, _)| depth + index)
            .find(|index| {
                let before = &text[..*index];
                let run = before.len() - before.trim_end_matches('\\').len();
                run % (2 * (depth + 1)) == depth
            })
            .map_or(text.len(), |index| index + 1);
    }
    let name = name.to_ascii_lowercase();
    if name.ends_with("cookie") || name.ends_with("authorization") {
        // Cookie pairs and multi-part schemes such as Digest fill the line.
        return line;
    }
    text[..line].find(char::is_whitespace).unwrap_or(line)
}

fn skip_blanks(text: &str) -> usize {
    text.len() - text.trim_start_matches([' ', '\t']).len()
}

/// Replace the value in `name=value`, `name: value` and `"name":"value"`.
/// An unquoted value runs to the next whitespace, so it can take in later fields.
fn redact_assignments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(separator) = rest.find(['=', ':']) {
        let line_start = rest[..separator].rfind('\n').map_or(0, |index| index + 1);
        let mut name = rest[line_start..separator]
            .trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '\\'));
        let mut start = separator + 1;
        if is_secret_name(name) {
            start += skip_blanks(&rest[start..]);
            let word = rest[start..]
                .split(char::is_whitespace)
                .next()
                .unwrap_or_default();
            if AUTH_SCHEMES
                .iter()
                .any(|scheme| word.eq_ignore_ascii_case(scheme))
            {
                start += word.len();
                start += skip_blanks(&rest[start..]);
                name = "";
            }
            let length = value_length(name, &rest[start..]);
            out.push_str(&rest[..start]);
            if length > 0 {
                out.push_str(REDACTED);
            }
            rest = &rest[start + length..];
        } else {
            out.push_str(&rest[..start]);
            rest = &rest[start..];
        }
    }
    out.push_str(rest);
    out
}

fn redact_with(text: &str, secrets: &[String]) -> String {
    let mut text = text.to_string();
    for secret in secrets {
        text = text.replace(secret.as_str(), REDACTED);
    }
    redact_tokens(&redact_assignments(&redact_url_credentials(&text)))
}

pub(crate) fn redact_text(text: &str) -> String {
    redact_with(text, &env_secrets())
}

fn redact_value(value: &JsonValue, secrets: &[String]) -> JsonValue {
    match value {
        JsonValue::String(text) => JsonValue::String(redact_with(text, secrets)),
        JsonValue::Array(items) => {
            JsonValue::Array(items.iter().map(|v| redact_value(v, secrets)).collect())
        }
        JsonValue::Object(map) => JsonValue::Object(
            map.iter()
                .map(|(name, item)| {
                    let hidden = is_secret_name(name)
                        && !matches!(item, JsonValue::Null | JsonValue::Bool(_));
                    let item = if hidden {
                        JsonValue::String(REDACTED.to_string())
                    } else {
                        redact_value(item, secrets)
                    };
                    (redact_with(name, secrets), item)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

pub(crate) fn redact_json(value: &JsonValue) -> JsonValue {
    redact_value(value, &env_secrets())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_assignments_headers_and_url_credentials() {
        let value = "opaque-value-1";
        for text in [
            format!("api_key={value} rest"),
            format!("api_key = {value} rest"),
            format!("API-Key: {value} rest"),
            format!("Authorization: Bearer {value} rest"),
            format!("{{\"access_token\":\"{value}\"}} rest"),
            format!("api_key=\"two {value}\" rest"),
            format!("password='it {value}' rest"),
            format!("{{\\\"secret\\\": \\\"two {value}\\\"}} rest"),
            format!("\"password\":\"a\\\" {value}\" rest"),
            format!("Authorization:Bearer {value} rest"),
            format!("authorization=basic {value} rest"),
            format!("API Key: {value} rest"),
            format!("password=a(b,{value} rest"),
            format!("GET /x?token={value}&page=1 rest"),
            format!("https://user:{value}@host.example/x rest"),
        ] {
            let clean = redact_with(&text, &[]);
            assert!(!clean.contains(value), "{clean}");
            assert!(
                clean.contains(REDACTED) && clean.ends_with("rest"),
                "{clean}"
            );
        }
    }

    #[test]
    fn a_quoted_value_ends_at_its_unescaped_quote() {
        for (text, expected) in [
            (
                r#"{"api_key":"foo\\","next":"visible"}"#,
                r#"{"api_key":[REDACTED],"next":"visible"}"#,
            ),
            (
                r#"api_key="foo\\" status=ok"#,
                "api_key=[REDACTED] status=ok",
            ),
            (
                r#"api_key="a\" b" status=ok"#,
                "api_key=[REDACTED] status=ok",
            ),
            (
                r#"api_key="a\\\" b" status=ok"#,
                "api_key=[REDACTED] status=ok",
            ),
            (r#"api_key="" status=ok"#, "api_key=[REDACTED] status=ok"),
            (
                r#"{\"api_key\":\"foo\\\\\",\"next\":1}"#,
                r#"{\"api_key\":[REDACTED],\"next\":1}"#,
            ),
            (
                r#"{\"api_key\":\"a\\\" b\",\"next\":1}"#,
                r#"{\"api_key\":[REDACTED],\"next\":1}"#,
            ),
        ] {
            assert_eq!(redact_with(text, &[]), expected, "{text}");
        }
    }

    #[test]
    fn redacts_whole_cookie_and_multi_part_authorization_headers() {
        for header in [
            "Cookie: a=one-value; b=two-value",
            "Set-Cookie: sid=one-value; extra=two-value",
            "Authorization: Digest user=one-value, response=two-value",
            "Authorization: one-value two-value",
        ] {
            let clean = redact_with(&format!("> {header}\r\nnext: line"), &[]);
            let name = header.split(' ').next().unwrap();
            assert_eq!(clean, format!("> {name} [REDACTED]\r\nnext: line"));
        }
        assert_eq!(
            redact_with(r#"{"cookie": "a=1; b=2", "x": 1"#, &[]),
            r#"{"cookie": [REDACTED], "x": 1"#
        );
    }

    #[test]
    fn keeps_ordinary_text_and_token_counts() {
        let text = "tokens: 12, status=ok\nhttps://host.example/a@b\ntoken:\nnext line";
        assert_eq!(redact_with(text, &[]), text);
        let payload = json!({"total_tokens": 5, "status": "ok", "has_token": true});
        assert_eq!(redact_value(&payload, &[]), payload);
        assert_eq!(
            redact_value(
                &json!({"auth": {"token": "x"}, "note": "k-secret"}),
                &["k-secret".into()]
            ),
            json!({"auth": {"token": REDACTED}, "note": REDACTED})
        );
    }
}
