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

fn is_field_boundary(c: char) -> bool {
    c.is_whitespace() || matches!(c, ',' | ';' | '&' | '?' | '{' | '}' | '[' | ']' | '(' | ')')
}

/// Replace the value in `name=value`, `name: value` and `"name":"value"`.
fn redact_assignments(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut value_expected = false;
    let mut previous = "";
    for piece in text.split_inclusive(is_field_boundary) {
        let word = piece.trim_end_matches(is_field_boundary);
        let boundary = &piece[word.len()..];
        if word.is_empty() {
            value_expected &= !boundary.contains('\n');
            out.push_str(piece);
            continue;
        }
        if value_expected {
            let scheme = ["bearer", "basic", "token"]
                .iter()
                .any(|scheme| word.eq_ignore_ascii_case(scheme));
            let separator = matches!(word, "=" | ":");
            out.push_str(if scheme || separator { word } else { REDACTED });
            value_expected = scheme || separator;
        } else if let Some((index, _)) = word.match_indices(['=', ':']).find(|(index, _)| {
            // A separator that stands alone belongs to the word before it.
            is_secret_name(if *index == 0 {
                previous
            } else {
                &word[..*index]
            })
        }) {
            out.push_str(&word[..=index]);
            value_expected = index + 1 == word.len();
            if !value_expected {
                out.push_str(REDACTED);
            }
        } else {
            out.push_str(word);
        }
        previous = word;
        value_expected &= !boundary.contains('\n');
        out.push_str(boundary);
    }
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
