//! Handoff inbox, memory card and memory index checks.

use std::path::Path;

use brigade_memory::cards::{discover, path_matches};
use brigade_memory::config::{MemoryCareConfig, config_or_default};

use super::workspace::WRITER_HARNESSES;
use super::{check, plural, preview};
use crate::hooks::doctor::DoctorCheck;
use crate::hooks::doctor::DoctorStatus::{Fail, Ok as Pass, Warn};

pub(super) fn checks(target: &Path, harnesses: &[String]) -> Vec<DoctorCheck> {
    let mut checks = inbox_checks(target, harnesses);
    checks.extend(card_checks(target));
    checks.extend(index_check(target));
    checks
}

fn inbox_checks(target: &Path, harnesses: &[String]) -> Vec<DoctorCheck> {
    let mut checks = Vec::new();
    for harness in harnesses {
        if !WRITER_HARNESSES.contains(&harness.as_str()) {
            continue;
        }
        let inbox = target.join(format!(".{harness}/memory-handoffs"));
        let template = inbox.join("TEMPLATE.md");
        let processed = inbox.join("processed");
        for (label, present, path, absent) in [
            ("inbox", inbox.is_dir(), &inbox, Fail),
            ("TEMPLATE.md", template.is_file(), &template, Warn),
            ("processed/", processed.is_dir(), &processed, Warn),
        ] {
            let name = format!("adapter: handoff: {harness} {label}");
            checks.push(if present {
                check(Pass, name, path.display().to_string())
            } else {
                check(absent, name, format!("missing at {}", path.display()))
            });
        }
    }
    checks
}

fn card_checks(target: &Path) -> Vec<DoctorCheck> {
    let cards = target.join("memory").join("cards");
    if !cards.is_dir() {
        return vec![check(
            Warn,
            "memory: cards/",
            format!(
                "missing at {}; ingester cannot promote cards",
                cards.display()
            ),
        )];
    }
    let unreadable = unreadable_dirs(&cards);
    if !unreadable.is_empty() {
        return vec![check(
            Fail,
            "memory: cards/",
            format!("unreadable: {}", preview(&unreadable)),
        )];
    }
    // Python's doctor always walks `memory/cards`, whatever roots the config names.
    let everything = MemoryCareConfig {
        exclude_paths: Vec::new(),
        ..MemoryCareConfig::default()
    };
    let found = match discover(target, &everything) {
        Ok(found) => found,
        Err(error) => return vec![check(Fail, "memory: cards/", error.to_string())],
    };
    let mut checks = vec![check(
        Pass,
        "memory: cards/",
        format!(
            "{} ({} card{})",
            cards.display(),
            found.len(),
            plural(found.len())
        ),
    )];
    let config = match config_or_default(target) {
        Ok(config) => config,
        Err(error) => {
            checks.push(check(Fail, "memory-card: config", error.to_string()));
            return checks;
        }
    };
    let budget = config.max_card_bytes;
    let (mut counted, mut empty, mut oversized) = (0, Vec::new(), Vec::new());
    for card in found {
        if path_matches(&card.rel, &config.exclude_paths) {
            continue;
        }
        counted += 1;
        match std::fs::metadata(&card.path) {
            Err(error) => checks.push(check(
                Fail,
                format!("memory-card: {}", card.rel),
                format!("unreadable: {error}"),
            )),
            Ok(meta) if meta.len() == 0 => empty.push(card.rel),
            Ok(meta) if i64::try_from(meta.len()).unwrap_or(i64::MAX) > budget => {
                oversized.push(format!("{} ({}/{budget} bytes)", card.rel, meta.len()));
            }
            Ok(_) => {}
        }
    }
    if !empty.is_empty() {
        checks.push(check(
            Warn,
            "memory-card: empty",
            format!(
                "{} empty card{}: {}",
                empty.len(),
                plural(empty.len()),
                preview(&empty)
            ),
        ));
    }
    checks.push(if oversized.is_empty() {
        check(
            Pass,
            "memory-card: budget",
            format!("{counted} card{} <= {budget} bytes", plural(counted)),
        )
    } else {
        check(
            Fail,
            "memory-card: budget",
            format!(
                "{} over hard limit; split cards into atomic topics: {}",
                oversized.len(),
                preview(&oversized)
            ),
        )
    });
    checks
}

/// Directories under `dir` that cannot be listed, which card discovery skips silently.
fn unreadable_dirs(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((current, depth)) = stack.pop() {
        let entries = std::fs::read_dir(&current).and_then(Iterator::collect::<Result<Vec<_>, _>>);
        let entries = match entries {
            Ok(entries) => entries,
            Err(error) => {
                out.push(format!("{}: {error}", current.display()));
                continue;
            }
        };
        for entry in entries {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                if depth >= brigade_memory::cards::MAX_WALK_DEPTH {
                    out.push(format!(
                        "{}: directory depth limit exceeded",
                        entry.path().display()
                    ));
                } else {
                    stack.push((entry.path(), depth + 1));
                }
            }
        }
    }
    out
}

fn index_check(target: &Path) -> Option<DoctorCheck> {
    let index = target.join("MEMORY.md");
    if !index.is_file() {
        return None;
    }
    let text = match std::fs::read_to_string(&index) {
        Ok(text) => text,
        Err(error) => {
            return Some(check(
                Fail,
                "memory-index: MEMORY.md",
                format!("unreadable: {error}"),
            ));
        }
    };
    let name = "memory-index: card links";
    let mut linked = linked_cards(&text);
    linked.sort();
    linked.dedup();
    if linked.is_empty() {
        return Some(check(Warn, name, "MEMORY.md links no memory cards"));
    }
    let missing: Vec<String> = linked
        .iter()
        .filter(|path| !target.join(path).is_file())
        .cloned()
        .collect();
    Some(if missing.is_empty() {
        check(Pass, name, format!("{} verified", linked.len()))
    } else {
        check(
            Fail,
            name,
            format!(
                "{} broken link{}: {}",
                missing.len(),
                plural(missing.len()),
                preview(&missing)
            ),
        )
    })
}

/// Card paths in Markdown links: `[text](memory/cards/<path>.md)` or with a `#fragment`.
fn linked_cards(text: &str) -> Vec<String> {
    text.match_indices("](memory/cards/")
        .filter(|(at, _)| {
            let before = &text[..*at];
            let Some(open) = before.rfind('[') else {
                return false;
            };
            open + 1 < *at && !before[open + 1..].contains(']')
        })
        .filter_map(|(at, _)| {
            let rest = &text[at + 2..];
            let end = rest.find(|c: char| c == ')' || c == '#' || c.is_whitespace())?;
            let (path, tail) = rest.split_at(end);
            let closed = tail.starts_with(')')
                || tail
                    .strip_prefix('#')
                    .and_then(|fragment| fragment.find(')'))
                    .is_some_and(|len| len > 0);
            (closed && path.ends_with(".md") && path.len() > "memory/cards/.md".len())
                .then(|| path.to_string())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::linked_cards;

    #[test]
    fn finds_only_markdown_card_links() {
        let text = "- [A](memory/cards/a.md) [B](memory/cards/x/b.md#part)\n\
                    [C](memory/cards/c.txt) [](memory/cards/d.md) [E](memory/cards/e.md#)\n\
                    memory/cards/f.md [G](docs/g.md)";
        assert_eq!(
            linked_cards(text),
            ["memory/cards/a.md", "memory/cards/x/b.md"]
        );
    }

    #[test]
    fn ignores_stray_close_bracket_after_an_earlier_link() {
        let text = "- [A](memory/cards/a.md)\nfoo](memory/cards/stray.md)\n";
        assert_eq!(linked_cards(text), ["memory/cards/a.md"]);
    }
}
