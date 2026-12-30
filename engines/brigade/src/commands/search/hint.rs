//! Commands printed for the user to copy into a shell.

use brigade_work::json::shlex_quote;

/// Render `argv` for PowerShell on Windows and a POSIX shell elsewhere.
pub(crate) fn shell_command(argv: &[String]) -> String {
    if cfg!(windows) {
        powershell_command(argv)
    } else {
        posix_command(argv)
    }
}

fn posix_command(argv: &[String]) -> String {
    let parts: Vec<String> = argv.iter().map(|part| shlex_quote(part)).collect();
    parts.join(" ")
}

fn powershell_command(argv: &[String]) -> String {
    let parts: Vec<String> = argv.iter().map(|part| powershell_quote(part)).collect();
    let command = parts.join(" ");
    // PowerShell prints a quoted string instead of running it, unless `&` calls it.
    if command.starts_with('\'') {
        format!("& {command}")
    } else {
        command
    }
}

fn powershell_quote(text: &str) -> String {
    let safe = |ch: char| ch.is_ascii_alphanumeric() || r"_+=:./\-~".contains(ch);
    if !text.is_empty() && text.chars().all(safe) {
        return text.to_string();
    }
    let mut quoted = String::from("'");
    for ch in text.chars() {
        // PowerShell also ends a single-quoted string at a curly quote.
        if matches!(ch, '\'' | '\u{2018}'..='\u{201b}') {
            quoted.push(ch);
        }
        quoted.push(ch);
    }
    quoted.push('\'');
    quoted
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_string()).collect()
    }

    #[test]
    fn posix_commands_quote_only_what_needs_it() {
        assert_eq!(
            posix_command(&argv(&[
                "/a b/engine",
                "sync",
                "/repo",
                "--db",
                "/it's/$x.db"
            ])),
            r#"'/a b/engine' sync /repo --db '/it'"'"'s/$x.db'"#
        );
    }

    #[test]
    fn plans_for_every_station_quote_command_arrays() {
        let command = argv(&["/a b/tool", "install", "/work/my repo"]);
        for station in ["search", "tokens"] {
            let payload = serde_json::json!({"station": station, "commands": [command]});
            let text = super::super::render_plan_md("plan", &payload);
            let expected = format!("```sh\n{}\n```", shell_command(&command));
            assert!(text.contains(&expected), "{text}");
            assert!(text.contains("'/work/my repo'"), "{text}");
        }
    }

    #[test]
    fn powershell_commands_call_a_quoted_executable() {
        assert_eq!(
            powershell_command(&argv(&[r"C:\bin\engine.exe", "sync", r"C:\RUNNER~1\repo"])),
            r"C:\bin\engine.exe sync C:\RUNNER~1\repo"
        );
        assert_eq!(
            powershell_command(&argv(&[r"C:\a b\engine.exe", "sync", r"C:\it's\$x"])),
            r"& 'C:\a b\engine.exe' sync 'C:\it''s\$x'"
        );
        assert_eq!(powershell_quote("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
    }
}
