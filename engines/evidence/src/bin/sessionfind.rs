use std::io::{self, Write};
use std::process;

fn write_usage<W: Write>(out: &mut W) {
    let _ = writeln!(
        out,
        "sessionfind list [--source KIND] [--project NAME] [--model NAME] [--limit N] [--json]"
    );
    let _ = writeln!(
        out,
        "sessionfind search <query> [--source KIND] [--project NAME] [--model NAME] [--limit N] [--json]"
    );
    let _ = writeln!(
        out,
        "sessionfind <query> [--source KIND] [--project NAME] [--model NAME] [--limit N] [--json]"
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    if args.is_empty() || matches!(args[0].as_str(), "--help" | "-h" | "help") {
        write_usage(&mut stdout);
        process::exit(0);
    }
    let forwarded: Vec<String> = match args[0].as_str() {
        "version" => vec!["version".to_string()],
        "list" | "search" => {
            let mut v = Vec::with_capacity(args.len() + 1);
            v.push("sessions".to_string());
            v.extend(args);
            v
        }
        _ => {
            // Treat bare terms as a search query: `sessionfind "release audit"`.
            let mut v = Vec::with_capacity(args.len() + 2);
            v.push("sessions".to_string());
            v.push("search".to_string());
            v.extend(args);
            v
        }
    };
    let code = brigade_evidence::cli::run(&forwarded, &mut stdout, &mut stderr);
    process::exit(code);
}
