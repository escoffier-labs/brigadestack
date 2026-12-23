use std::io;
use std::process;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = brigade_evidence::cli::run(&args, &mut stdout, &mut stderr);
    process::exit(code);
}
