mod cli_banner;

use clap::Parser;
use sniff::cli;
use std::thread;

fn main() {
    let handle = match thread::Builder::new()
        .name("sniff-runner".to_string())
        .stack_size(64 * 1024 * 1024)
        .spawn(move || {
            let args = cli::CliArgs::parse();
            if !args.is_json_output() {
                cli_banner::print();
            }
            cli::run(args).map_err(|e| e.to_string())
        }) {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("Fatal error: failed to spawn sniff runner: {}", err);
            std::process::exit(2);
        }
    };

    match handle.join() {
        Ok(Ok(code)) => std::process::exit(code),
        Ok(Err(e)) => {
            eprintln!("Fatal error: {}", cli::sanitize_terminal_error(&e));
            std::process::exit(2);
        }
        Err(_) => {
            eprintln!("Fatal error: sniff runner thread panicked");
            std::process::exit(2);
        }
    }
}
