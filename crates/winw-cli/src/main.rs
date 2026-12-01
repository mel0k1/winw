mod app;
mod args;
mod common;
mod repl;
mod state;

use clap::Parser;

fn main() {
    let cli = args::Cli::parse();
    if let Err(error) = app::run(cli.command) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
