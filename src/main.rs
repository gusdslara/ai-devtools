mod cli;
mod hooks;
mod procfs;
mod registry;
mod scan;

use std::env;
use std::process;

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let code = cli::dispatch(&args);
    process::exit(code);
}
