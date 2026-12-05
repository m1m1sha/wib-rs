mod cli_args;
#[cfg(windows)]
mod target_table;

use cli_args::{Action, GLOBAL_HELP, LIST_HELP, RUN_HELP};

fn main() {
    let action = cli_args::parse(std::env::args_os().skip(1)).unwrap_or_else(|error| {
        eprintln!("{error}");
        if error.code() == 1 {
            eprintln!("{GLOBAL_HELP}");
        }
        std::process::exit(i32::from(error.code()));
    });
    match action {
        Action::GlobalHelp => println!("{GLOBAL_HELP}"),
        Action::RunHelp => println!("{RUN_HELP}"),
        Action::ListHelp => println!("{LIST_HELP}"),
        Action::Version => println!("wib {}", env!("CARGO_PKG_VERSION")),
        action => execute(action),
    }
}

#[cfg(windows)]
fn execute(action: Action) {
    use wib::win32;
    match action {
        Action::RunAll => {
            if let Err(error) = win32::run_loop() {
                win32::fatal(&error);
            }
        }
        Action::RunDirected(names) => {
            if let Err(error) = win32::run_directed(names) {
                std::process::exit(error.raw_os_error().unwrap_or(1));
            }
        }
        Action::ListTargets => {
            if let Err(error) = win32::list_targets()
                .and_then(|targets| target_table::write_targets(std::io::stdout().lock(), &targets))
            {
                eprintln!("list-targets: {error}");
                std::process::exit(error.raw_os_error().unwrap_or(1));
            }
        }
        _ => unreachable!(),
    }
}

#[cfg(not(windows))]
fn execute(_: Action) {
    eprintln!("wib requires Windows.");
    std::process::exit(1);
}
