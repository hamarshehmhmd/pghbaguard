//! pghbaguard binary.

#![forbid(unsafe_code)]

fn main() {
    let output = pghbaguard::cli::run(std::env::args_os());
    print!("{}", output.stdout);
    eprint!("{}", output.stderr);
    std::process::exit(output.code);
}
