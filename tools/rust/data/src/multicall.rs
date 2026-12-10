//! The busybox-style front of the collabo-data binaries. The data tools are one family with one
//! front and one list, but more than one binary, so that a light tool does not load a heavy one's
//! code: the guest compiles and loads a whole program on each run, and jq's start-up grew with
//! every tool in its file. Each binary (a part) holds some of the tools; the image links a
//! tool's name to the part that holds it (/usr/bin/jq -> collabo-data, /usr/bin/parquet-read ->
//! collabo-data-parquet).
//!
//! Any part answers to any tool: run as a tool's name or with it as the first argument
//! (`collabo-data parquet-read x.parquet`), a tool of another part is handed to that part (exec,
//! the part beside this binary or on the PATH). `--list` lists all of them.

/// A binary and the tools in it.
pub struct Part {
    pub binary: &'static str,
    pub applets: &'static [&'static str],
}

/// All the parts, in `--list` order.
pub const PARTS: &[Part] = &[
    Part { binary: "collabo-data", applets: &["jq", "plutil", "yq"] },
    Part { binary: "collabo-data-parquet", applets: collabo_parquet::APPLETS },
];

fn all_applets() -> Vec<&'static str> {
    PARTS.iter().flat_map(|p| p.applets.iter().copied()).collect()
}

fn part_of(applet: &str) -> Option<&'static Part> {
    PARTS.iter().find(|p| p.applets.contains(&applet))
}

fn usage(own: &str) -> String {
    format!("usage: {own} APPLET [ARGS...]\n       {own} --list\napplets: {}", all_applets().join(" "))
}

/// Runs a part: `own` is its binary's name, `run` its tools (name, argv -> exit status).
pub fn main(own: &str, run: fn(&str, Vec<String>) -> i32) -> ! {
    // SIGPIPE: end quietly on a closed pipe, as the C (and Go) originals do.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let mut argv: Vec<String> = std::env::args_os().map(|a| a.to_string_lossy().into_owned()).collect();
    let path = argv.first().cloned().unwrap_or_else(|| own.into());
    let base = |p: &str| p.rsplit('/').next().unwrap_or(p).to_string();
    let mut name = base(&path);
    if part_of(&name).is_none() {
        match argv.get(1).map(String::as_str) {
            Some(applet) if part_of(applet).is_some() => {
                // As if run by the applet's link beside this binary: jq finds $ORIGIN from it.
                name = argv.remove(1);
                argv[0] = match path.rfind('/') {
                    Some(at) => format!("{}/{name}", &path[..at]),
                    None => name.clone(),
                };
            }
            Some("--list") => {
                println!("{}", all_applets().join("\n"));
                std::process::exit(0);
            }
            Some("--help" | "-h") => {
                println!("{}", usage(own));
                std::process::exit(0);
            }
            _ => {
                eprintln!("{}", usage(own));
                std::process::exit(1);
            }
        }
    }
    let part = part_of(&name).expect("an applet");
    if part.binary != own {
        hand_over(part.binary, argv);
    }
    std::process::exit(run(&name, argv));
}

/// Runs the tool argv[0] names in its part, in this process's place.
fn hand_over(binary: &str, argv: Vec<String>) -> ! {
    use std::os::unix::process::CommandExt;
    // The part beside this binary, else the one on the PATH.
    let program = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join(binary)))
        .filter(|p| p.is_file())
        .map(|p| p.into_os_string())
        .unwrap_or_else(|| binary.into());
    let mut command = std::process::Command::new(&program);
    command.arg0(&argv[0]).args(&argv[1..]);
    let err = command.exec();
    // exec failed: try a child process before giving up.
    match command.status() {
        Ok(status) => {
            use std::os::unix::process::ExitStatusExt;
            std::process::exit(status.code().unwrap_or_else(|| 128 + status.signal().unwrap_or(0)));
        }
        Err(_) => {
            eprintln!("{}: {}: {err}", base_name(&argv[0]), program.to_string_lossy());
            std::process::exit(127);
        }
    }
}

fn base_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}
