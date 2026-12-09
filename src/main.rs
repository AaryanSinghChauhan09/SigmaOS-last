//! last — show listing of last logged in users.

use sigmaos_last::{last_output_named, read_wtmp};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "last [OPTIONS] [USERNAME] [<FILE>]

Show a listing of last logged in users.

Options:
  -f, --file <file>   use <file> instead of /var/log/wtmp
  -n, --limit <n>     show <n> entries
  -w, --full-name     show full user/host names, don't truncate
  -F, --full-times    show full login/logout timestamps
  -h, --help          display this help and exit
      --version       display version and exit
";

fn main() -> ExitCode {
    let mut file: Option<PathBuf> = None;
    let mut limit: Option<usize> = None;
    let mut full_names = false;
    let mut full_times = false;
    let mut user: Option<String> = None;
    let mut args = env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return ExitCode::SUCCESS;
            }
            "--version" => {
                println!("last (sigmaos) 0.1.0");
                return ExitCode::SUCCESS;
            }
            "-w" | "--full-name" | "-F" | "--full-times" => {
                if a == "-w" || a == "--full-name" {
                    full_names = true;
                } else {
                    full_times = true;
                }
            }
            "-f" | "--file" | "-n" | "--limit" => {
                let Some(v) = args.next() else {
                    eprintln!("last: option '{}' requires an argument", a);
                    return ExitCode::from(1);
                };
                if a == "-f" || a == "--file" {
                    file = Some(PathBuf::from(v));
                } else {
                    match v.parse::<usize>() {
                        Ok(n) => limit = Some(n),
                        Err(_) => {
                            eprintln!("last: invalid number of lines: '{}'", v);
                            return ExitCode::from(1);
                        }
                    }
                }
            }
            _ if a.starts_with('-') => {
                eprintln!("last: invalid option -- '{}'", a.trim_start_matches('-'));
                eprintln!("Try 'last --help' for more information.");
                return ExitCode::from(1);
            }
            _ => {
                if user.is_none() {
                    user = Some(a);
                } else if file.is_none() {
                    file = Some(PathBuf::from(a));
                }
            }
        }
    }
    let path = file.unwrap_or_else(|| PathBuf::from("/var/log/wtmp"));
    match read_wtmp(&path) {
        Ok(recs) => {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| "wtmp".into());
            print!(
                "{}",
                last_output_named(&recs, user.as_deref(), limit, full_names, full_times, &name)
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("last: {}: {}", path.display(), e);
            ExitCode::from(1)
        }
    }
}
