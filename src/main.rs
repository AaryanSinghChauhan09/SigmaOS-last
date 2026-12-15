//! last — show listing of last logged in users.
//!
//! CLI front-end: glibc `getopt_long`-compatible option parsing
//! (permutation, clustered shorts, unambiguous long-option
//! abbreviations, `--opt=val`), then per-file `process_wtmp_file`.

use sigmaos_last::ffi;
use sigmaos_last::{basename, parse_timestamp, process_wtmp_file, LastCtl, TimeFmt};
use std::env;
use std::ffi::OsString;
use std::io::Write;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::process::ExitCode;

const USAGE: &str = "last [OPTIONS] [<username>...] [<tty>...]

Show a listing of last logged in users.

Options:
  -<number>            how many lines to show
  -a, --hostlast       display hostnames in the last column
  -d, --dns            translate the IP number back into a hostname
  -f, --file <file>    use a specific file instead of /var/log/wtmp
  -F, --fulltimes      print full login and logout times and dates
  -i, --ip             display IP numbers in numbers-and-dots notation
  -n, --limit <number> how many lines to show
  -R, --nohostname     don't display the hostname field
  -s, --since <time>   display the lines since the specified time
  -t, --until <time>   display the lines until the specified time
  -p, --present <time> display who were present at the specified time
  -w, --fullnames      display full user and domain names
  -x, --system         display system shutdown entries and run level changes
      --time-format <format>  show timestamps in the specified <format>:
                              notime|short|full|iso
  -h, --help           display this help and exit
  -V, --version        display version and exit
";

const VERSION: &str = "last from SigmaOS 0.1.0\n";

/// getopt_long long-option table, in declaration order:
/// (name, has_arg, short_char, long_only_val).
const LONGOPTS: &[(&str, bool, u8, i32)] = &[
    ("limit", true, b'n', 0),
    ("help", false, b'h', 0),
    ("file", true, b'f', 0),
    ("nohostname", false, b'R', 0),
    ("version", false, b'V', 0),
    ("hostlast", false, b'a', 0),
    ("since", true, b's', 0),
    ("until", true, b't', 0),
    ("present", true, b'p', 0),
    ("system", false, b'x', 0),
    ("dns", false, b'd', 0),
    ("ip", false, b'i', 0),
    ("fulltimes", false, b'F', 0),
    ("fullnames", false, b'w', 0),
    ("time-format", true, 0, 256),
];

const OPT_TIME_FORMAT: i32 = 256;
const OPTSTRING: &[u8] = b"hVf:n:RxadFit:p:s:0123456789w";

const C_H: i32 = b'h' as i32;
const C_V: i32 = b'V' as i32;
const C_R: i32 = b'R' as i32;
const C_X: i32 = b'x' as i32;
const C_A: i32 = b'a' as i32;
const C_D: i32 = b'd' as i32;
const C_I: i32 = b'i' as i32;
const C_W: i32 = b'w' as i32;
const C_F: i32 = b'F' as i32;
const C_N: i32 = b'n' as i32;
const C_FFILE: i32 = b'f' as i32;
const C_S: i32 = b's' as i32;
const C_T: i32 = b't' as i32;
const C_P: i32 = b'p' as i32;

struct Cli {
    ctl: LastCtl,
    files: Vec<OsString>,
}

struct Parser {
    prog: Vec<u8>,
    short: Vec<u8>,
    ctl: LastCtl,
    files: Vec<OsString>,
    operands: Vec<OsString>,
    seen_f: bool,
    seen_tf: bool,
    no_permute: bool,
    options_done: bool,
}

impl Parser {
    fn new() -> Self {
        let prog = env::args_os()
            .next()
            .map(|a| a.as_bytes().to_vec())
            .unwrap_or_else(|| b"last".to_vec());
        let short = basename(&prog);
        let no_permute = env::var_os("POSIXLY_CORRECT").is_some()
            || env::var_os("_POSIX_OPTION_ORDER").is_some();
        let ctl = LastCtl {
            lastb: short == b"lastb",
            ..Default::default()
        };
        Self {
            prog,
            short,
            ctl,
            files: Vec::new(),
            operands: Vec::new(),
            seen_f: false,
            seen_tf: false,
            no_permute,
            options_done: false,
        }
    }

    /// getopt error: `prog: msg` + try-help, exit 1.
    fn getopt_err(&self, msg: &[u8]) -> ! {
        let mut b = Vec::with_capacity(self.prog.len() + msg.len() + 3);
        b.extend_from_slice(&self.prog);
        b.extend_from_slice(b": ");
        b.extend_from_slice(msg);
        b.push(b'\n');
        let _ = std::io::stderr().write_all(&b);
        eprintln!(
            "Try '{} --help' for more information.",
            String::from_utf8_lossy(&self.short)
        );
        std::process::exit(1);
    }

    /// `errx`-style diagnostic using the short program name.
    fn fatal(&self, msg: &[u8]) -> ! {
        let mut b = Vec::with_capacity(self.short.len() + msg.len() + 2);
        b.extend_from_slice(&self.short);
        b.extend_from_slice(b": ");
        b.extend_from_slice(msg);
        b.push(b'\n');
        let _ = std::io::stderr().write_all(&b);
        std::process::exit(1);
    }

    /// `-F`/`--time-format` mutual exclusion check.
    fn excl(&mut self, is_f: bool, is_tf: bool) {
        if is_f {
            if self.seen_tf {
                self.fatal(b"mutually exclusive arguments: --fulltimes --time-format");
            }
            self.seen_f = true;
        }
        if is_tf {
            if self.seen_f {
                self.fatal(b"mutually exclusive arguments: --fulltimes --time-format");
            }
            self.seen_tf = true;
        }
    }

    /// `str2num_or_err` port for `-n`/`--limit`.
    fn parse_limit(&self, arg: &[u8]) -> i32 {
        let ws = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
        let mut i = 0;
        while i < arg.len() && ws(arg[i]) {
            i += 1;
        }
        let mut neg = false;
        if i < arg.len() && (arg[i] == b'+' || arg[i] == b'-') {
            neg = arg[i] == b'-';
            i += 1;
        }
        let mut v: i128 = 0;
        let mut any = false;
        let mut overflow = false;
        while i < arg.len() && arg[i].is_ascii_digit() {
            v = v * 10 + (arg[i] - b'0') as i128;
            if v > i64::MAX as i128 {
                overflow = true;
            }
            any = true;
            i += 1;
        }
        let val: i128 = if neg { -v } else { v };
        let range_bad = val < i32::MIN as i128 || val > i32::MAX as i128;
        if !(any && i == arg.len() && !overflow) || range_bad {
            let mut m = b"failed to parse number: '".to_vec();
            m.extend_from_slice(arg);
            if overflow || (any && i == arg.len() && range_bad) {
                m.extend_from_slice(b"': Numerical result out of range");
            } else {
                m.push(b'\'');
            }
            self.fatal(&m);
        }
        val as i32
    }

    /// Apply a resolved option code ('n', 'f', ..., or 256).
    fn apply(&mut self, code: i32, optarg: Option<&[u8]>) {
        match code {
            C_H => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            C_V => {
                print!("{VERSION}");
                std::process::exit(0);
            }
            C_R => self.ctl.showhost = false,
            C_X => self.ctl.extended = true,
            C_A => self.ctl.altlist = true,
            C_D => self.ctl.usedns = true,
            C_I => self.ctl.useip = true,
            C_W => {
                self.ctl.name_len = self.ctl.name_len.max(32);
                self.ctl.domain_len = self.ctl.domain_len.max(256);
            }
            C_F => {
                self.excl(true, false);
                self.ctl.time_fmt = TimeFmt::Full;
            }
            C_N => {
                let v = self.parse_limit(optarg.unwrap());
                self.ctl.maxrecs = v as u32;
            }
            C_FFILE => {
                self.files
                    .push(OsString::from_vec(optarg.unwrap().to_vec()));
            }
            C_S | C_T | C_P => {
                let ts = parse_timestamp(optarg.unwrap());
                let Some(usec) = ts else {
                    let mut m = b"invalid time value \"".to_vec();
                    m.extend_from_slice(optarg.unwrap());
                    m.push(b'"');
                    self.fatal(&m);
                };
                let secs = (usec / 1_000_000) as i64;
                match code {
                    C_S => self.ctl.since = secs,
                    C_T => self.ctl.until = secs,
                    _ => self.ctl.present = secs,
                }
            }
            OPT_TIME_FORMAT => {
                self.excl(false, true);
                let name = optarg.unwrap();
                self.ctl.time_fmt = match name {
                    b"notime" => TimeFmt::None,
                    b"short" => TimeFmt::Short,
                    b"full" => TimeFmt::Full,
                    b"iso" => TimeFmt::Iso,
                    _ => {
                        let mut m = b"unknown time format: ".to_vec();
                        m.extend_from_slice(name);
                        self.fatal(&m);
                    }
                };
            }
            d if (d as u8).is_ascii_digit() => {
                self.ctl.maxrecs = self
                    .ctl
                    .maxrecs
                    .wrapping_mul(10)
                    .wrapping_add((d - i32::from(b'0')) as u32);
            }
            _ => unreachable!("unhandled option code"),
        }
    }

    /// Apply a flag option (no argument) by short char.
    fn flag(&mut self, c: u8) {
        match c {
            b'h' => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            b'V' => {
                print!("{VERSION}");
                std::process::exit(0);
            }
            b'R' => self.ctl.showhost = false,
            b'x' => self.ctl.extended = true,
            b'a' => self.ctl.altlist = true,
            b'd' => self.ctl.usedns = true,
            b'i' => self.ctl.useip = true,
            b'F' => {
                self.excl(true, false);
                self.ctl.time_fmt = TimeFmt::Full;
            }
            b'w' => {
                self.ctl.name_len = self.ctl.name_len.max(32);
                self.ctl.domain_len = self.ctl.domain_len.max(256);
            }
            d if d.is_ascii_digit() => {
                self.ctl.maxrecs = self
                    .ctl
                    .maxrecs
                    .wrapping_mul(10)
                    .wrapping_add((d - b'0') as u32);
            }
            _ => unreachable!(),
        }
    }

    /// Resolve `--name[=value]`; exits on error.
    /// Returns (code, optarg_bytes).
    fn long_option(
        &mut self,
        arg: &[u8],
        args: &[OsString],
        i: &mut usize,
    ) -> (i32, Option<Vec<u8>>) {
        let body = &arg[2..];
        let eq = body.iter().position(|&b| b == b'=');
        let (name, attached) = match eq {
            Some(p) => (&body[..p], Some(body[p + 1..].to_vec())),
            None => (body, None),
        };
        // Exact match.
        let mut idx = LONGOPTS
            .iter()
            .position(|(n, _, _, _)| n.as_bytes() == name);
        if idx.is_none() {
            let hits: Vec<usize> = LONGOPTS
                .iter()
                .enumerate()
                .filter(|(_, (n, _, _, _))| n.as_bytes().starts_with(name))
                .map(|(i, _)| i)
                .collect();
            match hits.len() {
                0 => {
                    let mut m = b"unrecognized option '".to_vec();
                    m.extend_from_slice(arg);
                    m.push(b'\'');
                    self.getopt_err(&m);
                }
                1 => idx = Some(hits[0]),
                _ => {
                    let mut m = b"option '--".to_vec();
                    m.extend_from_slice(name);
                    m.extend_from_slice(b"' is ambiguous; possibilities:");
                    for h in hits {
                        m.extend_from_slice(b" '--");
                        m.extend_from_slice(LONGOPTS[h].0.as_bytes());
                        m.push(b'\'');
                    }
                    self.getopt_err(&m);
                }
            }
        }
        let (lname, has_arg, schar, lval) = LONGOPTS[idx.unwrap()];
        let code = if lval != 0 { lval } else { schar as i32 };
        if !has_arg {
            return (code, None);
        }
        match attached {
            Some(v) => (code, Some(v)),
            None => {
                *i += 1;
                match args.get(*i) {
                    Some(v) => (code, Some(v.as_bytes().to_vec())),
                    None => {
                        let mut m = b"option '--".to_vec();
                        m.extend_from_slice(lname.as_bytes());
                        m.extend_from_slice(b"' requires an argument");
                        self.getopt_err(&m);
                    }
                }
            }
        }
    }

    /// Run the getopt_long emulation over `args`.
    fn run(&mut self, args: &[OsString]) {
        let mut i = 0;
        while i < args.len() {
            let arg = args[i].as_bytes();
            if !self.options_done && arg == b"--" {
                self.options_done = true;
                i += 1;
                continue;
            }
            if !self.options_done && self.no_permute && !self.operands.is_empty() {
                self.operands.push(args[i].clone());
                i += 1;
                continue;
            }
            if !self.options_done && arg.len() > 2 && arg.starts_with(b"--") {
                let (code, optarg) = self.long_option(arg, args, &mut i);
                self.apply(code, optarg.as_deref());
            } else if !self.options_done && arg.len() > 1 && arg[0] == b'-' {
                // Short-option cluster.
                let mut j = 1;
                while j < arg.len() {
                    let c = arg[j];
                    let Some(p) = OPTSTRING.iter().position(|&s| s == c) else {
                        let mut m = b"invalid option -- '".to_vec();
                        m.push(c);
                        m.push(b'\'');
                        self.getopt_err(&m);
                    };
                    let takes_arg = OPTSTRING.get(p + 1) == Some(&b':');
                    if takes_arg {
                        let v: Vec<u8> = if j + 1 < arg.len() {
                            arg[j + 1..].to_vec()
                        } else {
                            i += 1;
                            match args.get(i) {
                                Some(v) => v.as_bytes().to_vec(),
                                None => {
                                    let mut m = b"option requires an argument -- '".to_vec();
                                    m.push(c);
                                    m.push(b'\'');
                                    self.getopt_err(&m);
                                }
                            }
                        };
                        self.apply(c as i32, Some(&v));
                        break;
                    } else {
                        self.flag(c);
                    }
                    j += 1;
                }
            } else {
                self.operands.push(args[i].clone());
            }
            i += 1;
        }
    }

    fn finish(self) -> Cli {
        let mut ctl = self.ctl;
        ctl.show = self
            .operands
            .iter()
            .map(|o| o.as_bytes().to_vec())
            .collect();
        Cli {
            ctl,
            files: self.files,
        }
    }
}

fn main() -> ExitCode {
    ffi::init_locale();
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let mut p = Parser::new();
    p.run(&args);
    let cli = p.finish();
    let mut ctl = cli.ctl;

    let files = if cli.files.is_empty() {
        vec![OsString::from(if ctl.lastb {
            "/var/log/btmp"
        } else {
            "/var/log/wtmp"
        })]
    } else {
        cli.files
    };

    let short = basename(
        &env::args_os()
            .next()
            .map(|a| a.as_bytes().to_vec())
            .unwrap_or_else(|| b"last".to_vec()),
    );
    let short_s = String::from_utf8_lossy(&short).into_owned();

    let mut recsdone: u32 = 0;
    let stdout = std::io::stdout();
    let mut so = stdout.lock();
    for f in &files {
        ctl.boot_time = ffi::boot_epoch().unwrap_or(0);
        let path_bytes = f.as_bytes();
        let path = std::path::Path::new(f);
        let data = match sigmaos_last::read_file(path) {
            Ok(d) => d,
            Err(e) => {
                let errno = e.raw_os_error().unwrap_or(0);
                let mut m = b"cannot open ".to_vec();
                m.extend_from_slice(path_bytes);
                m.extend_from_slice(b": ");
                m.extend_from_slice(ffi::strerror(errno).as_bytes());
                let _ = std::io::stderr().write_all(&short);
                let _ = std::io::stderr().write_all(b": ");
                let _ = std::io::stderr().write_all(&m);
                let _ = std::io::stderr().write_all(b"\n");
                let _ = short_s;
                return ExitCode::from(1);
            }
        };
        let ctime = ffi::file_ctime(path).unwrap_or(0);
        let (out, errs) =
            process_wtmp_file(&data, ctime, &mut ctl, &short_s, path_bytes, &mut recsdone);
        let _ = so.write_all(&out);
        for e in errs {
            let _ = std::io::stderr().write_all(e.as_bytes());
            let _ = std::io::stderr().write_all(b"\n");
        }
    }
    let _ = so.flush();
    ExitCode::SUCCESS
}
