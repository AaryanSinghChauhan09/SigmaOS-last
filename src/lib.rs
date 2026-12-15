//! SigmaOS-last — wtmp(5) session listing.
//!
//! Faithful port of the util-linux `last(1)` engine: EOF-anchored
//! backwards record scan, ut_type coercion heuristics, the ulist
//! login/logout pairing state machine, phantom-session detection via
//! `/proc/<pid>/loginuid` and `/dev/<line>` ownership, DNS/numeric
//! host rendering, all `--time-format` variants, and the exact
//! column layout / status strings of the reference implementation.

#![warn(missing_docs)]

pub mod ffi;

use std::io;

/// utmp/wtmp record size in bytes.
pub const UTMP_RECORD_SIZE: usize = 384;

/// `SHUTDOWN_TIME` pseudo ut_type (util-linux compat value).
pub const SHUTDOWN_TIME: i16 = 254;

/// `ut_type` constants (glibc utmp.h values).
pub const UT_EMPTY: i16 = 0;
/// `ut_type` RUN_LVL.
pub const UT_RUN_LVL: i16 = 1;
/// `ut_type` BOOT_TIME.
pub const UT_BOOT_TIME: i16 = 2;
/// `ut_type` NEW_TIME.
pub const UT_NEW_TIME: i16 = 3;
/// `ut_type` OLD_TIME.
pub const UT_OLD_TIME: i16 = 4;
/// `ut_type` INIT_PROCESS.
pub const UT_INIT_PROCESS: i16 = 5;
/// `ut_type` LOGIN_PROCESS.
pub const UT_LOGIN_PROCESS: i16 = 6;
/// `ut_type` USER_PROCESS.
pub const UT_USER_PROCESS: i16 = 7;
/// `ut_type` DEAD_PROCESS.
pub const UT_DEAD_PROCESS: i16 = 8;
/// `ut_type` ACCOUNTING.
pub const UT_ACCOUNTING: i16 = 9;

/// Errors raised by this component.
#[derive(Debug, thiserror::Error)]
pub enum ComponentError {
    /// I/O failure.
    #[error("{0}")]
    Io(#[from] io::Error),
}

/// Result alias.
pub type ComponentResult<T> = Result<T, ComponentError>;

/// One parsed wtmp record (384-byte `struct utmpx` layout, LE fields).
#[derive(Debug, Clone)]
pub struct WtmpRecord {
    /// `ut_type`.
    pub ut_type: i16,
    /// `ut_pid`.
    pub pid: i32,
    /// `ut_line[32]` raw bytes.
    pub line: [u8; 32],
    /// `ut_id[4]` raw bytes.
    pub id: [u8; 4],
    /// `ut_user[32]` raw bytes.
    pub user: [u8; 32],
    /// `ut_host[256]` raw bytes.
    pub host: [u8; 256],
    /// `ut_session`.
    pub session: i32,
    /// `ut_tv.tv_sec` (sign-extended).
    pub tv_sec: i64,
    /// `ut_tv.tv_usec`.
    pub tv_usec: i32,
    /// `ut_addr_v6` raw 16 bytes.
    pub addr_v6: [u8; 16],
}

fn le_i16(b: &[u8], o: usize) -> i16 {
    i16::from_le_bytes([b[o], b[o + 1]])
}
fn le_i32(b: &[u8], o: usize) -> i32 {
    i32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

impl WtmpRecord {
    /// Parse one 384-byte record window.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < UTMP_RECORD_SIZE {
            return None;
        }
        let mut line = [0u8; 32];
        line.copy_from_slice(&buf[8..40]);
        let mut id = [0u8; 4];
        id.copy_from_slice(&buf[40..44]);
        let mut user = [0u8; 32];
        user.copy_from_slice(&buf[44..76]);
        let mut host = [0u8; 256];
        host.copy_from_slice(&buf[76..332]);
        let mut addr = [0u8; 16];
        addr.copy_from_slice(&buf[348..364]);
        Some(Self {
            ut_type: le_i16(buf, 0),
            pid: le_i32(buf, 4),
            line,
            id,
            user,
            host,
            session: le_i32(buf, 336),
            tv_sec: le_i32(buf, 340) as i64,
            tv_usec: le_i32(buf, 344),
            addr_v6: addr,
        })
    }
}

/// C-string view of a fixed-size utmp field: bytes up to the first NUL
/// (or the field end when unterminated).
pub fn field_cstr(field: &[u8]) -> &[u8] {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    &field[..end]
}

/// `strncmp(field, s, field_len)` semantics for a NUL-padded utmp
/// field vs an arbitrary byte string.
pub fn strncmp_field(field: &[u8], s: &[u8], n: usize) -> bool {
    for (i, &a) in field.iter().enumerate().take(n) {
        let b = s.get(i).copied().unwrap_or(0);
        if a != b {
            return false;
        }
        if a == 0 {
            return true;
        }
    }
    true
}

/// Records in the EOF-anchored backwards scan order performed by the
/// reference `uread()`: 384-byte windows stepping back from end-of-file.
/// When `len % 384 != 0` the first `len % 384` bytes are never read and
/// record alignment is anchored at EOF.
pub fn tail_records(data: &[u8]) -> Vec<WtmpRecord> {
    if data.len() < UTMP_RECORD_SIZE {
        return Vec::new();
    }
    let n = (data.len() - UTMP_RECORD_SIZE) / UTMP_RECORD_SIZE + 1;
    let rem = data.len() % UTMP_RECORD_SIZE;
    let mut out = Vec::with_capacity(n);
    for k in (0..n).rev() {
        let start = rem + k * UTMP_RECORD_SIZE;
        if let Some(r) = WtmpRecord::parse(&data[start..start + UTMP_RECORD_SIZE]) {
            out.push(r);
        }
    }
    out
}

/// The forward-read "first" record used for the `begins` timestamp.
pub fn first_record(data: &[u8]) -> Option<WtmpRecord> {
    WtmpRecord::parse(data.get(..UTMP_RECORD_SIZE)?)
}

/// Read an entire file into memory.
pub fn read_file(path: &std::path::Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut data = Vec::new();
    // fread semantics: keep whatever was read before an error.
    let mut buf = [0u8; 8192];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => data.extend_from_slice(&buf[..n]),
            Err(_) => break,
        }
    }
    Ok(data)
}

/// `--time-format` selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeFmt {
    /// `notime` — suppress timestamps.
    None,
    /// `short` — ctime login, HH:MM logout.
    Short,
    /// `full` — ctime both ends.
    Full,
    /// `iso` — ISO-8601 both ends.
    Iso,
}

impl TimeFmt {
    /// (in_len, in_kind, out_len, out_kind) per the reference table.
    fn dims(self) -> (usize, TimeKind, usize, TimeKind) {
        match self {
            TimeFmt::None => (0, TimeKind::None, 0, TimeKind::None),
            TimeFmt::Short => (16, TimeKind::Ctime, 7, TimeKind::Hm),
            TimeFmt::Full => (24, TimeKind::Ctime, 26, TimeKind::Ctime),
            TimeFmt::Iso => (25, TimeKind::Iso, 27, TimeKind::Iso),
        }
    }
}

/// Internal timestamp renderers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TimeKind {
    /// Empty string.
    None,
    /// `HH:MM` local.
    Hm,
    /// `ctime`-style `"Wed Nov 15 06:46:20 2023"` local.
    Ctime,
    /// ISO-8601 `"YYYY-MM-DDTHH:MM:SS+ZZ:ZZ"` local.
    Iso,
}

/// `strtime_iso(..., ISO_TIMESTAMP_T)` equivalent.
fn fmt_iso(t: i64) -> Vec<u8> {
    let Some(tm) = ffi::localtime(t) else {
        return Vec::new();
    };
    let year = tm.tm_year as i64 + 1900;
    let tmin = tm.tm_gmtoff / 60;
    let zhour = tmin / 60;
    let zmin = (tmin % 60).abs();
    format!(
        "{:4}-{:02}-{:02}T{:02}:{:02}:{:02}{:+03}:{:02}",
        year,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        zhour,
        zmin
    )
    .into_bytes()
}

/// `time_formatter` port — renders `when` per `kind`.
fn time_formatter(kind: TimeKind, when: i64) -> Vec<u8> {
    match kind {
        TimeKind::None => Vec::new(),
        TimeKind::Hm => match ffi::localtime(when) {
            Some(tm) => format!("{:02}:{:02}", tm.tm_hour, tm.tm_min).into_bytes(),
            None => Vec::new(),
        },
        TimeKind::Ctime => match ffi::ctime(when) {
            Some(s) => {
                // rtrim_whitespace: strip trailing C-locale isspace.
                let b = s.into_bytes();
                let mut e = b.len();
                while e > 0 && matches!(b[e - 1], b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r') {
                    e -= 1;
                }
                b[..e].to_vec()
            }
            None => Vec::new(),
        },
        TimeKind::Iso => fmt_iso(when),
    }
}

/// Runtime control block (mirrors `struct last_control`).
#[derive(Debug, Clone)]
pub struct LastCtl {
    /// `-x/--system`: show shutdown/runlevel entries.
    pub extended: bool,
    /// Show the host column (`-R` clears).
    pub showhost: bool,
    /// `-a/--hostlast`: host column moved to the end.
    pub altlist: bool,
    /// `-d/--dns`: reverse-DNS lookup.
    pub usedns: bool,
    /// `-i/--ip`: numeric address rendering.
    pub useip: bool,
    /// Login-name print width (`-w` raises to 32).
    pub name_len: usize,
    /// Domain print width (`-w` raises to 256).
    pub domain_len: usize,
    /// `-n`/digit limit; 0 = unlimited.
    pub maxrecs: u32,
    /// Operand filters (usernames/ttys).
    pub show: Vec<Vec<u8>>,
    /// `-s/--since` epoch seconds; 0 = unset.
    pub since: i64,
    /// `-t/--until` epoch seconds; 0 = unset.
    pub until: i64,
    /// `-p/--present` epoch seconds; 0 = unset.
    pub present: i64,
    /// Selected time format.
    pub time_fmt: TimeFmt,
    /// `lastb` mode (argv[0] basename).
    pub lastb: bool,
    /// Boot epoch for phantom detection (set per file).
    pub boot_time: i64,
}

impl Default for LastCtl {
    fn default() -> Self {
        Self {
            extended: false,
            showhost: true,
            altlist: false,
            usedns: false,
            useip: false,
            name_len: 8,
            domain_len: 16,
            maxrecs: 0,
            show: Vec::new(),
            since: 0,
            until: 0,
            present: 0,
            time_fmt: TimeFmt::Short,
            lastb: false,
            boot_time: 0,
        }
    }
}

/// Listing kind (`what` argument of `list()`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    Crash,
    Down,
    Normal,
    Now,
    Reboot,
    Phantom,
    Timechange,
}

/// One ulist entry: terminal line + record timestamp.
#[derive(Clone)]
struct UtmpEntry {
    line: [u8; 32],
    tv_sec: i64,
}

/// `trim_trailing_spaces` + newline: strip trailing C-locale isspace,
/// then append `'\n'`.
fn trim_trailing_spaces(buf: &mut Vec<u8>) {
    while matches!(buf.last(), Some(b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')) {
        buf.pop();
    }
    buf.push(b'\n');
}

/// `fputs_careful(s, stdout, '*', false, 0)` — escape non-printable and
/// non-ASCII bytes; printable ASCII plus `\a \t \r` pass through.
fn careful_escape(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 8);
    let mut i = 0;
    while i < input.len() {
        let b = input[i];
        match b {
            b'\n' => {
                out.push(b'\n');
                i += 1;
            }
            0x20..=0x7e | 0x07 | 0x09 | 0x0d => {
                out.push(b);
                i += 1;
            }
            0x00..=0x1f | 0x7f => {
                // Control characters: `*` + (byte ^ 0x40).
                out.push(b'*');
                out.push(b ^ 0x40);
                i += 1;
            }
            _ => {
                // Non-ASCII: try a UTF-8 sequence (mbtowc analogue).
                match utf8_len(&input[i..]) {
                    Some((len, cp)) if is_wprint(cp) => {
                        out.extend_from_slice(&input[i..i + len]);
                        i += len;
                    }
                    _ => {
                        out.extend_from_slice(format!("\\{:03o}", b).as_bytes());
                        i += 1;
                    }
                }
            }
        }
    }
    out
}

/// Length of a valid UTF-8 sequence starting at `s[0]`, plus codepoint.
fn utf8_len(s: &[u8]) -> Option<(usize, u32)> {
    let b0 = *s.first()?;
    let (len, min, mut cp) = match b0 {
        0xc2..=0xdf => (2, 0x80, (b0 & 0x1f) as u32),
        0xe0..=0xef => (3, 0x800, (b0 & 0x0f) as u32),
        0xf0..=0xf4 => (4, 0x10000, (b0 & 0x07) as u32),
        _ => return None,
    };
    if s.len() < len {
        return None;
    }
    for &b in &s[1..len] {
        if b & 0xc0 != 0x80 {
            return None;
        }
        cp = (cp << 6) | (b & 0x3f) as u32;
    }
    if cp < min || (0xd800..=0xdfff).contains(&cp) || cp > 0x10ffff {
        return None;
    }
    Some((len, cp))
}

/// Approximation of `iswprint` for the C.UTF-8 locale: printable means
/// not a control, format, surrogate, private-use, or unassigned scalar.
fn is_wprint(cp: u32) -> bool {
    let Some(c) = char::from_u32(cp) else {
        return false;
    };
    !(c.is_control()
        || matches!(
            c,
            '\u{00ad}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061c}'
                | '\u{06dd}'
                | '\u{070f}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08e2}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{110bd}'
                | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0001}'
                | '\u{e0020}'..='\u{e007f}'
        ))
}

/// `snprintf`-style left-justified field: at most `prec` bytes of `s`,
/// padded with spaces to `width`.
fn push_field(out: &mut Vec<u8>, s: &[u8], width: usize, prec: usize) {
    let take = prec.min(s.len());
    out.extend_from_slice(&s[..take]);
    for _ in take..width {
        out.push(b' ');
    }
}

/// Fixed 32-byte `ut_line` field from a string literal.
fn line_field(s: &[u8]) -> [u8; 32] {
    let mut l = [0u8; 32];
    l[..s.len()].copy_from_slice(s);
    l
}

/// `is_phantom()` port — stale-session detection.
fn is_phantom(ctl: &LastCtl, rec: &WtmpRecord) -> bool {
    if rec.tv_sec < ctl.boot_time {
        return true;
    }
    let user = field_cstr(&rec.user);
    let Some(pw_uid) = ffi::user_uid(user) else {
        return true;
    };
    let proc_path = format!("/proc/{}/loginuid", rec.pid as u32);
    let c_path = std::ffi::CString::new(proc_path).unwrap();
    if ffi::readable(&c_path) {
        return match ffi::read_leading_uint(&c_path) {
            Some(v) => v != pw_uid,
            None => true,
        };
    }
    let utline = field_cstr(&rec.line);
    let dev = format!("/dev/{}", String::from_utf8_lossy(utline));
    let Ok(c_dev) = std::ffi::CString::new(dev) else {
        return true;
    };
    match ffi::file_uid(&c_dev) {
        Some(uid) => uid != pw_uid,
        None => true,
    }
}

/// `list()` port — renders one entry; returns `true` when `maxrecs`
/// was reached and processing should stop.
#[allow(clippy::too_many_arguments)]
fn list(
    ctl: &LastCtl,
    rec: &WtmpRecord,
    utline_raw: &[u8],
    logout_time: i64,
    what: What,
    currentdate: i64,
    out: &mut Vec<u8>,
    recsdone: &mut u32,
) -> bool {
    // uucp/ftp special-casing on the processed ut_line.
    let mut utline: Vec<u8> = utline_raw.to_vec();
    let at = |l: &[u8], i: usize| l.get(i).copied().unwrap_or(0);
    if utline.starts_with(b"ftp") && at(&utline, 3).is_ascii_digit() {
        utline.truncate(3);
    }
    if utline.starts_with(b"uucp") && at(&utline, 4).is_ascii_digit() {
        utline.truncate(4);
    }

    // Show filter: user prefix, exact line, or tty-stripped line.
    if !ctl.show.is_empty() {
        let mut matched = false;
        for walk in &ctl.show {
            if strncmp_field(&rec.user, walk, 32)
                || utline == walk.as_slice()
                || (utline.starts_with(b"tty") && &utline[3..] == walk.as_slice())
            {
                matched = true;
                break;
            }
        }
        if !matched {
            return false;
        }
    }

    let (in_len, in_kind, out_len, out_kind) = ctl.time_fmt.dims();
    let utmp_time = rec.tv_sec;

    // -p/--present filter.
    if ctl.present != 0 {
        if ctl.present < utmp_time {
            return false;
        }
        if 0 < logout_time && logout_time < ctl.present {
            return false;
        }
    }

    let logintime = time_formatter(in_kind, utmp_time);

    // Duration fields (C truncating division, sign of dividend).
    let secs = logout_time - utmp_time;
    let mins = (secs / 60) % 60;
    let hours = (secs / 3600) % 24;
    let days = secs / 86400;

    let mut logouttime = b"- ".to_vec();
    logouttime.extend_from_slice(&time_formatter(out_kind, logout_time));
    let mut length: Vec<u8> = Vec::new();

    if logout_time == currentdate {
        if matches!(ctl.time_fmt, TimeFmt::Full | TimeFmt::Iso) {
            logouttime = b"  still running".to_vec();
        } else {
            logouttime = b"  still".to_vec();
            length = b"running".to_vec();
        }
    } else if days != 0 {
        length = format!("({}+{:02}:{:02})", days, hours.abs(), mins.abs()).into_bytes();
    } else if hours != 0 {
        length = format!(" ({:02}:{:02})", hours, mins.abs()).into_bytes();
    } else if secs >= 0 {
        length = format!(" ({:02}:{:02})", hours, mins).into_bytes();
    } else {
        length = format!(" (-00:{:02})", mins.abs()).into_bytes();
    }

    match what {
        What::Crash => logouttime = b"- crash".to_vec(),
        What::Down => logouttime = b"- down ".to_vec(),
        What::Now => {
            if matches!(ctl.time_fmt, TimeFmt::Full | TimeFmt::Iso) {
                logouttime = b"  still logged in".to_vec();
                length.clear();
            } else {
                logouttime = b"  still".to_vec();
                length = b"logged in".to_vec();
            }
        }
        What::Phantom => {
            if matches!(ctl.time_fmt, TimeFmt::Full | TimeFmt::Iso) {
                logouttime = b"  gone - no logout".to_vec();
                length.clear();
            } else if ctl.time_fmt == TimeFmt::Short {
                logouttime = b"   gone".to_vec();
                length = b"- no logout".to_vec();
            } else {
                logouttime.clear();
                length = b"no logout".to_vec();
            }
        }
        What::Timechange => {
            logouttime.clear();
            length.clear();
        }
        What::Normal | What::Reboot => {}
    }

    // Host column: DNS/numeric lookup or raw ut_host. `mem2strcpy`
    // caps the domain buffer at dstsize-1 = 255 bytes.
    let host_c = &field_cstr(&rec.host)[..field_cstr(&rec.host).len().min(255)];
    let domain_owned;
    let domain: &[u8] = if ctl.usedns || ctl.useip {
        domain_owned = ffi::addr_to_host(&rec.addr_v6, ctl.useip)
            .map(|s| s.into_bytes())
            .unwrap_or_else(|| host_c.to_vec());
        &domain_owned
    } else {
        host_c
    };

    // snprintf into a 512-byte buffer (fields are byte-counted).
    let user = field_cstr(&rec.user);
    let mut final_buf: Vec<u8> = Vec::with_capacity(512);
    if ctl.showhost {
        if !ctl.altlist {
            push_field(&mut final_buf, user, 8, ctl.name_len);
            final_buf.push(b' ');
            push_field(&mut final_buf, &utline, 12, 12);
            final_buf.push(b' ');
            push_field(&mut final_buf, domain, 16, ctl.domain_len);
            final_buf.push(b' ');
            push_field(&mut final_buf, &logintime, in_len, in_len);
            final_buf.push(b' ');
            push_field(&mut final_buf, &logouttime, out_len, out_len);
            final_buf.push(b' ');
            final_buf.extend_from_slice(&length);
            final_buf.push(b'\n');
        } else {
            push_field(&mut final_buf, user, 8, ctl.name_len);
            final_buf.push(b' ');
            push_field(&mut final_buf, &utline, 12, 12);
            final_buf.push(b' ');
            push_field(&mut final_buf, &logintime, in_len, in_len);
            final_buf.push(b' ');
            push_field(&mut final_buf, &logouttime, out_len, out_len);
            final_buf.push(b' ');
            push_field(&mut final_buf, &length, 12, 12);
            final_buf.push(b' ');
            final_buf.extend_from_slice(domain);
            final_buf.push(b'\n');
        }
    } else {
        push_field(&mut final_buf, user, 8, ctl.name_len);
        final_buf.push(b' ');
        push_field(&mut final_buf, &utline, 12, 12);
        final_buf.push(b' ');
        push_field(&mut final_buf, &logintime, in_len, in_len);
        final_buf.push(b' ');
        push_field(&mut final_buf, &logouttime, out_len, out_len);
        final_buf.push(b' ');
        final_buf.extend_from_slice(&length);
        final_buf.push(b'\n');
    }

    // snprintf caps at 511 bytes; an overlong result adds a newline.
    let truncated = final_buf.len() >= 512;
    if truncated {
        final_buf.truncate(511);
    }
    trim_trailing_spaces(&mut final_buf);
    out.extend_from_slice(&careful_escape(&final_buf));
    if truncated {
        out.push(b'\n');
    }

    *recsdone += 1;
    ctl.maxrecs != 0 && *recsdone >= ctl.maxrecs
}

/// `basename(3)` semantics for the footer: strip trailing slashes,
/// then take the part after the last '/'.
pub fn basename(path: &[u8]) -> Vec<u8> {
    let mut end = path.len();
    while end > 1 && path[end - 1] == b'/' {
        end -= 1;
    }
    let trimmed = &path[..end];
    match trimmed.iter().rposition(|&b| b == b'/') {
        Some(i) => {
            let base = &trimmed[i + 1..];
            if base.is_empty() {
                b"/".to_vec()
            } else {
                base.to_vec()
            }
        }
        None => {
            if trimmed.is_empty() {
                b"/".to_vec()
            } else {
                trimmed.to_vec()
            }
        }
    }
}

/// `process_wtmp_file()` port — processes one file's bytes.
///
/// `data` is the raw file content; `ctime` is `st_ctime` used when the
/// file is too short to contain a record. `prog` is the short program
/// name for diagnostics. Returns `(stdout_bytes, stderr_lines)`.
/// `recsdone` is shared across files like the reference's global.
#[allow(clippy::too_many_arguments)]
pub fn process_wtmp_file(
    data: &[u8],
    ctime: i64,
    ctl: &mut LastCtl,
    prog: &str,
    file_display: &[u8],
    recsdone: &mut u32,
) -> (Vec<u8>, Vec<String>) {
    let mut out: Vec<u8> = Vec::new();
    let mut errs: Vec<String> = Vec::new();
    let currentdate = ffi::now();
    let mut lastboot: i64 = 0;
    let mut lastrch: i64 = currentdate;
    let mut lastdown: i64 = currentdate;
    let mut whydown = What::Crash;
    let mut down = false;
    let mut ulist: Vec<UtmpEntry> = Vec::new();
    let mut quit = false;

    // Forward read for the `begins` timestamp.
    let begintime = match first_record(data) {
        Some(r) => r.tv_sec,
        None => ctime,
    };

    for rec in tail_records(data) {
        if quit {
            break;
        }
        if ctl.since != 0 && rec.tv_sec < ctl.since {
            continue;
        }
        if ctl.until != 0 && ctl.until < rec.tv_sec {
            continue;
        }

        if ctl.lastb {
            quit = list(
                ctl,
                &rec,
                field_cstr(&rec.line),
                rec.tv_sec,
                What::Normal,
                currentdate,
                &mut out,
                recsdone,
            );
            continue;
        }

        // ut_type coercion heuristics.
        let line_c = field_cstr(&rec.line);
        let user_c = field_cstr(&rec.user);
        let mut ut_type = rec.ut_type;
        if line_c.first() == Some(&b'~') {
            if strncmp_field(&rec.user, b"shutdown", 8) {
                ut_type = SHUTDOWN_TIME;
            } else if strncmp_field(&rec.user, b"reboot", 6) {
                ut_type = UT_BOOT_TIME;
            } else if strncmp_field(&rec.user, b"runlevel", 8) {
                ut_type = UT_RUN_LVL;
            }
        } else {
            if ut_type != UT_DEAD_PROCESS
                && !user_c.is_empty()
                && !line_c.is_empty()
                && !strncmp_field(&rec.user, b"LOGIN", 5)
            {
                ut_type = UT_USER_PROCESS;
            }
            if user_c.is_empty() {
                ut_type = UT_DEAD_PROCESS;
            }
            if strncmp_field(&rec.user, b"date", 4) {
                if rec.line[0] == b'|' {
                    ut_type = UT_OLD_TIME;
                }
                if rec.line[0] == b'{' {
                    ut_type = UT_NEW_TIME;
                }
            }
        }

        match ut_type {
            SHUTDOWN_TIME => {
                if ctl.extended {
                    let mut r = rec.clone();
                    r.line = line_field(b"system down");
                    quit = list(
                        ctl,
                        &r,
                        b"system down",
                        lastboot,
                        What::Normal,
                        currentdate,
                        &mut out,
                        recsdone,
                    );
                }
                lastrch = rec.tv_sec;
                lastdown = rec.tv_sec;
                down = true;
            }
            UT_OLD_TIME | UT_NEW_TIME => {
                if ctl.extended {
                    let name: &[u8] = if ut_type == UT_NEW_TIME {
                        b"new time"
                    } else {
                        b"old time"
                    };
                    let mut r = rec.clone();
                    r.line = line_field(name);
                    quit = list(
                        ctl,
                        &r,
                        name,
                        lastdown,
                        What::Timechange,
                        currentdate,
                        &mut out,
                        recsdone,
                    );
                }
            }
            UT_BOOT_TIME => {
                let mut r = rec.clone();
                r.line = line_field(b"system boot");
                quit = list(
                    ctl,
                    &r,
                    b"system boot",
                    lastdown,
                    What::Reboot,
                    currentdate,
                    &mut out,
                    recsdone,
                );
                lastboot = rec.tv_sec;
                down = true;
            }
            UT_RUN_LVL => {
                let x = (rec.pid & 255) as u8;
                if ctl.extended {
                    // snprintf("(to lvl %c)", x) — raw byte, may be NUL.
                    let mut name = b"(to lvl ".to_vec();
                    name.push(x);
                    name.push(b')');
                    let mut r = rec.clone();
                    r.line = line_field(&name);
                    quit = list(
                        ctl,
                        &r,
                        &name,
                        lastrch,
                        What::Normal,
                        currentdate,
                        &mut out,
                        recsdone,
                    );
                }
                if x == b'0' || x == b'6' {
                    lastdown = rec.tv_sec;
                    down = true;
                    ut_type = SHUTDOWN_TIME;
                }
                lastrch = rec.tv_sec;
            }
            UT_USER_PROCESS => {
                // Match against ulist entries with the same ut_line.
                let mut c = false;
                let mut i = 0;
                while i < ulist.len() {
                    if strncmp_field(&ulist[i].line, &rec.line, 32) {
                        if !c {
                            quit = list(
                                ctl,
                                &rec,
                                field_cstr(&rec.line),
                                ulist[i].tv_sec,
                                What::Normal,
                                currentdate,
                                &mut out,
                                recsdone,
                            );
                            c = true;
                        }
                        ulist.remove(i);
                    } else {
                        i += 1;
                    }
                }
                if !c {
                    let what = if lastboot == 0 {
                        if is_phantom(ctl, &rec) {
                            What::Phantom
                        } else {
                            What::Now
                        }
                    } else {
                        whydown
                    };
                    quit = list(
                        ctl,
                        &rec,
                        field_cstr(&rec.line),
                        lastboot,
                        what,
                        currentdate,
                        &mut out,
                        recsdone,
                    );
                }
                // fallthrough: push this record too.
                if rec.line[0] != 0 {
                    ulist.push(UtmpEntry {
                        line: rec.line,
                        tv_sec: rec.tv_sec,
                    });
                }
            }
            UT_DEAD_PROCESS => {
                if rec.line[0] != 0 {
                    ulist.push(UtmpEntry {
                        line: rec.line,
                        tv_sec: rec.tv_sec,
                    });
                }
            }
            UT_EMPTY | UT_INIT_PROCESS | UT_LOGIN_PROCESS | UT_ACCOUNTING => {}
            _ => {
                errs.push(format!("{}: unrecognized ut_type: {}", prog, ut_type));
            }
        }

        if down {
            lastboot = rec.tv_sec;
            whydown = if ut_type == SHUTDOWN_TIME {
                What::Down
            } else {
                What::Crash
            };
            ulist.clear();
            down = false;
        }
    }

    if ctl.time_fmt != TimeFmt::None {
        let (_, in_kind, _, _) = ctl.time_fmt.dims();
        let timestr = time_formatter(in_kind, begintime);
        out.push(b'\n');
        out.extend_from_slice(basename(file_display).as_slice());
        out.extend_from_slice(b" begins ");
        out.extend_from_slice(&timestr);
        out.push(b'\n');
    }

    (out, errs)
}

/// `parse_sec()` port — util-linux relative-time suffix parser.
/// Returns microseconds, or `None` on parse failure.
fn parse_sec(t: &[u8]) -> Option<u64> {
    const TABLE: &[(&[u8], u64)] = &[
        (b"seconds", 1_000_000),
        (b"second", 1_000_000),
        (b"sec", 1_000_000),
        (b"s", 1_000_000),
        (b"minutes", 60_000_000),
        (b"minute", 60_000_000),
        (b"min", 60_000_000),
        (b"months", 2_629_800_000_000),
        (b"month", 2_629_800_000_000),
        (b"msec", 1_000),
        (b"ms", 1_000),
        (b"m", 60_000_000),
        (b"hours", 3_600_000_000),
        (b"hour", 3_600_000_000),
        (b"hr", 3_600_000_000),
        (b"h", 3_600_000_000),
        (b"days", 86_400_000_000),
        (b"day", 86_400_000_000),
        (b"d", 86_400_000_000),
        (b"weeks", 604_800_000_000),
        (b"week", 604_800_000_000),
        (b"w", 604_800_000_000),
        (b"years", 31_557_600_000_000),
        (b"year", 31_557_600_000_000),
        (b"y", 31_557_600_000_000),
        (b"usec", 1),
        (b"us", 1),
        (b"", 1_000_000),
    ];
    let ws = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\r');
    let mut p = 0usize;
    let mut r: u64 = 0;
    let mut something = false;
    loop {
        while p < t.len() && ws(t[p]) {
            p += 1;
        }
        if p >= t.len() {
            if !something {
                return None;
            }
            break;
        }
        // strtoll base 10: optional sign, digits, ERANGE on overflow.
        let mut neg = false;
        if p < t.len() && (t[p] == b'+' || t[p] == b'-') {
            neg = t[p] == b'-';
            p += 1;
        }
        let mut l: i128 = 0;
        let mut any = false;
        while p < t.len() && t[p].is_ascii_digit() {
            l = l * 10 + (t[p] - b'0') as i128;
            if l > i64::MAX as i128 {
                return None; // ERANGE
            }
            any = true;
            p += 1;
        }
        if !any || (neg && l != 0) {
            return None; // EINVAL / -ERANGE
        }
        let mut z: u128 = 0;
        let mut nfrac = 0usize;
        if p < t.len() && t[p] == b'.' {
            p += 1;
            let bstart = p;
            while p < t.len() && t[p].is_ascii_digit() {
                z = z * 10 + (t[p] - b'0') as u128;
                if z > i64::MAX as u128 {
                    return None; // ERANGE
                }
                p += 1;
            }
            if p == bstart {
                return None;
            }
            nfrac = p - bstart;
        }
        while p < t.len() && ws(t[p]) {
            p += 1;
        }
        // First suffix in table order that prefixes the remainder.
        let mut matched = false;
        for (suf, usec) in TABLE {
            if t[p..].starts_with(suf) {
                let k = (z as u64).wrapping_mul(*usec);
                let mut k = k;
                for _ in 0..nfrac {
                    k /= 10;
                }
                r = r
                    .wrapping_add((l as u64).wrapping_mul(*usec))
                    .wrapping_add(k);
                p += suf.len();
                something = true;
                matched = true;
                break;
            }
        }
        if !matched {
            return None;
        }
    }
    Some(r)
}

/// `parse_subseconds()` port — `.ffffff`/`,ffffff` fraction (1-6 digits).
fn parse_subseconds(t: &[u8]) -> Option<u64> {
    if t.first() != Some(&b'.') && t.first() != Some(&b',') {
        return None;
    }
    let mut ret: u64 = 0;
    let mut factor: u64 = 100_000;
    let mut i = 1usize;
    while i < t.len() {
        let b = t[i];
        if !b.is_ascii_digit() || factor < 1 {
            return None;
        }
        ret += (b - b'0') as u64 * factor;
        factor /= 10;
        i += 1;
    }
    Some(ret)
}

const DAY_NAMES: &[(&[u8], i32)] = &[
    (b"Sunday", 0),
    (b"Sun", 0),
    (b"Monday", 1),
    (b"Mon", 1),
    (b"Tuesday", 2),
    (b"Tue", 2),
    (b"Wednesday", 3),
    (b"Wed", 3),
    (b"Thursday", 4),
    (b"Thu", 4),
    (b"Friday", 5),
    (b"Fri", 5),
    (b"Saturday", 6),
    (b"Sat", 6),
];

const STRPTIME_FORMATS: &[&str] = &[
    "%y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%dT%H:%M:%S",
    "%y-%m-%d %H:%M",
    "%Y-%m-%d %H:%M",
    "%y-%m-%d",
    "%Y-%m-%d",
    "%H:%M:%S",
    "%H:%M",
    "%Y%m%d%H%M%S",
];

fn eq_icase(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// `parse_timestamp_reference()` port — returns microseconds since
/// epoch, or `None` on invalid input.
pub fn parse_timestamp(input: &[u8]) -> Option<u64> {
    let x = ffi::now();
    let mut tm = ffi::localtime(x)?;
    tm.tm_isdst = -1;
    let copy = tm;

    let mut plus: u64 = 0;
    let mut minus: u64 = 0;
    let mut ret_frac: u64 = 0;
    let mut finish = false;
    let mut t: &[u8] = input;
    let mut weekday: i32 = -1;

    if t == b"now" {
        finish = true;
    } else if t == b"today" {
        tm.tm_sec = 0;
        tm.tm_min = 0;
        tm.tm_hour = 0;
        finish = true;
    } else if t == b"yesterday" {
        tm.tm_mday -= 1;
        tm.tm_sec = 0;
        tm.tm_min = 0;
        tm.tm_hour = 0;
        finish = true;
    } else if t == b"tomorrow" {
        tm.tm_mday += 1;
        tm.tm_sec = 0;
        tm.tm_min = 0;
        tm.tm_hour = 0;
        finish = true;
    } else if t.first() == Some(&b'+') {
        plus = parse_sec(&t[1..])?;
        finish = true;
    } else if t.first() == Some(&b'-') {
        minus = parse_sec(&t[1..])?;
        finish = true;
    } else if t.first() == Some(&b'@') {
        // strptime(t+1, "%s", &tm)
        match ffi::strptime(&t[1..], "%s", &mut tm) {
            Some(consumed) if consumed == t.len() - 1 => {
                finish = true;
            }
            Some(consumed) => {
                let rest = &t[1 + consumed..];
                ret_frac = parse_subseconds(rest)?;
                finish = true;
            }
            None => return None,
        }
    } else if t.len() > 4 && eq_icase(&t[t.len() - 4..], b" ago") {
        minus = parse_sec(&t[..t.len() - 4])?;
        finish = true;
    }

    if !finish {
        // Optional leading weekday name.
        for (name, nr) in DAY_NAMES {
            if t.len() > name.len() && eq_icase(&t[..name.len()], name) && t[name.len()] == b' ' {
                weekday = *nr;
                t = &t[name.len() + 1..];
                break;
            }
        }

        let mut matched = false;
        for (idx, fmt) in STRPTIME_FORMATS.iter().enumerate() {
            tm = copy;
            let Some(consumed) = ffi::strptime(t, fmt, &mut tm) else {
                continue;
            };
            let rest = &t[consumed..];
            if rest.is_empty() {
                post_format(&mut tm, idx);
                matched = true;
                break;
            }
            if SUBSEC_FORMATS[idx] {
                if let Some(v) = parse_subseconds(rest) {
                    ret_frac = v;
                    post_format(&mut tm, idx);
                    matched = true;
                    break;
                }
            }
        }
        if !matched {
            return None;
        }
    }

    let xs = ffi::mktime(&mut tm);
    if xs == -1 {
        return None;
    }
    if weekday >= 0 && tm.tm_wday != weekday {
        return None;
    }

    let mut ret = (xs as u64).wrapping_mul(1_000_000).wrapping_add(ret_frac);
    ret = ret.wrapping_add(plus);
    ret = ret.saturating_sub(minus);
    Some(ret)
}

/// strptime formats that accept a trailing `.usec`/`,usec` fraction.
const SUBSEC_FORMATS: &[bool] = &[
    true, true, true, false, false, false, false, true, false, true,
];

/// Field fixups applied after a successful strptime format match.
fn post_format(tm: &mut ffi::Tm, idx: usize) {
    match idx {
        // "%y-%m-%d %H:%M" / "%Y-%m-%d %H:%M" → seconds = 0.
        3 | 4 => tm.tm_sec = 0,
        // "%y-%m-%d" / "%Y-%m-%d" → time = 00:00:00.
        5 | 6 => {
            tm.tm_sec = 0;
            tm.tm_min = 0;
            tm.tm_hour = 0;
        }
        // "%H:%M" → seconds = 0.
        8 => tm.tm_sec = 0,
        _ => {}
    }
}
