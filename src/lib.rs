//! SigmaOS-last — wtmp(5) session listing (sysvinit/util-linux `last`).
//!
//! Reads wtmp-format login records and prints sessions newest-first:
//! user logins with logout/crash/gone status, boot records, and the
//! `wtmp begins` footer.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::io::{self, Read};
use std::path::Path;

mod tzif;

/// Errors raised by this component.
#[derive(Debug, thiserror::Error)]
pub enum ComponentError {
    /// I/O failure.
    #[error("{0}")]
    Io(#[from] io::Error),
    /// Malformed input.
    #[error("{0}")]
    Parse(String),
}

/// Result alias.
pub type ComponentResult<T> = Result<T, ComponentError>;

/// utmp/wtmp record size.
pub const UTMP_RECORD_SIZE: usize = 384;

/// ut_type values we render.
pub const UT_BOOT_TIME: i16 = 2;
/// ut_type USER_PROCESS.
pub const UT_USER_PROCESS: i16 = 7;
/// ut_type DEAD_PROCESS.
pub const UT_DEAD_PROCESS: i16 = 8;

/// One parsed wtmp record.
#[derive(Debug, Clone)]
pub struct WtmpRecord {
    /// `ut_type`.
    pub ut_type: i16,
    /// Process id.
    pub pid: i32,
    /// Terminal line.
    pub line: String,
    /// Login name.
    pub user: String,
    /// Host field (kernel release for boot records).
    pub host: String,
    /// Seconds since epoch.
    pub tv_sec: i32,
    /// Microseconds.
    pub tv_usec: i32,
}

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

impl WtmpRecord {
    /// Parse one 384-byte record.
    pub fn parse(buf: &[u8]) -> ComponentResult<Self> {
        if buf.len() < UTMP_RECORD_SIZE {
            return Err(ComponentError::Parse("short wtmp record".into()));
        }
        let i16at = |o: usize| i16::from_le_bytes([buf[o], buf[o + 1]]);
        let i32at = |o: usize| i32::from_le_bytes([buf[o], buf[o + 1], buf[o + 2], buf[o + 3]]);
        Ok(Self {
            ut_type: i16at(0),
            pid: i32at(4),
            line: cstr(&buf[8..40]),
            user: cstr(&buf[44..76]),
            host: cstr(&buf[76..332]),
            tv_sec: i32at(340),
            tv_usec: i32at(344),
        })
    }
}

/// Read all complete records from a wtmp-format file.
pub fn read_wtmp(path: &Path) -> ComponentResult<Vec<WtmpRecord>> {
    let mut f = fs::File::open(path)?;
    let mut data = Vec::new();
    f.read_to_end(&mut data)?;
    let n = data.len() / UTMP_RECORD_SIZE;
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        out.push(WtmpRecord::parse(
            &data[i * UTMP_RECORD_SIZE..(i + 1) * UTMP_RECORD_SIZE],
        )?);
    }
    Ok(out)
}

/// Days-from-civil → (year, month, day, hh, mm, ss) in UTC.
pub fn civil_from_unix(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    (
        year,
        m,
        d,
        (rem / 3600) as u32,
        ((rem % 3600) / 60) as u32,
        (rem % 60) as u32,
    )
}

const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Local UTC offset (seconds east) for `secs`, via TZif `/etc/localtime`.
pub fn tz_offset(secs: i64) -> i64 {
    tzif::offset_for(secs)
}

/// `Wed Nov 15 06:46` style timestamp (local time).
pub fn fmt_login_time(secs: i64) -> String {
    let lt = secs + tz_offset(secs);
    let (_y, m, d, h, mi, _s) = civil_from_unix(lt);
    let wd = WDAYS[(((lt.div_euclid(86400)) + 4).rem_euclid(7)) as usize];
    format!(
        "{} {} {:2} {:02}:{:02}",
        wd,
        MONTHS[(m - 1) as usize],
        d,
        h,
        mi
    )
}

/// `Wed Nov 15 03:43:20 2023` style timestamp (wtmp begins line, local).
pub fn fmt_full_time(secs: i64) -> String {
    let lt = secs + tz_offset(secs);
    let (y, m, d, h, mi, s) = civil_from_unix(lt);
    let wd = WDAYS[(((lt.div_euclid(86400)) + 4).rem_euclid(7)) as usize];
    format!(
        "{} {} {:2} {:02}:{:02}:{:02} {}",
        wd,
        MONTHS[(m - 1) as usize],
        d,
        h,
        mi,
        s,
        y
    )
}

/// `YYYY-MM-DD HH:MM` for `-F` full-times mode (local time).
pub fn fmt_iso_time(secs: i64) -> String {
    let lt = secs + tz_offset(secs);
    let (y, m, d, h, mi, _s) = civil_from_unix(lt);
    format!("{:04}-{:02}-{:02} {:02}:{:02}", y, m, d, h, mi)
}

/// `HH:MM` logout stamp (local time) — `last` omits the date here.
pub fn fmt_hhmm(secs: i64) -> String {
    let lt = secs + tz_offset(secs);
    let (_y, _m, _d, h, mi, _s) = civil_from_unix(lt);
    format!("{:02}:{:02}", h, mi)
}

/// `(HH:MM)` or `(d+HH:MM)` duration; negative spans render `(-d+HH:MM)`.
pub fn fmt_duration(secs: i64) -> String {
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, m) = (rem.abs() / 3600, (rem.abs() % 3600) / 60);
    if days != 0 {
        format!("({}+{:02}:{:02})", days, h, m)
    } else if secs < 0 {
        format!("(-{:02}:{:02})", h, m)
    } else {
        format!("({:02}:{:02})", h, m)
    }
}

/// Render `last` output lines (without the trailing begins footer).
///
/// `full_names` disables the 8-char truncation (`-w`); `full_times`
/// switches login/logout stamps to ISO (`-F`). `limit` caps entries (`-n`).
pub fn render_last(
    recs: &[WtmpRecord],
    user_filter: Option<&str>,
    limit: Option<usize>,
    full_names: bool,
    full_times: bool,
) -> String {
    // Pair USER_PROCESS ↔ DEAD_PROCESS positionally per terminal line:
    // a DEAD record closes the most recent still-open login on its
    // ut_line (dead pids are often 0, so pid can't be the key).
    let mut open: std::collections::HashMap<&str, Vec<usize>> = std::collections::HashMap::new();
    let mut logout_of: std::collections::HashMap<usize, i64> = std::collections::HashMap::new();
    for (i, r) in recs.iter().enumerate() {
        match r.ut_type {
            UT_USER_PROCESS => open.entry(r.line.as_str()).or_default().push(i),
            UT_DEAD_PROCESS => {
                if let Some(stack) = open.get_mut(r.line.as_str()) {
                    if let Some(ui) = stack.pop() {
                        logout_of.insert(ui, r.tv_sec as i64);
                    }
                }
            }
            _ => {}
        }
    }
    // Terminators: type-1 RUN_LVL records with ut_user == "shutdown"
    // mark clean shutdowns; BOOT_TIME records mark (re)boots. For each
    // index, the next shutdown and next boot later in file order.
    let is_shutdown = |r: &WtmpRecord| r.ut_type == 1 && r.user == "shutdown";
    // For each index: next shutdown index, next boot index, and the
    // nearer of the two terminator events.
    let mut next_shutdown = vec![usize::MAX; recs.len()];
    let mut next_term = vec![usize::MAX; recs.len()];
    let (mut ns, mut nt) = (usize::MAX, usize::MAX);
    for i in (0..recs.len()).rev() {
        next_shutdown[i] = ns;
        next_term[i] = nt;
        let r = &recs[i];
        if is_shutdown(r) {
            ns = i;
            nt = i;
        } else if r.ut_type == UT_BOOT_TIME {
            nt = i;
        }
    }
    let term_secs = |i: usize| recs[i].tv_sec as i64;

    let tw = if full_times { 24 } else { 5 };
    let fmt_t = |secs: i64| {
        if full_times {
            fmt_full_time(secs)
        } else {
            fmt_login_time(secs)
        }
    };
    let fmt_logout = |secs: i64| {
        if full_times {
            fmt_full_time(secs)
        } else {
            fmt_hhmm(secs)
        }
    };

    let mut out = String::new();
    let mut shown = 0usize;
    // Newest first.
    for (i, r) in recs.iter().enumerate().rev() {
        if limit.map_or(false, |l| shown >= l) {
            break;
        }
        let t = r.tv_sec as i64;
        match r.ut_type {
            UT_BOOT_TIME => {
                if user_filter.is_some() {
                    continue;
                }
                // A boot "ends" at the next shutdown marker; the last
                // boot of the current uptime shows "still running".
                let status = if next_shutdown[i] != usize::MAX {
                    let dt = term_secs(next_shutdown[i]);
                    format!(
                        "- {:<tw$} {:>8}",
                        fmt_logout(dt),
                        fmt_duration(dt - t),
                        tw = tw
                    )
                } else {
                    "  still running".to_string()
                };
                out.push_str(&format!(
                    "{} {} {} {} {}\n",
                    pad_field("reboot", 8, false),
                    pad_field("system boot", 12, false),
                    pad_field(&r.host, 16, full_names),
                    fmt_t(t),
                    status
                ));
                shown += 1;
            }
            UT_USER_PROCESS => {
                if let Some(f) = user_filter {
                    if r.user != f {
                        continue;
                    }
                }
                let logout = logout_of.get(&i).copied();
                let status = if let Some(dt) = logout {
                    format!(
                        "- {:<tw$} {:>8}",
                        fmt_logout(dt),
                        fmt_duration(dt - t),
                        tw = tw
                    )
                } else {
                    // First terminator after the login decides the
                    // status: shutdown → down, boot → crash.
                    let ti = next_term[i];
                    if ti == usize::MAX {
                        if full_times {
                            "  gone - no logout".to_string()
                        } else {
                            "   gone - no logout".to_string()
                        }
                    } else {
                        let dt = term_secs(ti);
                        if is_shutdown(&recs[ti]) {
                            format!("- {:<tw$} {:>8}", "down", fmt_duration(dt - t), tw = tw)
                        } else {
                            format!("- {:<tw$} {:>8}", "crash", fmt_duration(dt - t), tw = tw)
                        }
                    }
                };
                out.push_str(&format!(
                    "{} {} {} {} {}\n",
                    pad_field(&r.user, 8, full_names),
                    pad_field(&r.line, 12, false),
                    pad_field(&r.host, 16, full_names),
                    fmt_t(t),
                    status,
                ));
                shown += 1;
            }
            _ => {}
        }
    }
    out
}

/// Pad `s` to column width `w`; `full` pads but never truncates.
fn pad_field(s: &str, w: usize, full: bool) -> String {
    if full {
        return format!("{:<w$}", s, w = w);
    }
    let t: String = s.chars().take(w).collect();
    format!("{:<w$}", t, w = w)
}

/// Full `last` output including blank line and `<name> begins` footer.
/// `file_name` is the basename shown in the footer (e.g. `wtmp`).
pub fn last_output_named(
    recs: &[WtmpRecord],
    user_filter: Option<&str>,
    limit: Option<usize>,
    full_names: bool,
    full_times: bool,
    file_name: &str,
) -> String {
    let mut s = render_last(recs, user_filter, limit, full_names, full_times);
    s.push('\n');
    if let Some(first) = recs.first() {
        s.push_str(&format!(
            "{} begins {}\n",
            file_name,
            fmt_full_time(first.tv_sec as i64)
        ));
    }
    s
}

/// Full `last` output with the default `wtmp` footer name.
pub fn last_output(
    recs: &[WtmpRecord],
    user_filter: Option<&str>,
    limit: Option<usize>,
    full_names: bool,
    full_times: bool,
) -> String {
    last_output_named(recs, user_filter, limit, full_names, full_times, "wtmp")
}
