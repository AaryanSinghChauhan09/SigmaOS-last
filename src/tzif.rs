//! Minimal TZif (RFC 8536) reader for local-time UTC offsets.
//!
//! Parses `/etc/localtime` (or `$TZ` zoneinfo path) once and answers
//! `offset_for(epoch)` with the gmtoff in effect at that time.

use std::fs;
use std::sync::OnceLock;

struct Tzif {
    /// Transition times (64-bit preferred).
    times: Vec<i64>,
    /// ttinfo index per transition.
    idx: Vec<u8>,
    /// (gmtoff seconds, isdst) per ttinfo.
    types: Vec<(i64, u8)>,
}

fn be32(b: &[u8], o: usize) -> u32 {
    u32::from_be_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn be64(b: &[u8], o: usize) -> i64 {
    i64::from_be_bytes(b[o..o + 8].try_into().unwrap())
}

fn parse_tzif(data: &[u8]) -> Option<Tzif> {
    if data.len() < 44 || &data[0..4] != b"TZif" {
        return None;
    }
    let version = data[4];
    let counts = |o: usize| -> [u32; 6] {
        [
            be32(data, o),
            be32(data, o + 4),
            be32(data, o + 8),
            be32(data, o + 12),
            be32(data, o + 16),
            be32(data, o + 20),
        ]
    };
    // counts order: isutcnt, isstdcnt, leapcnt, timecnt, typecnt, charcnt
    let c1 = counts(20);
    let (timecnt, typecnt) = (c1[3] as usize, c1[4] as usize);
    let leapcnt = c1[2] as usize;
    let stdcnt = c1[1] as usize;
    let isutcnt = c1[0] as usize;
    let charcnt = c1[5] as usize;
    let off = 44usize;

    if version == b'\0' {
        // v1 only
        return parse_block(
            data, off, timecnt, typecnt, leapcnt, stdcnt, isutcnt, charcnt, false,
        );
    }
    // skip v1 block entirely, read second header
    let v1_size = timecnt * (4 + 1) + typecnt * 6 + charcnt + leapcnt * 8 + stdcnt + isutcnt;
    let h2 = 44 + v1_size;
    if data.len() < h2 + 44 || &data[h2..h2 + 4] != b"TZif" {
        return parse_block(
            data, off, timecnt, typecnt, leapcnt, stdcnt, isutcnt, charcnt, false,
        );
    }
    let c2 = counts(h2 + 20);
    let (t2, ty2) = (c2[3] as usize, c2[4] as usize);
    let (l2, s2, u2) = (c2[2] as usize, c2[1] as usize, c2[0] as usize);
    let ch2 = c2[5] as usize;
    parse_block(data, h2 + 44, t2, ty2, l2, s2, u2, ch2, true)
}

fn parse_block(
    data: &[u8],
    mut off: usize,
    timecnt: usize,
    typecnt: usize,
    leapcnt: usize,
    stdcnt: usize,
    isutcnt: usize,
    charcnt: usize,
    wide: bool,
) -> Option<Tzif> {
    let tsz = if wide { 8 } else { 4 };
    let mut times = Vec::with_capacity(timecnt);
    for _ in 0..timecnt {
        let t = if wide {
            be64(data, off)
        } else {
            i64::from(i32::from_be_bytes(data[off..off + 4].try_into().unwrap()))
        };
        times.push(t);
        off += tsz;
    }
    let mut idx = Vec::with_capacity(timecnt);
    idx.extend_from_slice(&data[off..off + timecnt]);
    off += timecnt;
    let mut types = Vec::with_capacity(typecnt);
    for _ in 0..typecnt {
        let gmtoff = i64::from(i32::from_be_bytes(data[off..off + 4].try_into().unwrap()));
        let isdst = data[off + 4];
        types.push((gmtoff, isdst));
        off += 6;
    }
    // skip chars + leap + std + ut
    off += charcnt + leapcnt * (if wide { 12 } else { 8 }) + stdcnt + isutcnt;
    let _ = off;
    Some(Tzif { times, idx, types })
}

fn tzif() -> Option<&'static Tzif> {
    static TZ: OnceLock<Option<Tzif>> = OnceLock::new();
    TZ.get_or_init(|| {
        // $TZ may name a zoneinfo file directly or a POSIX TZ string.
        let path = match std::env::var("TZ") {
            Ok(tz) if !tz.is_empty() && !tz.starts_with(':') => {
                let p = format!("/usr/share/zoneinfo/{}", tz.trim_start_matches('/'));
                if std::path::Path::new(&p).exists() {
                    p
                } else {
                    "/etc/localtime".to_string()
                }
            }
            _ => "/etc/localtime".to_string(),
        };
        fs::read(path).ok().and_then(|d| parse_tzif(&d))
    })
    .as_ref()
}

/// UTC offset in seconds east for the given epoch time.
pub fn offset_for(secs: i64) -> i64 {
    let Some(t) = tzif() else { return 0 };
    if t.types.is_empty() {
        return 0;
    }
    // last transition <= secs
    let pos = t.times.partition_point(|&x| x <= secs);
    let ti = if pos == 0 {
        // before first transition: glibc uses the first ttinfo
        t.idx.first().copied().unwrap_or(0) as usize
    } else {
        t.idx[pos - 1] as usize
    };
    t.types.get(ti).map(|(o, _)| *o).unwrap_or(0)
}
