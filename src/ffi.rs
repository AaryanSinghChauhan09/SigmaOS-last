//! Isolated libc FFI bindings.
//!
//! `last(1)` semantics depend on libc facilities that have no safe std
//! equivalent: `localtime_r`/`mktime`/`strptime` (TZ-aware civil time),
//! `ctime_r`, `getnameinfo` (reverse-DNS/numeric host rendering),
//! `getpwnam`/`stat`/`access` (phantom-session detection),
//! `clock_gettime(CLOCK_BOOTTIME)` (boot epoch) and `strerror`.
//! All unsafe code is confined to this module; every entry point is a
//! safe wrapper. Same justification as the sibling OS-interface
//! components (nproc, time, eject).

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_long};

/// libc `tm` (glibc layout, x86_64/aarch64 Linux).
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Tm {
    /// Seconds [0,60].
    pub tm_sec: c_int,
    /// Minutes [0,59].
    pub tm_min: c_int,
    /// Hours [0,23].
    pub tm_hour: c_int,
    /// Day of month [1,31].
    pub tm_mday: c_int,
    /// Month [0,11].
    pub tm_mon: c_int,
    /// Year - 1900.
    pub tm_year: c_int,
    /// Day of week [0,6].
    pub tm_wday: c_int,
    /// Day of year [0,365].
    pub tm_yday: c_int,
    /// Is DST.
    pub tm_isdst: c_int,
    /// GMT offset in seconds (glibc extension).
    pub tm_gmtoff: c_long,
    /// Timezone abbreviation (glibc extension).
    pub tm_zone: *const c_char,
}

/// libc `timeval`.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Timeval {
    /// Seconds.
    pub tv_sec: i64,
    /// Microseconds.
    pub tv_usec: i64,
}

/// libc `timespec`.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Timespec {
    /// Seconds.
    pub tv_sec: i64,
    /// Nanoseconds.
    pub tv_nsec: i64,
}

/// libc `sockaddr_in`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockaddrIn {
    /// Address family (AF_INET).
    pub sin_family: u16,
    /// Port (network order).
    pub sin_port: u16,
    /// Address (network order).
    pub sin_addr: u32,
    /// Padding.
    pub sin_zero: [u8; 8],
}

/// libc `sockaddr_in6`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SockaddrIn6 {
    /// Address family (AF_INET6).
    pub sin6_family: u16,
    /// Port (network order).
    pub sin6_port: u16,
    /// Flow info.
    pub sin6_flowinfo: u32,
    /// Address bytes.
    pub sin6_addr: [u8; 16],
    /// Scope id.
    pub sin6_scope_id: u32,
}

mod c {
    use super::*;
    extern "C" {
        pub fn setlocale(category: c_int, locale: *const c_char) -> *mut c_char;
        pub fn time(t: *mut i64) -> i64;
        pub fn localtime_r(t: *const i64, result: *mut Tm) -> *mut Tm;
        pub fn gmtime_r(t: *const i64, result: *mut Tm) -> *mut Tm;
        pub fn mktime(tm: *mut Tm) -> i64;
        pub fn ctime_r(t: *const i64, buf: *mut c_char) -> *mut c_char;
        pub fn strptime(s: *const c_char, format: *const c_char, tm: *mut Tm) -> *mut c_char;
        pub fn clock_gettime(clk: c_int, tp: *mut Timespec) -> c_int;
        pub fn getnameinfo(
            sa: *const libc::sockaddr,
            salen: u32,
            host: *mut c_char,
            hostlen: usize,
            serv: *mut c_char,
            servlen: u32,
            flags: c_int,
        ) -> c_int;
        pub fn getpwnam(name: *const c_char) -> *mut libc::passwd;
        pub fn stat(path: *const c_char, buf: *mut libc::stat) -> c_int;
        pub fn access(path: *const c_char, mode: c_int) -> c_int;
        pub fn strerror(errnum: c_int) -> *mut c_char;
    }
}

const LC_ALL: c_int = 6;
const AF_INET: u16 = libc::AF_INET as u16;
const AF_INET6: u16 = libc::AF_INET6 as u16;
const NI_NUMERICHOST: c_int = 1;
const R_OK: c_int = 4;
const CLOCK_BOOTTIME: c_int = 7;

/// Apply the process locale (equivalent to `setlocale(LC_ALL, "")`).
pub fn init_locale() {
    // SAFETY: setlocale with a static empty C string; return value unused.
    unsafe {
        let _ = c::setlocale(LC_ALL, b"\0".as_ptr() as *const c_char);
    }
}

/// `time(NULL)`.
pub fn now() -> i64 {
    // SAFETY: null out-pointer is permitted.
    unsafe { c::time(std::ptr::null_mut()) }
}

/// `localtime_r` — local broken-down time, or `None` when out of range.
pub fn localtime(t: i64) -> Option<Tm> {
    let mut tm = Tm::default();
    // SAFETY: valid pointers; tm is plain-old-data.
    let rc = unsafe { c::localtime_r(&t, &mut tm) };
    if rc.is_null() {
        None
    } else {
        Some(tm)
    }
}

/// `gmtime_r`.
pub fn gmtime(t: i64) -> Option<Tm> {
    let mut tm = Tm::default();
    // SAFETY: valid pointers.
    let rc = unsafe { c::gmtime_r(&t, &mut tm) };
    if rc.is_null() {
        None
    } else {
        Some(tm)
    }
}

/// `mktime` — local time_t for a broken-down `tm` (normalizes fields).
pub fn mktime(tm: &mut Tm) -> i64 {
    // SAFETY: valid mutable pointer.
    unsafe { c::mktime(tm) }
}

/// `ctime_r` — `"Wed Nov 15 06:46:20 2023\n"` style string.
pub fn ctime(t: i64) -> Option<String> {
    let mut buf = [0u8; 64];
    // SAFETY: buf is writable and large enough for ctime output.
    let rc = unsafe { c::ctime_r(&t, buf.as_mut_ptr() as *mut c_char) };
    if rc.is_null() {
        return None;
    }
    let s = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) };
    Some(s.to_string_lossy().into_owned())
}

/// `strptime` — returns the number of input bytes consumed, or `None`.
///
/// `input` must not contain interior NUL bytes (argv strings never do).
pub fn strptime(input: &[u8], format: &str, tm: &mut Tm) -> Option<usize> {
    let c_in = CString::new(input).ok()?;
    let c_fmt = CString::new(format).ok()?;
    // SAFETY: valid NUL-terminated strings and tm pointer.
    let end = unsafe { c::strptime(c_in.as_ptr(), c_fmt.as_ptr(), tm) };
    if end.is_null() {
        return None;
    }
    let consumed = unsafe { end.offset_from(c_in.as_ptr()) } as usize;
    Some(consumed)
}

/// Boot epoch via `gettimeofday - CLOCK_BOOTTIME` (mirrors
/// `get_boot_time()` in the reference).
pub fn boot_epoch() -> Option<i64> {
    let mut ts = Timespec::default();
    // SAFETY: valid pointers.
    if unsafe { c::clock_gettime(CLOCK_BOOTTIME, &mut ts) } != 0 {
        return None;
    }
    Some(now() - ts.tv_sec)
}

/// `getnameinfo` on a 128-bit address value.
///
/// `addr` is the raw 16-byte `ut_addr_v6` field. Mirrors `dns_lookup()`:
/// IPv4-mapped or trailing-zero forms resolve as IPv4, otherwise IPv6.
/// `numeric` selects `NI_NUMERICHOST` (`-i`) vs reverse DNS (`-d`).
/// Returns the rendered host string, or `None` on lookup failure.
pub fn addr_to_host(addr: &[u8; 16], numeric: bool) -> Option<String> {
    debug_assert_eq!(addr.len(), 16);
    // The reference interprets ut_addr_v6 as four little-endian i32s and
    // compares against htonl(0xffff); in byte terms this is:
    //   mapped  := bytes[0..8]==0 && bytes[8..10]==0 && bytes[10..12]==0xff
    //   ipv4    := bytes[4..16]==0  (addr in bytes[0..4])
    let all_zero_tail = addr[4..].iter().all(|&b| b == 0);
    let mapped = addr[..10].iter().all(|&b| b == 0) && addr[10] == 0xff && addr[11] == 0xff;

    let mut host = [0u8; 256];
    let flags = if numeric { NI_NUMERICHOST } else { 0 };
    // SAFETY: each branch builds a valid sockaddr for its family.
    {
        if mapped || all_zero_tail {
            let mut sin = SockaddrIn {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: 0,
                sin_zero: [0; 8],
            };
            // s_addr keeps the utmp field's byte order verbatim, matching
            // the reference's `sin_addr.s_addr = a[i]` assignment.
            sin.sin_addr = if mapped {
                u32::from_ne_bytes([addr[12], addr[13], addr[14], addr[15]])
            } else {
                u32::from_ne_bytes([addr[0], addr[1], addr[2], addr[3]])
            };
            // SAFETY: sin is a valid sockaddr_in; family is first member.
            let rc = unsafe {
                c::getnameinfo(
                    &sin as *const SockaddrIn as *const libc::sockaddr,
                    std::mem::size_of::<SockaddrIn>() as u32,
                    host.as_mut_ptr() as *mut c_char,
                    host.len(),
                    std::ptr::null_mut(),
                    0,
                    flags,
                )
            };
            if rc != 0 {
                return None;
            }
        } else {
            let sin6 = SockaddrIn6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: *addr,
                sin6_scope_id: 0,
            };
            // SAFETY: sin6 is a valid sockaddr_in6.
            let rc = unsafe {
                c::getnameinfo(
                    &sin6 as *const SockaddrIn6 as *const libc::sockaddr,
                    std::mem::size_of::<SockaddrIn6>() as u32,
                    host.as_mut_ptr() as *mut c_char,
                    host.len(),
                    std::ptr::null_mut(),
                    0,
                    flags,
                )
            };
            if rc != 0 {
                return None;
            }
        }
    }
    let end = host.iter().position(|&b| b == 0).unwrap_or(host.len());
    Some(String::from_utf8_lossy(&host[..end]).into_owned())
}

/// `getpwnam` — returns the passwd entry's uid, or `None`.
pub fn user_uid(name: &[u8]) -> Option<u32> {
    let c_name = CString::new(name).ok()?;
    // SAFETY: valid C string; returned pointer is borrowed statically.
    let pw = unsafe { c::getpwnam(c_name.as_ptr()) };
    if pw.is_null() {
        return None;
    }
    // SAFETY: non-null passwd pointer from getpwnam.
    Some(unsafe { (*pw).pw_uid })
}

/// `access(path, R_OK)`.
pub fn readable(path: &CStr) -> bool {
    // SAFETY: valid C string.
    unsafe { c::access(path.as_ptr(), R_OK) == 0 }
}

/// `stat(path)` — returns `st_uid`, or `None` on failure.
pub fn file_uid(path: &CStr) -> Option<u32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: valid pointers.
    if unsafe { c::stat(path.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some(st.st_uid)
}

/// Read a small text file (e.g. `/proc/<pid>/loginuid`) and parse the
/// leading unsigned integer like `fscanf(f, "%u", &v)`.
pub fn read_leading_uint(path: &CStr) -> Option<u32> {
    let c_path = path.to_bytes_with_nul();
    let f = unsafe {
        libc::fopen(
            c_path.as_ptr() as *const c_char,
            b"r\0".as_ptr() as *const c_char,
        )
    };
    if f.is_null() {
        return None;
    }
    let mut buf = [0u8; 256];
    // SAFETY: valid FILE* and buffer.
    let n = unsafe { libc::fgets(buf.as_mut_ptr() as *mut c_char, buf.len() as i32, f) };
    // SAFETY: valid FILE*.
    unsafe { libc::fclose(f) };
    if n.is_null() {
        return None;
    }
    let bytes = &buf;
    // fscanf %u: skip isspace, then decimal digits.
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return None;
    }
    // strtoul-style accumulation into unsigned int (wraps mod 2^32).
    let mut v: u64 = 0;
    for &b in &bytes[start..i] {
        v = v.wrapping_mul(10).wrapping_add((b - b'0') as u64);
    }
    Some(v as u32)
}

/// `strerror(errno)` text without the "(os error N)" suffix.
pub fn strerror(errno: i32) -> String {
    // SAFETY: strerror returns a static buffer.
    let p = unsafe { c::strerror(errno) };
    if p.is_null() {
        return "Unknown error".to_string();
    }
    // SAFETY: non-null C string.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// `fopen` failure diagnostic: `strerror(errno)` for the last error.
pub fn last_errno() -> i32 {
    // SAFETY: __errno_location is always available on glibc/Linux.
    unsafe { *libc::__errno_location() }
}

/// File status change time (`st_ctime`) in seconds, or `None`.
pub fn file_ctime(path: &std::path::Path) -> Option<i64> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| m.ctime())
}
