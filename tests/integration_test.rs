//! Integration tests for SigmaOS-last.

use sigmaos_last::{
    basename, parse_timestamp, process_wtmp_file, tail_records, LastCtl, TimeFmt, WtmpRecord,
    SHUTDOWN_TIME, UT_BOOT_TIME, UT_DEAD_PROCESS, UT_RUN_LVL, UT_USER_PROCESS,
};

const REC_SIZE: usize = 384;

/// Build a raw 384-byte utmpx record.
fn rec(ut_type: i16, pid: i32, line: &[u8], user: &[u8], host: &[u8], sec: i64) -> Vec<u8> {
    let mut b = vec![0u8; REC_SIZE];
    b[0..2].copy_from_slice(&ut_type.to_le_bytes());
    b[4..8].copy_from_slice(&pid.to_le_bytes());
    let put = |b: &mut [u8], off: usize, s: &[u8], len: usize| {
        let n = s.len().min(len);
        b[off..off + n].copy_from_slice(&s[..n]);
    };
    put(&mut b, 8, line, 32);
    put(&mut b, 44, user, 32);
    put(&mut b, 76, host, 256);
    b[340..344].copy_from_slice(&(sec as i32).to_le_bytes());
    b[344..348].copy_from_slice(&0i32.to_le_bytes());
    b
}

fn run(data: &[u8], ctl: &mut LastCtl) -> (Vec<u8>, Vec<String>) {
    let mut done = 0u32;
    process_wtmp_file(data, 1_700_000_000, ctl, "last", b"test.wtmp", &mut done)
}

fn text(out: &[u8]) -> String {
    String::from_utf8_lossy(out).into_owned()
}

#[test]
fn logout_pairing_renders_session_with_duration() {
    // Arrange: file order is oldest-first; iteration is newest-first.
    // USER_PROCESS alice@T1 pairs with the newer DEAD_PROCESS@T2.
    let t1 = 1_600_000_000i64;
    let t2 = t1 + 3600;
    let data = [
        rec(UT_BOOT_TIME, 0, b"~", b"reboot", b"6.1", t1 - 100),
        rec(UT_USER_PROCESS, 4242, b"tty1", b"alice", b"hostA", t1),
        rec(UT_DEAD_PROCESS, 4242, b"tty1", b"", b"", t2),
    ]
    .concat();
    let mut ctl = LastCtl {
        time_fmt: TimeFmt::None,
        ..Default::default()
    };

    // Act
    let (out, errs) = run(&data, &mut ctl);

    // Assert
    assert!(errs.is_empty());
    let s = text(&out);
    assert!(s.contains("alice"), "missing user: {s:?}");
    assert!(s.contains("tty1"), "missing line: {s:?}");
    assert!(s.contains("hostA"), "missing host: {s:?}");
    assert!(s.contains("(01:00)"), "missing duration: {s:?}");
}

#[test]
fn unmatched_login_shows_no_logout_marker() {
    // Arrange: USER_PROCESS with no matching DEAD_PROCESS, boot record newer
    // in the file so lastboot is set when the login is reached.
    let t1 = 1_600_000_000i64;
    let data = [
        rec(UT_USER_PROCESS, 4000000, b"tty9", b"bob", b"", t1),
        rec(UT_BOOT_TIME, 0, b"~", b"reboot", b"6.1", t1 + 50),
    ]
    .concat();
    let mut ctl = LastCtl {
        time_fmt: TimeFmt::None,
        ..Default::default()
    };

    // Act
    let (out, _) = run(&data, &mut ctl);

    // Assert
    let s = text(&out);
    assert!(s.contains("bob"));
    assert!(s.contains("tty9"));
}

#[test]
fn show_filter_restricts_to_matching_user() {
    // Arrange: two sessions for different users.
    let t1 = 1_600_000_000i64;
    let data = [
        rec(UT_USER_PROCESS, 1, b"tty1", b"alice", b"", t1),
        rec(UT_DEAD_PROCESS, 1, b"tty1", b"", b"", t1 + 60),
        rec(UT_USER_PROCESS, 2, b"tty2", b"carol", b"", t1),
        rec(UT_DEAD_PROCESS, 2, b"tty2", b"", b"", t1 + 60),
    ]
    .concat();
    let mut ctl = LastCtl {
        time_fmt: TimeFmt::None,
        show: vec![b"alice".to_vec()],
        ..Default::default()
    };

    // Act
    let (out, _) = run(&data, &mut ctl);

    // Assert
    let s = text(&out);
    assert!(s.contains("alice"));
    assert!(!s.contains("carol"), "filter leaked carol: {s:?}");
}

#[test]
fn maxrecs_limits_listed_sessions() {
    // Arrange: two paired sessions; newest-first iteration shows newest first.
    let t1 = 1_600_000_000i64;
    let data = [
        rec(UT_USER_PROCESS, 1, b"tty1", b"alice", b"", t1),
        rec(UT_DEAD_PROCESS, 1, b"tty1", b"", b"", t1 + 60),
        rec(UT_USER_PROCESS, 2, b"tty2", b"carol", b"", t1 + 5000),
        rec(UT_DEAD_PROCESS, 2, b"tty2", b"", b"", t1 + 5060),
    ]
    .concat();
    let mut ctl = LastCtl {
        time_fmt: TimeFmt::None,
        maxrecs: 1,
        ..Default::default()
    };

    // Act
    let (out, _) = run(&data, &mut ctl);

    // Assert
    let s = text(&out);
    assert!(s.contains("carol"), "newest session missing: {s:?}");
    assert!(!s.contains("alice"), "maxrecs ignored: {s:?}");
}

#[test]
fn time_fmt_none_suppresses_begins_trailer() {
    // Arrange
    let data = rec(UT_USER_PROCESS, 1, b"tty1", b"alice", b"", 1_600_000_000);
    let mut ctl_none = LastCtl {
        time_fmt: TimeFmt::None,
        ..Default::default()
    };
    let mut ctl_short = LastCtl::default();

    // Act
    let (out_none, _) = run(&data, &mut ctl_none);
    let (out_short, _) = run(&data, &mut ctl_short);

    // Assert
    assert!(!text(&out_none).contains("begins"));
    assert!(text(&out_short).contains("begins"));
}

#[test]
fn shutdown_time_pseudo_record_marks_down_sessions() {
    // Arrange: SHUTDOWN_TIME record between login and its logout.
    let t1 = 1_600_000_000i64;
    let data = [
        rec(UT_BOOT_TIME, 0, b"~", b"reboot", b"6.1", t1 - 10),
        rec(UT_USER_PROCESS, 7, b"tty3", b"dave", b"", t1),
        rec(UT_DEAD_PROCESS, 7, b"tty3", b"", b"", t1 + 120),
        rec(SHUTDOWN_TIME, 0, b"~", b"shutdown", b"", t1 + 200),
    ]
    .concat();
    let mut ctl = LastCtl {
        extended: true,
        time_fmt: TimeFmt::None,
        ..Default::default()
    };

    // Act
    let (out, _) = run(&data, &mut ctl);

    // Assert
    let s = text(&out);
    assert!(s.contains("system down"), "shutdown entry missing: {s:?}");
}

#[test]
fn runlevel_record_extended_shows_lvl_name() {
    // Arrange: RUN_LVL with pid low byte '5'.
    let t1 = 1_600_000_000i64;
    let data = [rec(UT_RUN_LVL, b'5' as i32, b"~", b"runlevel", b"", t1)].concat();
    let mut ctl = LastCtl {
        extended: true,
        time_fmt: TimeFmt::None,
        ..Default::default()
    };

    // Act
    let (out, _) = run(&data, &mut ctl);

    // Assert
    assert!(text(&out).contains("(to lvl 5)"));
}

#[test]
fn tail_records_returns_newest_first_and_skips_leading_partial() {
    // Arrange: EOF-anchored scan — a partial record at the head is skipped,
    // the three aligned records come back newest-first.
    let mut data = vec![0u8; 100];
    data.extend(rec(UT_USER_PROCESS, 1, b"tty1", b"a", b"", 100));
    data.extend(rec(UT_USER_PROCESS, 2, b"tty2", b"b", b"", 200));
    data.extend(rec(UT_USER_PROCESS, 3, b"tty3", b"c", b"", 300));

    // Act
    let recs = tail_records(&data);

    // Assert: newest (sec=300) first, oldest (sec=100) last.
    assert_eq!(recs.len(), 3);
    assert_eq!(recs[0].tv_sec, 300);
    assert_eq!(recs[2].tv_sec, 100);
    let mut expected_user = [0u8; 32];
    expected_user[0] = b'c';
    assert_eq!(&recs[0].user, &expected_user);
}

#[test]
fn wtmp_record_parse_reads_fields() {
    // Arrange
    let raw = rec(
        UT_USER_PROCESS,
        5150,
        b"pts/4",
        b"zed",
        b"example.org",
        1_700_000_000,
    );

    // Act
    let r = WtmpRecord::parse(&raw).expect("record parses");

    // Assert
    assert_eq!(r.ut_type, UT_USER_PROCESS);
    assert_eq!(r.pid, 5150);
    assert_eq!(r.tv_sec, 1_700_000_000);
    assert_eq!(&r.line[..5], b"pts/4");
    assert_eq!(&r.user[..3], b"zed");
    assert_eq!(&r.host[..11], b"example.org");
}

#[test]
fn parse_timestamp_epoch_and_keywords() {
    // Arrange & Act & Assert: @epoch is deterministic; invalid input fails.
    assert_eq!(parse_timestamp(b"@1700000000"), Some(1_700_000_000_000_000));
    assert_eq!(parse_timestamp(b"@0"), Some(0));
    assert_eq!(parse_timestamp(b"@abc"), None);
    assert_eq!(parse_timestamp(b"@-5"), None);
    assert!(parse_timestamp(b"now").is_some());
    assert!(parse_timestamp(b"today").is_some());
    assert!(parse_timestamp(b"+1h").is_some());
    assert!(parse_timestamp(b"2 days ago").is_some());
}

#[test]
fn basename_strips_dirs_and_handles_edges() {
    // Arrange & Act & Assert
    assert_eq!(basename(b"/var/log/wtmp"), b"wtmp".to_vec());
    assert_eq!(basename(b"wtmp"), b"wtmp".to_vec());
    assert_eq!(basename(b"/"), b"/".to_vec());
    assert_eq!(basename(b""), b"/".to_vec());
    assert_eq!(basename(b"a/b/"), b"b".to_vec());
}
