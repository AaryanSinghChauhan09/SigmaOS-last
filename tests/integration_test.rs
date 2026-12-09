//! Integration tests for SigmaOS-last.

use sigmaos_last::{fmt_duration, last_output_named, read_wtmp, UTMP_RECORD_SIZE};
use std::io::Write;
use std::path::PathBuf;

fn rec(ut_type: i16, pid: i32, line: &str, user: &str, host: &str, sec: i32) -> Vec<u8> {
    let mut b = vec![0u8; UTMP_RECORD_SIZE];
    b[0..2].copy_from_slice(&ut_type.to_le_bytes());
    b[4..8].copy_from_slice(&pid.to_le_bytes());
    let put = |b: &mut [u8], off: usize, s: &str, len: usize| {
        let bytes = s.as_bytes();
        b[off..off + bytes.len().min(len)].copy_from_slice(&bytes[..bytes.len().min(len)]);
    };
    put(&mut b, 8, line, 32);
    put(&mut b, 44, user, 32);
    put(&mut b, 76, host, 256);
    b[340..344].copy_from_slice(&sec.to_le_bytes());
    b
}

fn write_wtmp(name: &str, records: &[Vec<u8>]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("last-test-{}-{}", std::process::id(), name));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.wtmp"));
    let mut f = std::fs::File::create(&path).unwrap();
    for r in records {
        f.write_all(r).unwrap();
    }
    path
}

#[test]
fn logout_pairing_by_line() {
    // Arrange: boot, login, dead(same line), shutdown, boot
    let path = write_wtmp(
        "logout",
        &[
            rec(2, 0, "~", "reboot", "6.1", 1_700_000_000),
            rec(7, 100, "pts/1", "alice", "hostA", 1_700_001_000),
            rec(8, 0, "pts/1", "", "", 1_700_004_600),
            rec(1, 0, "~", "shutdown", "", 1_700_005_000),
            rec(2, 0, "~", "reboot", "6.2", 1_700_006_000),
        ],
    );

    // Act
    let recs = read_wtmp(&path).unwrap();
    let out = last_output_named(&recs, None, None, false, false, "t.wtmp");

    // Assert: alice shows logout duration, first boot ends at shutdown
    assert!(out.contains("alice    pts/1        hostA"));
    assert!(out.contains("(01:00)"));
    assert!(out.contains("t.wtmp begins"));
    // second boot has no following shutdown → still running
    assert!(out.contains("still running"));
}

#[test]
fn crash_and_down_terminators() {
    // Arrange: login then BOOT (crash); login then shutdown (down)
    let path = write_wtmp(
        "terms",
        &[
            rec(2, 0, "~", "reboot", "6.1", 1_700_000_000),
            rec(7, 101, "pts/2", "bob", "h", 1_700_005_000),
            rec(2, 0, "~", "reboot", "6.2", 1_700_010_000),
            rec(7, 102, "pts/3", "carol", "h", 1_700_011_000),
            rec(1, 0, "~", "shutdown", "", 1_700_011_500),
        ],
    );

    // Act
    let recs = read_wtmp(&path).unwrap();
    let out = last_output_named(&recs, None, None, false, false, "t.wtmp");

    // Assert
    assert!(out.contains("- crash  (01:23)"));
    assert!(out.contains("- down   (00:08)"));
}

#[test]
fn duration_format() {
    assert_eq!(fmt_duration(3600), "(01:00)");
    assert_eq!(fmt_duration(90000), "(1+01:00)");
    assert_eq!(fmt_duration(-4671349), "(-54+01:35)");
}
