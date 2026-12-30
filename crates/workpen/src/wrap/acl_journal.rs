//! Disk journal for Windows DACL edits.
//!
//! `Drop` does not run when the process is killed. Each record is
//! flushed before the DACL call. A later process replays records whose
//! writer pid is not running. This is not a scan of the user profile.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::KernelError;

const MAGIC: &[u8; 6] = b"WPACL1";
const VERSION: u32 = 1;

static ORDER: AtomicU64 = AtomicU64::new(1);

#[cfg(test)]
static BEFORE_APPLY: std::sync::Mutex<Option<fn(&Path)>> = std::sync::Mutex::new(None);

pub(super) struct Record {
    pub pid: u32,
    pub order: u64,
    pub object_type: u32,
    pub path: Vec<u16>,
    pub sd: Vec<u8>,
    /// Previous file attributes when this record carries an `ATTR` trailer.
    /// `None` is a record with no trailer, including every 0.17.0 journal.
    pub attributes: Option<u32>,
    /// Package SID this pid added. Restore deletes this SID from the
    /// live DACL. `None` is a snapshot record from before SID delete.
    pub sid: Option<Vec<u8>>,
    pub file: PathBuf,
}

pub(super) fn next_order() -> u64 {
    ORDER.fetch_add(1, Ordering::Relaxed)
}

pub(super) fn directory() -> Result<PathBuf, KernelError> {
    let root = std::env::var_os("LOCALAPPDATA").ok_or_else(|| {
        KernelError::Apply("LOCALAPPDATA is not set; ACL journal was not written".into())
    })?;
    let mut dir = PathBuf::from(root);
    dir.push("workpen");
    dir.push("acl-journal");
    Ok(dir)
}

pub(super) fn write(
    pid: u32,
    order: u64,
    path: &[u16],
    object_type: u32,
    sd: &[u8],
    attributes: Option<u32>,
) -> Result<PathBuf, KernelError> {
    write_sid(pid, order, path, object_type, sd, attributes, None)
}

pub(super) fn write_sid(
    pid: u32,
    order: u64,
    path: &[u16],
    object_type: u32,
    sd: &[u8],
    attributes: Option<u32>,
    sid: Option<&[u8]>,
) -> Result<PathBuf, KernelError> {
    let dir = super::ensure_acl_journal_dir()?;
    let name = format!("{pid:010}-{order:016x}.wpacl");
    let final_path = dir.join(&name);
    let partial = dir.join(format!("{name}.partial"));
    let bytes = encode(pid, order, object_type, path, sd, attributes, sid);
    {
        let mut file = File::create(&partial).map_err(|err| {
            KernelError::Apply(format!("acl journal {}: {err}", partial.display()))
        })?;
        file.write_all(&bytes).map_err(|err| {
            KernelError::Apply(format!("acl journal {}: {err}", partial.display()))
        })?;
        file.sync_all().map_err(|err| {
            KernelError::Apply(format!("acl journal {}: {err}", partial.display()))
        })?;
    }
    fs::rename(&partial, &final_path).map_err(|err| {
        KernelError::Apply(format!("acl journal {}: {err}", final_path.display()))
    })?;
    if let Ok(file) = File::open(&final_path) {
        let _ = file.sync_all();
    }
    #[cfg(test)]
    {
        let hook = *BEFORE_APPLY.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(hook) = hook {
            hook(&final_path);
        }
    }
    Ok(final_path)
}

pub(super) fn forget(path: &Path) {
    let _ = fs::remove_file(path);
}

/// `force_own_pid` restores this process even though it is still running.
/// That is the console-close path. The kill path leaves a live pid alone.
/// `apply` returns true when the record was restored and should be
/// deleted. False leaves the file so a later repair can still use it.
pub(super) fn replay(
    force_own_pid: bool,
    mut apply: impl FnMut(&Record) -> Result<bool, KernelError>,
) -> Result<(), KernelError> {
    let Ok(dir) = directory() else {
        return Ok(());
    };
    if !dir.is_dir() {
        return Ok(());
    }
    let own = std::process::id();
    let mut records = Vec::new();
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(err) => {
            return Err(KernelError::Apply(format!(
                "acl journal {}: {err}",
                dir.display()
            )));
        }
    };
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("wpacl") {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Some(mut record) = decode(&bytes) else {
            continue;
        };
        record.file = path;
        let selected = if force_own_pid {
            record.pid == own
        } else {
            !pid_is_running(record.pid)
        };
        if selected {
            records.push(record);
        }
    }
    records.sort_by(|left, right| right.pid.cmp(&left.pid).then(right.order.cmp(&left.order)));
    let mut first_err = None;
    for record in records {
        match apply(&record) {
            Ok(true) => forget(&record.file),
            Ok(false) => {}
            Err(err) => {
                // The file or directory is already gone. Nothing remains
                // to put back.
                let text = err.to_string();
                if text.contains("(win32 2)") || text.contains("(win32 3)") {
                    forget(&record.file);
                } else if first_err.is_none() {
                    first_err = Some(err);
                }
            }
        }
    }
    match first_err {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

#[cfg(test)]
pub(super) fn set_before_apply_hook(hook: Option<fn(&Path)>) {
    *BEFORE_APPLY.lock().unwrap_or_else(|err| err.into_inner()) = hook;
}

fn encode(
    pid: u32,
    order: u64,
    object_type: u32,
    path: &[u16],
    sd: &[u8],
    attributes: Option<u32>,
    sid: Option<&[u8]>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + path.len() * 2 + sd.len() + 8);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&VERSION.to_le_bytes());
    out.extend_from_slice(&pid.to_le_bytes());
    out.extend_from_slice(&order.to_le_bytes());
    out.extend_from_slice(&object_type.to_le_bytes());
    let path_bytes = std::mem::size_of_val(path) as u32;
    out.extend_from_slice(&path_bytes.to_le_bytes());
    for unit in path {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    let sd_len = u32::try_from(sd.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&sd_len.to_le_bytes());
    out.extend_from_slice(&sd[..sd_len as usize]);
    if let Some(attributes) = attributes {
        out.extend_from_slice(b"ATTR");
        out.extend_from_slice(&attributes.to_le_bytes());
    }
    if let Some(sid) = sid {
        out.extend_from_slice(b"SID1");
        let sid_len = u32::try_from(sid.len()).unwrap_or(u32::MAX);
        out.extend_from_slice(&sid_len.to_le_bytes());
        out.extend_from_slice(&sid[..sid_len as usize]);
    }
    out
}

fn decode(bytes: &[u8]) -> Option<Record> {
    if bytes.len() < 6 + 4 + 4 + 8 + 4 + 4 + 4 || bytes[..6] != *MAGIC {
        return None;
    }
    let mut at = 6;
    let version = read_u32(bytes, &mut at)?;
    if version != VERSION {
        return None;
    }
    let pid = read_u32(bytes, &mut at)?;
    let order = read_u64(bytes, &mut at)?;
    let object_type = read_u32(bytes, &mut at)?;
    let path_bytes = read_u32(bytes, &mut at)? as usize;
    if path_bytes % 2 != 0 || bytes.len() < at + path_bytes + 4 {
        return None;
    }
    let mut path = Vec::with_capacity(path_bytes / 2);
    for chunk in bytes[at..at + path_bytes].chunks_exact(2) {
        path.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    at += path_bytes;
    let sd_len = read_u32(bytes, &mut at)? as usize;
    if bytes.len() < at + sd_len {
        return None;
    }
    let sd = bytes[at..at + sd_len].to_vec();
    at += sd_len;
    // A short or absent trailer is a DACL-only record. Do not reject it.
    let attributes = decode_attr_trailer(bytes, at);
    if attributes.is_some() {
        at += 8;
    }
    let sid = match parse_sid_trailer(bytes, at) {
        SidTrailer::Absent => None,
        SidTrailer::Present(sid) => Some(sid),
        SidTrailer::Corrupt => return None,
    };
    Some(Record {
        pid,
        order,
        object_type,
        path,
        sd,
        attributes,
        sid,
        file: PathBuf::new(),
    })
}

/// `Some` only when eight bytes `ATTR` plus a little-endian mask follow `sd`.
fn decode_attr_trailer(bytes: &[u8], at: usize) -> Option<u32> {
    let rest = bytes.get(at..)?;
    if rest.len() < 8 || &rest[..4] != b"ATTR" {
        return None;
    }
    Some(u32::from_le_bytes(rest[4..8].try_into().ok()?))
}

enum SidTrailer {
    Absent,
    Present(Vec<u8>),
    Corrupt,
}

fn parse_sid_trailer(bytes: &[u8], at: usize) -> SidTrailer {
    let Some(rest) = bytes.get(at..) else {
        return SidTrailer::Absent;
    };
    if rest.len() < 4 || &rest[..4] != b"SID1" {
        return SidTrailer::Absent;
    }
    if rest.len() < 8 {
        return SidTrailer::Corrupt;
    }
    let Ok(len_bytes) = rest[4..8].try_into() else {
        return SidTrailer::Corrupt;
    };
    let len = u32::from_le_bytes(len_bytes) as usize;
    if !(8..=256).contains(&len) {
        return SidTrailer::Corrupt;
    }
    match rest.get(8..8 + len) {
        Some(sid) => SidTrailer::Present(sid.to_vec()),
        None => SidTrailer::Corrupt,
    }
}

fn read_u32(bytes: &[u8], at: &mut usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let chunk = bytes.get(*at..end)?;
    *at = end;
    Some(u32::from_le_bytes(chunk.try_into().ok()?))
}

#[cfg(test)]
mod trailer_tests {
    use super::*;

    const PATH: &[u16] = &[b'C' as u16, b':' as u16];
    const SD: &[u8] = &[1, 0, 4, 0];
    const SID: &[u8] = &[1, 1, 0, 0, 0, 0, 0, 5, 12, 0, 0, 0];

    #[test]
    fn decode_sid_only() {
        let bytes = encode(7, 3, 1, PATH, SD, None, Some(SID));
        let rec = decode(&bytes).expect("decode");
        assert_eq!(rec.pid, 7);
        assert_eq!(rec.order, 3);
        assert_eq!(rec.sd, SD);
        assert_eq!(rec.attributes, None);
        assert_eq!(rec.sid.as_deref(), Some(SID));
    }

    #[test]
    fn decode_attr_and_sid() {
        let bytes = encode(1, 1, 1, PATH, SD, Some(32), Some(SID));
        let rec = decode(&bytes).expect("decode");
        assert_eq!(rec.attributes, Some(32));
        assert_eq!(rec.sid.as_deref(), Some(SID));
    }

    #[test]
    fn decode_attr_only() {
        let bytes = encode(1, 1, 1, PATH, SD, Some(32), None);
        let rec = decode(&bytes).expect("decode");
        assert_eq!(rec.attributes, Some(32));
        assert_eq!(rec.sid, None);
    }

    #[test]
    fn decode_no_trailer() {
        let bytes = encode(1, 1, 1, PATH, SD, None, None);
        let rec = decode(&bytes).expect("decode");
        assert_eq!(rec.attributes, None);
        assert_eq!(rec.sid, None);
        assert_eq!(rec.sd, SD);
    }

    #[test]
    fn decode_truncated_sid1_is_rejected() {
        let mut bytes = encode(1, 1, 1, PATH, SD, None, None);
        bytes.extend_from_slice(b"SID1");
        bytes.extend_from_slice(&20u32.to_le_bytes());
        bytes.extend_from_slice(&[1, 2, 3]);
        assert!(decode(&bytes).is_none());
    }
}

fn read_u64(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    let chunk = bytes.get(*at..end)?;
    *at = end;
    Some(u64::from_le_bytes(chunk.try_into().ok()?))
}

pub(super) fn read_records() -> Vec<Record> {
    let Ok(dir) = directory() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("wpacl") {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let Some(mut record) = decode(&bytes) else {
            continue;
        };
        record.file = path;
        records.push(record);
    }
    records
}

pub(super) fn pid_is_running(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        // Access denied means the pid exists and we cannot open it.
        return unsafe { GetLastError() } == 5;
    }
    let mut code = 0u32;
    let ok = unsafe { GetExitCodeProcess(handle, &mut code) };
    unsafe { CloseHandle(handle) };
    if ok == 0 {
        return true;
    }
    // STILL_ACTIVE. An exited process can still be opened while a
    // handle remains, and that pid is not running.
    code == 259
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn OpenProcess(access: u32, inherit: i32, pid: u32) -> *mut core::ffi::c_void;
    fn GetExitCodeProcess(process: *mut core::ffi::c_void, code: *mut u32) -> i32;
    fn CloseHandle(handle: *mut core::ffi::c_void) -> i32;
    fn GetLastError() -> u32;
}
