// `EINTR` means the call was interrupted, not that the child exited.
pub fn child_wait(pid: i64, status: i32) -> Option<i32> {
    if pid == 0 || pid == -EINTR {
        return None;
    }
    if pid < 0 {
        return Some(1);
    }
    let signal = status & 0x7f;
    if signal == 0 {
        Some((status >> 8) & 0xff)
    } else {
        Some(128 + signal)
    }
}
