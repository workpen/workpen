// Final path component `.env`, in any ASCII case.
// A trailing slash still names that component (`sub/.env/`).

pub fn leaf_is_env(path: &[u8]) -> bool {
    let mut end = path.len();
    while end > 0 && path[end - 1] == b'/' {
        end -= 1;
    }
    let mut start = 0usize;
    let mut index = 0usize;
    while index < end {
        if path[index] == b'/' {
            start = index + 1;
        }
        index += 1;
    }
    let leaf = &path[start..end];
    leaf.len() == 4
        && leaf[0] == b'.'
        && fold_ascii(leaf[1]) == b'e'
        && fold_ascii(leaf[2]) == b'n'
        && fold_ascii(leaf[3]) == b'v'
}

fn fold_ascii(byte: u8) -> u8 {
    if byte.is_ascii_uppercase() {
        byte | 0x20
    } else {
        byte
    }
}
