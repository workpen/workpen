//! Committed Linux guest objects stay tied to their source.

#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
#[cfg(target_os = "linux")]
use std::process::Command;

mod leaf {
    include!("../guest_leaf.rs");
}

mod wait {
    const EINTR: i64 = 4;
    include!("../guest_wait.rs");
}

#[test]
fn guest_wait_retries_when_wait4_is_interrupted() {
    assert_eq!(wait::child_wait(0, 0), None);
    assert_eq!(wait::child_wait(-4, 0), None);
    assert_eq!(wait::child_wait(-1, 0), Some(1));
    assert_eq!(wait::child_wait(1, 0x0100), Some(1));
    assert_eq!(wait::child_wait(1, 9), Some(128 + 9));
}

#[test]
fn guest_leaf_denies_env_in_any_ascii_case() {
    assert!(leaf::leaf_is_env(b".env"));
    assert!(leaf::leaf_is_env(b".ENV"));
    assert!(leaf::leaf_is_env(b".Env"));
    assert!(leaf::leaf_is_env(b"sub/.env"));
    assert!(leaf::leaf_is_env(b"/work/sub/.env/"));
    assert!(!leaf::leaf_is_env(b".env.bak"));
    assert!(!leaf::leaf_is_env(b".environment"));
    assert!(!leaf::leaf_is_env(b"notes.txt"));
    assert!(!leaf::leaf_is_env(b""));
}

#[test]
fn guest_blobs_match_recorded_sha256() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let recorded = std::fs::read_to_string(root.join("guest_blobs.sha256")).expect("sha256 list");
    for line in recorded.lines() {
        if line.is_empty() {
            continue;
        }
        let (name, hex) = line.split_once(' ').expect(line);
        let bytes = std::fs::read(root.join(name)).unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(sha256_hex(&bytes), hex, "{name}");
        if name.ends_with(".so") || !name.contains('.') {
            assert_eq!(&bytes[0..4], b"\x7fELF", "{name}");
        }
    }
}

#[test]
fn sha256_matches_the_empty_and_abc_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn guest_sources_rebuild_and_block_a_raw_open() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let (arch, triple) = if cfg!(target_arch = "x86_64") {
        ("amd64", "x86_64-unknown-linux-gnu")
    } else if cfg!(target_arch = "aarch64") {
        ("arm64", "aarch64-unknown-linux-gnu")
    } else {
        return;
    };
    let dir = tempfile::tempdir().expect("temp");
    let so = dir.path().join(format!("guest_dotenv_{arch}.so"));
    let guard = dir.path().join(format!("guest_guard_{arch}"));
    rebuild(&root, "guest_dotenv.rs", "cdylib", triple, true, &so);
    rebuild(&root, "guest_guard.rs", "bin", triple, false, &guard);
    let built = std::fs::read(&so).expect("rebuilt dotenv");
    assert_eq!(&built[..4], b"\x7fELF", "rebuilt dotenv is not an ELF");

    let probe_src = dir.path().join("probe.rs");
    std::fs::write(
        &probe_src,
        r#"fn main() {
    std::env::set_current_dir("sub").unwrap();
    let deny = std::fs::read(".env").is_err();
    let deny_case = std::fs::read(".ENV").is_err();
    let ok = std::fs::read("ok.txt").ok().as_deref() == Some(b"ok".as_slice());
    if deny && deny_case && ok {
        println!("guard-ok");
    } else {
        eprintln!("deny={deny} case={deny_case} ok={ok}");
        std::process::exit(1);
    }
}
"#,
    )
    .expect("probe src");
    let probe = dir.path().join("probe");
    let compiled = Command::new("rustc")
        .arg("--edition=2021")
        .arg("-o")
        .arg(&probe)
        .arg(&probe_src)
        .status()
        .expect("rustc probe");
    assert!(compiled.success(), "probe rustc failed");
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).expect("sub");
    std::fs::write(dir.path().join("ok.txt"), b"no").expect("decoy");
    std::fs::write(sub.join(".env"), b"secret").expect(".env");
    std::fs::write(sub.join(".ENV"), b"SECRET").expect(".ENV");
    std::fs::write(sub.join("ok.txt"), b"ok").expect("ok");
    let committed = root.join(format!("guest_guard_{arch}"));
    for (label, bin) in [
        ("rebuild", guard.as_path()),
        ("committed", committed.as_path()),
    ] {
        expect_guard_ok(label, bin, &probe, dir.path());
    }
}

#[cfg(target_os = "linux")]
fn expect_guard_ok(label: &str, guard: &Path, probe: &Path, dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(guard)
        .unwrap_or_else(|err| panic!("{label} mode: {err}"))
        .permissions();
    perms.set_mode(perms.mode() | 0o755);
    std::fs::set_permissions(guard, perms).unwrap_or_else(|err| panic!("{label} chmod: {err}"));
    let mut child = Command::new(guard)
        .arg(probe)
        .current_dir(dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|err| panic!("{label} spawn: {err}"));
    let started = std::time::Instant::now();
    let finished = loop {
        if started.elapsed() > std::time::Duration::from_secs(20) {
            let _ = child.kill();
            panic!("{label} guest supervisor hung");
        }
        if let Some(status) = child.try_wait().expect("wait") {
            break status;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    let output = child.wait_with_output().expect("output");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        finished.success() && stdout.contains("guard-ok"),
        "{label} status={finished:?} stdout={stdout} stderr={stderr}"
    );
}

#[cfg(target_os = "linux")]
fn rebuild(root: &Path, source: &str, kind: &str, triple: &str, shared: bool, output: &Path) {
    let mut cmd = Command::new("rustc");
    cmd.arg("--edition=2024")
        .arg("--crate-type")
        .arg(kind)
        .arg("--target")
        .arg(triple)
        .arg("-C")
        .arg("panic=abort")
        .arg("-C")
        .arg("opt-level=s")
        .arg("-C")
        .arg("debuginfo=0")
        .arg("-C")
        .arg("codegen-units=1")
        .arg("-C")
        .arg("overflow-checks=off")
        .arg("-C")
        .arg("strip=symbols")
        .arg("-C")
        .arg("linker-flavor=ld.lld")
        .arg("-C")
        .arg("link-arg=-nostdlib")
        .arg("-C")
        .arg("link-arg=--build-id=none")
        .arg(format!("--remap-path-prefix={}=/workpen", root.display()))
        .arg("-o")
        .arg(output)
        .arg(root.join(source));
    if shared {
        cmd.arg("-C")
            .arg("relocation-model=pic")
            .arg("-C")
            .arg("link-arg=-shared");
    } else {
        cmd.arg("-C").arg("relocation-model=static");
    }
    let linker = rust_lld();
    cmd.arg("-C").arg(format!("linker={}", linker.display()));
    let status = cmd.status().expect("rustc");
    assert!(status.success(), "rustc {source} failed");
}

#[cfg(target_os = "linux")]
fn rust_lld() -> PathBuf {
    let sysroot = Command::new("rustc")
        .arg("--print")
        .arg("sysroot")
        .output()
        .expect("sysroot");
    let sysroot = PathBuf::from(String::from_utf8(sysroot.stdout).expect("utf8").trim());
    let verbose = Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("rustc -vV");
    let text = String::from_utf8(verbose.stdout).expect("utf8");
    let host = text
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("host");
    let name = if cfg!(windows) {
        "rust-lld.exe"
    } else {
        "rust-lld"
    };
    sysroot
        .join("lib")
        .join("rustlib")
        .join(host)
        .join("bin")
        .join(name)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(bytes);
    let digest = hash.finish();
    let mut out = String::with_capacity(64);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

struct Sha256 {
    state: [u32; 8],
    block: [u8; 64],
    filled: usize,
    bits: u64,
}

impl Sha256 {
    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            block: [0; 64],
            filled: 0,
            bits: 0,
        }
    }

    fn update(&mut self, mut bytes: &[u8]) {
        self.bits = self.bits.wrapping_add((bytes.len() as u64).wrapping_mul(8));
        if self.filled > 0 {
            let need = 64 - self.filled;
            if bytes.len() < need {
                self.block[self.filled..self.filled + bytes.len()].copy_from_slice(bytes);
                self.filled += bytes.len();
                return;
            }
            self.block[self.filled..].copy_from_slice(&bytes[..need]);
            compress(&mut self.state, &self.block);
            self.filled = 0;
            bytes = &bytes[need..];
        }
        while bytes.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&bytes[..64]);
            compress(&mut self.state, &block);
            bytes = &bytes[64..];
        }
        self.block[..bytes.len()].copy_from_slice(bytes);
        self.filled = bytes.len();
    }

    fn finish(mut self) -> [u8; 32] {
        let index = self.filled;
        self.block[index] = 0x80;
        if index + 1 > 56 {
            for byte in &mut self.block[index + 1..] {
                *byte = 0;
            }
            compress(&mut self.state, &self.block);
            self.block = [0; 64];
        } else {
            for byte in &mut self.block[index + 1..56] {
                *byte = 0;
            }
        }
        self.block[56..].copy_from_slice(&self.bits.to_be_bytes());
        compress(&mut self.state, &self.block);
        let mut out = [0u8; 32];
        for (slot, word) in out.chunks_exact_mut(4).zip(self.state) {
            slot.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut w = [0u32; 64];
    for index in 0..16 {
        w[index] = u32::from_be_bytes(block[index * 4..index * 4 + 4].try_into().unwrap());
    }
    for index in 16..64 {
        let s0 =
            w[index - 15].rotate_right(7) ^ w[index - 15].rotate_right(18) ^ (w[index - 15] >> 3);
        let s1 =
            w[index - 2].rotate_right(17) ^ w[index - 2].rotate_right(19) ^ (w[index - 2] >> 10);
        w[index] = w[index - 16]
            .wrapping_add(s0)
            .wrapping_add(w[index - 7])
            .wrapping_add(s1);
    }
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];
    for index in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[index])
            .wrapping_add(w[index]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}
