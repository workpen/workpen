//! README install pins and publish sentences track the crate manifests.
//!
//! Manifest `0.7.0` is README `version = "0.7"` and `tag = "v0.7.0"`.
//! The two strings are not the same pin.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

/// Doc comments and wrapped markdown, as one line of words.
fn prose(text: &str) -> String {
    text.lines()
        .map(|line| {
            let trimmed = line.trim();
            trimmed
                .strip_prefix("///")
                .or_else(|| trimmed.strip_prefix("//!"))
                .unwrap_or(trimmed)
                .trim()
        })
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// First `version = "..."` under `[package]`.
fn package_version(manifest: &str) -> String {
    let mut in_package = false;
    for line in manifest.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_package = trimmed == "[package]";
            continue;
        }
        if !in_package {
            continue;
        }
        let Some(rest) = trimmed.strip_prefix("version") else {
            continue;
        };
        let Some(quoted) = rest.trim().strip_prefix('=') else {
            continue;
        };
        let quoted = quoted.trim();
        let Some(inner) = quoted.strip_prefix('"').and_then(|s| s.strip_suffix('"')) else {
            panic!("version is not a quoted string: {trimmed}");
        };
        return inner.to_string();
    }
    panic!("[package] version missing");
}

fn lock_package_versions(lock: &str, name: &str) -> Vec<String> {
    let needle = format!("name = \"{name}\"");
    let mut versions = Vec::new();
    let mut matched = false;
    for line in lock.lines() {
        let trimmed = line.trim();
        if trimmed == "[[package]]" {
            matched = false;
            continue;
        }
        if trimmed == needle {
            matched = true;
            continue;
        }
        if matched && let Some(rest) = trimmed.strip_prefix("version = \"") {
            let version = rest.strip_suffix('"').unwrap_or(rest);
            versions.push(version.to_string());
            matched = false;
        }
    }
    versions
}

fn version_at_least(version: &str, major: u64, minor: u64, patch: u64) -> bool {
    let mut parts = version.split(['.', '-', '+']);
    let parse = |part: Option<&str>| part.unwrap_or("0").parse::<u64>().unwrap_or(0);
    (
        parse(parts.next()),
        parse(parts.next()),
        parse(parts.next()),
    ) >= (major, minor, patch)
}

fn major_minor(version: &str) -> String {
    let mut parts = version.split('.');
    let major = parts.next().unwrap_or("");
    let minor = parts.next().unwrap_or("");
    assert!(
        !major.is_empty() && !minor.is_empty(),
        "version {version} needs major.minor.patch"
    );
    format!("{major}.{minor}")
}

fn section_after<'a>(text: &'a str, heading: &str) -> &'a str {
    let start = text
        .find(heading)
        .unwrap_or_else(|| panic!("missing heading {heading}"));
    let body = &text[start + heading.len()..];
    let mut rest = body;
    while let Some(nl) = rest.find('\n') {
        let line = rest[nl + 1..].lines().next().unwrap_or("");
        let trimmed = line.trim();
        let doc = trimmed.strip_prefix("//!").unwrap_or("").trim_start();
        let heading =
            trimmed.starts_with('#') || (trimmed.starts_with("//!") && doc.starts_with('#'));
        if heading {
            let end = body.len() - rest.len() + nl;
            return &body[..end];
        }
        rest = &rest[nl + 1..];
    }
    body
}

#[test]
fn readme_pins_follow_manifest_major_minor_and_full_tag() {
    let root = repo_root();
    let lib = read(&root.join("crates/workpen/Cargo.toml"));
    let cli = read(&root.join("crates/workpen-cli/Cargo.toml"));
    let readme = read(&root.join("README.md"));
    let version = package_version(&lib);
    let cli_version = package_version(&cli);
    assert_eq!(
        version, cli_version,
        "workpen and workpen-cli versions must match"
    );
    let mm = major_minor(&version);
    let dep_mm = format!("version = \"{mm}\"");
    let dep_full = format!("version = \"{version}\"");
    let tag = format!("tag = \"v{version}\"");
    assert!(
        readme.contains(&dep_mm) || readme.contains(&dep_full),
        "README must pin {dep_mm} or {dep_full} from manifest {version}"
    );
    assert!(
        readme.contains(&tag),
        "README must pin {tag} from manifest {version}"
    );
    assert!(
        readme.contains("features = [\"gc\", \"nono\"]"),
        "README install snippets must keep gc and nono"
    );
    if version == "0.6.0" {
        assert!(
            !readme.contains("version = \"0.5\""),
            "README still pins 0.5"
        );
        assert!(
            !readme.contains("tag = \"v0.5.0\""),
            "README still tags v0.5.0"
        );
    }
}

#[test]
fn publish_status_names_the_manifest_and_keeps_the_release_gate() {
    let root = repo_root();
    let version = package_version(&read(&root.join("crates/workpen/Cargo.toml")));
    let files = [
        root.join("crates/workpen/src/threat_model.rs"),
        root.join("docs/threat-model.md"),
        root.join("GOVERNANCE.md"),
        root.join("ROADMAP.md"),
    ];
    for path in &files {
        let text = read(path);
        assert!(
            !text.contains("stays unpublished"),
            "{} still says unpublished",
            path.display()
        );
        assert!(
            !text.contains("0.5.0 is the published crate"),
            "{} still names 0.5.0 as the published crate",
            path.display()
        );
        assert!(
            !text.contains("publish stays off"),
            "{} still says publish stays off",
            path.display()
        );
    }
    let rustdoc = read(&root.join("crates/workpen/src/threat_model.rs"));
    let markdown = read(&root.join("docs/threat-model.md"));
    let governance = read(&root.join("GOVERNANCE.md"));
    let roadmap = read(&root.join("ROADMAP.md"));
    let on_crates = format!("{version} is on crates.io");
    let later = "later publishes still wait on a release PR";
    assert!(rustdoc.contains(&on_crates), "threat_model.rs: {on_crates}");
    assert!(rustdoc.contains(later), "threat_model.rs release gate");
    assert!(
        rustdoc.contains("1.0") && rustdoc.contains("breaking"),
        "1.0 freeze wording must stay in threat_model.rs"
    );
    assert!(markdown.contains(&on_crates) && markdown.contains(later));
    assert!(governance.contains(&on_crates) && governance.contains(later));
    assert!(roadmap.contains(&format!("{version} is the published crate")));
    assert!(roadmap.contains("Further publishes wait on a release PR"));
    assert!(roadmap.contains("1.0 freeze"));
    assert!(
        markdown.contains("Landlock hides dest-deny names that exist at launch"),
        "Landlock post-launch dest-deny must stay in the threat model"
    );
    assert!(
        rustdoc.contains("Landlock hides dest-deny names that exist at launch"),
        "threat_model.rs must state the Landlock post-launch hide"
    );
    assert!(
        !markdown.contains("launch snapshot"),
        "the nested mkdir launch-snapshot limit is closed"
    );
    assert!(
        !rustdoc.contains("launch snapshot"),
        "threat_model.rs still states the nested mkdir launch-snapshot limit"
    );
}

/// `reqwest` and `aws-lc-sys` must stay out of the locked tree.
/// `sigstore-verify` stays until nono can omit it. See CONTRIBUTING.md.
#[test]
fn cli_lock_omits_reqwest_and_keeps_nono_defaults_off() {
    let root = repo_root();
    let manifest = read(&root.join("crates/workpen/Cargo.toml"));
    let nono = manifest
        .lines()
        .find(|line| line.trim_start().starts_with("nono = {"))
        .expect("unix nono dependency");
    assert!(
        nono.contains("optional = true"),
        "nono must stay optional: {nono}"
    );
    assert!(
        nono.contains("default-features = false"),
        "nono default features must stay off: {nono}"
    );
    assert!(
        !nono.contains("default-features = true"),
        "do not turn nono default features on: {nono}"
    );

    let cli = read(&root.join("crates/workpen-cli/Cargo.toml"));
    assert!(
        cli.contains("features = [\"gc\", \"nono\", \"docker\", \"mxc\"]"),
        "the CLI must keep the nono jail, docker, and the mxc backend"
    );

    let lock = read(&root.join("Cargo.lock"));
    assert!(
        !lock.lines().any(|line| line.trim() == "name = \"reqwest\""),
        "reqwest is back in Cargo.lock"
    );
    assert!(
        !lock
            .lines()
            .any(|line| line.trim() == "name = \"aws-lc-sys\""),
        "aws-lc-sys is back in the lock; update the CONTRIBUTING nono note"
    );
    assert!(
        lock.lines()
            .any(|line| line.trim() == "name = \"sigstore-verify\""),
        "sigstore-verify left the lock; update the CONTRIBUTING nono note"
    );
    let webpki = lock_package_versions(&lock, "rustls-webpki");
    assert!(!webpki.is_empty(), "rustls-webpki left the lock");
    assert!(
        webpki
            .iter()
            .all(|version| version_at_least(version, 0, 103, 16)),
        "rustls-webpki {webpki:?} accepts distrusted emSign intermediates (RUSTSEC-2026-0382)"
    );

    let contributing = read(&root.join("CONTRIBUTING.md"));
    let note = section_after(&contributing, "## nono dependency");
    assert!(note.contains("default-features = false"));
    assert!(note.contains("aws-lc-sys"));
    assert!(note.contains("https://github.com/nolabs-ai/nono/issues/2029"));
    assert!(
        !note.contains("HTTP crates are gone"),
        "the note must not claim the HTTP crates are gone"
    );

    let rustdoc = read(&root.join("crates/workpen/src/wrap/mod.rs"));
    assert!(rustdoc.contains("does not depend on `reqwest`"));
    assert!(rustdoc.contains("does not link `aws-lc-sys`"));
    assert!(rustdoc.contains("no nono feature"));
}

#[test]
fn one_file_grant_contract_is_pinned() {
    let root = repo_root();
    let sentence = "Landlock has no access right that walks a directory without that execute";
    let created = "created empty, mode 0600 on Unix";
    for rel in [
        "docs/threat-model.md",
        "crates/workpen/src/threat_model.rs",
        "crates/workpen/src/wrap/mod.rs",
    ] {
        let text = prose(&read(&root.join(rel)));
        assert!(text.contains(sentence), "{rel} missing the Landlock limit");
        assert!(text.contains(created), "{rel} missing the empty-file grant");
    }
}

#[test]
fn docs_rs_metadata_enables_nono_and_gc_without_default_features() {
    let root = repo_root();
    let manifest = read(&root.join("crates/workpen/Cargo.toml"));
    let docs_rs = section_after(&manifest, "[package.metadata.docs.rs]");
    assert!(
        docs_rs.lines().any(|line| {
            let trimmed = line.trim();
            trimmed.contains("nono") && trimmed.contains("\"gc\"")
        }),
        "docs.rs metadata must enable nono and gc, got {docs_rs}"
    );
    let features = section_after(&manifest, "[features]");
    let default_line = features
        .lines()
        .find(|line| line.trim().starts_with("default"))
        .unwrap_or("");
    assert_eq!(
        default_line.trim(),
        "default = []",
        "nono and gc must stay off the default feature set"
    );
}

#[test]
fn applied_does_not_mean_omits_promises() {
    let root = repo_root();
    let markdown = read(&root.join("docs/threat-model.md"));
    let limits = section_after(&markdown, "## `KernelApply::Applied` does not mean");
    for phrase in ["glued shorts", "stdbuf", "TMPDIR"] {
        assert!(
            !limits.contains(phrase),
            "does-not-mean section still contains {phrase}"
        );
    }
    let promises = section_after(&markdown, "## Promises");
    for name in ["`timeout`", "`nohup`", "`nice`", "`time`", "`stdbuf`"] {
        assert!(promises.contains(name), "wrapper list missing {name}");
    }
    assert!(!promises.contains("are wrappers too"));
    assert!(promises.contains("TMPDIR"));
    assert!(promises.contains("TEMP"));
    assert!(promises.contains("TMP"));
    assert!(promises.contains("platform default"));
    assert!(promises.contains("glued shorts"));
    assert!(
        !markdown.contains("lasts after `execve`"),
        "threat-model.md still says PR_SET_DUMPABLE lasts after execve"
    );
    assert!(
        markdown.contains("does not survive `execve`"),
        "threat-model.md must say dumpable does not survive execve"
    );

    let rustdoc = read(&root.join("crates/workpen/src/threat_model.rs"));
    assert!(
        rustdoc.contains("SUID_DUMP_USER"),
        "rustdoc must keep the execve dumpable contract"
    );
    assert!(
        !rustdoc.contains("lasts after `execve`"),
        "rustdoc must not say dumpable lasts after execve"
    );
    let rust_limits = section_after(&rustdoc, "# What `KernelApply::Applied` does not mean");
    for phrase in ["glued shorts", "stdbuf", "TMPDIR"] {
        assert!(
            !rust_limits.contains(phrase),
            "rustdoc does-not-mean still contains {phrase}"
        );
    }
}

fn toml_table<'a>(text: &'a str, header: &str) -> &'a str {
    let start = text
        .find(header)
        .unwrap_or_else(|| panic!("missing {header}"));
    let body = &text[start + header.len()..];
    let end = body.find("\n[").unwrap_or(body.len());
    &body[..end]
}

#[test]
fn wslc_sdk_feature_stays_off_manifests() {
    let root = repo_root();
    let manifest = read(&root.join("crates/workpen/Cargo.toml"));
    let features = toml_table(&manifest, "[features]");
    assert!(
        features.contains("mxc = [\"nono\", \"dep:mxc-sdk\"]"),
        "mxc feature must stay {features}"
    );
    assert!(
        features.contains("wslc = [\"mxc\", \"mxc-sdk/wslc\"]"),
        "library wslc feature must enable the sdk feature: {features}"
    );
    assert_eq!(
        features
            .lines()
            .filter(|line| line.trim().starts_with("wslc"))
            .count(),
        1,
        "one library wslc feature line: {features}"
    );
    let sdk = manifest
        .lines()
        .find(|line| line.trim_start().starts_with("mxc-sdk"))
        .expect("mxc-sdk dependency");
    assert!(
        sdk.contains("default-features = false") && !sdk.contains("wslc"),
        "mxc-sdk line must not enable wslc: {sdk}"
    );
    assert!(
        sdk.contains("version = \"=1.3.0\""),
        "mxc-sdk must stay on 1.3.0: {sdk}"
    );
    let docs = toml_table(&manifest, "[package.metadata.docs.rs]");
    assert!(docs.contains("gc") && docs.contains("nono"), "{docs}");
    assert!(!docs.contains("wslc") && !docs.contains("mxc"), "{docs}");
    let cli = read(&root.join("crates/workpen-cli/Cargo.toml"));
    assert!(cli.contains("features = [\"gc\", \"nono\", \"docker\", \"mxc\"]"));
    assert!(
        cli.contains("wslc = [\"workpen/wslc\"]"),
        "cli feature must forward workpen/wslc"
    );
    let dep = cli
        .lines()
        .find(|line| line.contains("path = \"../workpen\""))
        .expect("workpen dependency");
    assert!(
        !dep.contains("wslc"),
        "cli dependency features must stay wslc-free: {dep}"
    );
    let ci = read(&root.join(".github/workflows/ci.yml"));
    assert!(ci.contains("--features gc,nono,mxc,docker"));
    assert!(
        ci.contains("runs-on: windows-11-arm"),
        "the MXC jail proofs need a Windows 11 runner"
    );
    assert!(
        ci.contains("WORKPEN_MXC_CI"),
        "the Windows 11 job must fail when the probe does not select Mxc"
    );
    assert!(
        ci.contains("--test windows_jail windows_mxc_"),
        "the Windows 11 job must run the process-container jail tests"
    );
    assert!(
        ci.contains("--target x86_64-pc-windows-msvc"),
        "the lowbox pool matches the x64 prologue, so the Windows 11 ARM runner must execute an x64 test"
    );
    assert!(
        ci.contains("architecture: x64"),
        "node on the Windows 11 job must be the x64 build"
    );
    assert!(
        ci.contains("WORKPEN_MXC_RUSTC_TARGET: x86_64-pc-windows-msvc"),
        "helpers compiled inside the x64 test must target x64"
    );
    for line in ci.lines() {
        let trimmed = line.trim();
        if trimmed.contains("cargo check") || trimmed.contains("cargo nextest") {
            let dedicated =
                trimmed.contains("--features wslc") && !trimmed.contains("gc,nono,mxc,docker");
            if !dedicated {
                assert!(
                    !trimmed.contains("wslc"),
                    "cargo line must not enable wslc: {trimmed}"
                );
            }
        }
    }
    let sentence_a = "Explicit `wslc` is not the automatic backend. This build does not download `wslcsdk.dll`. That run does not start a child.";
    let sentence_b = "On Windows the error is `wslc backend is not compiled`. A non-Windows build with feature `mxc` reports `wslc sdk is not linked`.";
    let sentence_c = "A build with feature `wslc` on Windows downloads `wslcsdk.dll`. A build without that feature still returns `wslc backend is not compiled`.";
    for path in [
        root.join("README.md"),
        root.join("docs/threat-model.md"),
        root.join("crates/workpen/src/threat_model.rs"),
    ] {
        let text = prose(&read(&path));
        assert!(
            text.contains(sentence_a),
            "{} missing sentence A",
            path.display()
        );
        assert!(
            text.contains(sentence_b),
            "{} missing sentence B",
            path.display()
        );
        assert!(
            text.contains(sentence_c),
            "{} missing sentence C",
            path.display()
        );
    }
}

#[test]
fn threat_model_says_bash_ls_runs_the_private_copy() {
    let root = repo_root();
    let lists = "`bash -c ls` lists the workspace.";
    let starts = "Git bash starts in this jail, including when `cmd.exe` starts it.";
    for path in [
        root.join("README.md"),
        root.join("docs/threat-model.md"),
        root.join("crates/workpen/src/threat_model.rs"),
    ] {
        let text = prose(&read(&path));
        assert!(
            !text.contains("does not run that image"),
            "{} still says the system ls image is not run",
            path.display()
        );
        assert!(
            !text.contains("does not say that Git bash starts"),
            "{} still refuses to say Git bash starts",
            path.display()
        );
        assert!(
            text.contains(lists),
            "{} missing bash -c ls",
            path.display()
        );
        assert!(text.contains(starts), "{} missing cmd bash", path.display());
    }
}
