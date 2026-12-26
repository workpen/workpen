//! Dest-deny corpus. Typechecks against the public API. Predicate asserts
//! stay red until the classify / argv / glob implementations land.

use std::path::Path;

use workpen::{
    AGENT_LOCK_NAME, AgentLockError, CheckDestError, DenyPolicy, DestDeny, DestDenyError,
    DestDenyKind, PathGuard, check_command_argv, check_command_dests, check_dest, classify_dest,
    default_secret_denies, deny_patch_dests, deny_patch_dests_with_display, dest_deny_glob_regex,
    dest_deny_glob_regexes, dest_deny_message, is_env_template_basename, is_path_denied,
    open_verified_read, path_is_denied_glob, path_is_denied_under_root, path_matches_deny_glob,
    reject_command_secret_path_tokens, validate_deny_glob, verify_post_open,
};

/// `matches deny glob **/.env` must not pass when wording only names `**/.env.*`.
fn names_deny_glob_token(msg: &str, glob: &str) -> bool {
    let needle = format!("matches deny glob {glob}");
    let Some(at) = msg.find(&needle) else {
        return false;
    };
    match msg[at + needle.len()..].chars().next() {
        None | Some(')') | Some(':') | Some(' ') | Some(',') => true,
        Some(c) => !c.is_ascii_alphanumeric() && c != '.' && c != '*' && c != '/',
    }
}

#[test]
fn default_secret_denies_matches_bline_v1_list() {
    let got = default_secret_denies();
    let want = [
        "**/.env",
        "**/.env.*",
        "**/*.pem",
        "**/*.key",
        "**/*.p12",
        "**/*.pfx",
        "**/id_rsa",
        "**/id_ed25519",
        "**/id_ecdsa",
        "**/id_dsa",
        "**/id_eddsa",
        "**/.npmrc",
        "**/.pypirc",
        "**/.docker/config.json",
        "**/kubeconfig",
        "**/.kube/config",
        "**/secrets.json",
        "**/service-account*.json",
        "**/.ssh/**",
        "**/token.json",
        "**/secring.gpg",
        "**/.gnupg/private-keys-v1.d/**",
        "**/credentials.json",
        "**/.aws/credentials",
        "**/.netrc",
        "**/secrets/**",
        "**/credentials/**",
        "**/gateway/pairing.json",
        "**/auth.json",
        "**/auth-*.json",
    ];
    assert_eq!(got, want);
    assert!(
        !got.iter()
            .any(|g| g.contains(".azure") || g.contains(".config/gh")),
        "home-relative Windows dirs are not userspace globs: {got:?}"
    );
}

#[test]
fn dest_deny_kind_is_glob_or_hardlink_only() {
    match DestDenyKind::DenyGlob {
        DestDenyKind::DenyGlob | DestDenyKind::HardlinkSibling => {}
    }
}

#[test]
fn dest_deny_message_wording_splits_glob_and_hardlink() {
    let glob = DestDeny {
        kind: DestDenyKind::DenyGlob,
        path: Path::new(".env").to_path_buf(),
        display: ".env".into(),
        matched: None,
    };
    let glob_msg = glob.message().to_ascii_lowercase();
    assert!(glob_msg.contains("matches deny glob"), "{glob_msg}");
    assert!(
        !glob_msg.contains("hardlink of a denied name"),
        "{glob_msg}"
    );

    let link = DestDeny {
        kind: DestDenyKind::HardlinkSibling,
        path: Path::new("notes.txt").to_path_buf(),
        display: "notes.txt".into(),
        matched: None,
    };
    let link_msg = link.message().to_ascii_lowercase();
    assert!(link_msg.contains("hardlink"), "{link_msg}");
    assert!(!link_msg.contains("matches deny glob"), "{link_msg}");
}

#[test]
fn env_template_basename_carve_out() {
    assert!(is_env_template_basename(".env.example"));
    assert!(is_env_template_basename("proj/.env.sample"));
    assert!(is_env_template_basename(".ENV.template"));
    assert!(!is_env_template_basename(".env"));
    assert!(!is_env_template_basename(".env.local"));
    assert!(!is_env_template_basename(".env.production"));
}

#[test]
fn extra_glob_can_dest_deny_env_template() {
    let policy = DenyPolicy::with_extra(["**/.env.example".into()]);
    assert!(
        is_path_denied(Path::new(".env.example"), &policy),
        "extra glob must dest-deny .env.example"
    );
    assert!(
        is_path_denied(Path::new("proj/.env.example"), &policy),
        "extra glob must dest-deny nested .env.example"
    );
    let defaults = DenyPolicy::default();
    assert!(!is_path_denied(Path::new(".env.example"), &defaults));
    assert!(!is_path_denied(Path::new(".env.sample"), &defaults));
    assert!(!is_path_denied(Path::new(".env.template"), &defaults));
    assert!(!is_path_denied(Path::new(".ENV.example"), &defaults));
    assert!(is_path_denied(Path::new(".env.local"), &defaults));
}

#[test]
fn deny_policy_from_workspace_merges_agent_lock() {
    let ws = tempfile::tempdir().expect("workspace");
    assert_eq!(
        DenyPolicy::from_workspace(ws.path()).expect("missing lock"),
        DenyPolicy::default()
    );

    std::fs::write(ws.path().join(AGENT_LOCK_NAME), "**/*.secret\n").expect("lock");
    std::fs::write(ws.path().join("team.secret"), "x\n").expect("secret");
    let policy = DenyPolicy::from_workspace(ws.path()).expect("lock");
    assert!(
        is_path_denied(Path::new("team.secret"), &policy),
        "agent.lock glob must dest-deny team.secret"
    );
    assert!(
        is_path_denied(&ws.path().join("team.secret"), &policy),
        "agent.lock glob must dest-deny workspace team.secret"
    );

    std::fs::write(ws.path().join(AGENT_LOCK_NAME), "key=value\n").expect("invalid");
    match DenyPolicy::from_workspace(ws.path()) {
        Err(AgentLockError::Invalid { .. }) => {}
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[test]
fn is_path_denied_env_ssh_source_and_pairing_names() {
    let policy = DenyPolicy::default();
    assert!(is_path_denied(Path::new(".env"), &policy));
    assert!(is_path_denied(Path::new("home/.ssh/id_ed25519"), &policy));
    assert!(is_path_denied(
        Path::new("proj/gateway/pairing.json"),
        &policy
    ));
    assert!(is_path_denied(Path::new("auth.json"), &policy));
    assert!(is_path_denied(Path::new("auth-work.json"), &policy));
    assert!(!is_path_denied(Path::new("src/lib.rs"), &policy));
}

#[cfg(unix)]
#[test]
fn is_path_denied_follows_symlink_to_env() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "SECRET=1\n").expect("write .env");
    let alias = dir.path().join("config");
    std::os::unix::fs::symlink(&env, &alias).expect("symlink");
    let policy = DenyPolicy::default();
    assert!(
        is_path_denied(&alias, &policy),
        "symlink named config -> .env must be denied"
    );
    assert!(!is_path_denied(&dir.path().join("readme.md"), &policy));
}

#[test]
fn is_path_denied_same_inode_hardlink_sibling_of_env() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "API_KEY=secret\n").expect("write .env");
    let sibling = dir.path().join("sibling.txt");
    std::fs::hard_link(&env, &sibling).expect("hardlink");
    let policy = DenyPolicy::default();
    assert!(is_path_denied(&env, &policy), ".env name still denied");
    assert!(
        is_path_denied(&sibling, &policy),
        "same-inode sibling.txt of .env must be denied"
    );
    let innocent = dir.path().join("readme.md");
    std::fs::write(&innocent, "ok\n").expect("write readme");
    let innocent_link = dir.path().join("readme-copy.md");
    std::fs::hard_link(&innocent, &innocent_link).expect("innocent hardlink");
    assert!(
        !is_path_denied(&innocent_link, &policy),
        "hardlink of a non-secret file must still be allowed"
    );
}

#[test]
fn dest_deny_message_reports_hardlink_not_glob_for_sibling() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "API_KEY=secret\n").expect("write .env");
    let sibling = dir.path().join("notes.txt");
    std::fs::hard_link(&env, &sibling).expect("hardlink");
    let policy = DenyPolicy::default();
    let msg = dest_deny_message(&sibling, &sibling.to_string_lossy(), &policy)
        .expect("sibling must dest-deny")
        .to_ascii_lowercase();
    assert!(
        msg.contains("sandbox profile") && msg.contains("hardlink"),
        "{msg}"
    );
    assert!(!msg.contains("unlink extra names"), "{msg}");
    assert!(!msg.contains("matches deny glob"), "{msg}");
    assert!(
        msg.contains("denied name .env"),
        "hardlink dest-deny must say denied name .env, not a glob prefix: {msg}"
    );
    let glob_msg = dest_deny_message(&env, &env.to_string_lossy(), &policy)
        .expect(".env is a deny glob")
        .to_ascii_lowercase();
    assert!(glob_msg.contains("matches deny glob"), "{glob_msg}");
    assert!(
        names_deny_glob_token(&glob_msg, "**/.env"),
        "glob dest-deny must name **/.env as a token, not a **/.env.* prefix: {glob_msg}"
    );
}

#[test]
fn hardlink_message_prefers_earlier_deny_glob_over_readdir_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "API_KEY=secret\n").expect("write .env");
    let notes = dir.path().join("notes.txt");
    std::fs::hard_link(&env, &notes).expect("hardlink notes");
    let alias = dir.path().join(".env.example-link");
    std::fs::hard_link(&env, &alias).expect("hardlink alias");
    let policy = DenyPolicy::default();
    let msg = dest_deny_message(&notes, &notes.to_string_lossy(), &policy)
        .expect("notes.txt shares the .env inode");
    assert!(
        msg.contains("denied name .env"),
        "the reported sibling must be .env, not a later glob: {msg}"
    );
    assert!(
        !msg.contains(".env.example-link"),
        "readdir must not win over **/.env: {msg}"
    );
}

#[test]
fn names_deny_glob_token_is_not_star_prefix() {
    assert!(names_deny_glob_token(
        "path denied by sandbox profile (matches deny glob **/.env): .env",
        "**/.env"
    ));
    assert!(!names_deny_glob_token(
        "path denied by sandbox profile (matches deny glob **/.env.*): .env.local",
        "**/.env"
    ));
}

#[test]
fn dest_deny_message_names_auth_star_glob() {
    let policy = DenyPolicy::default();
    let msg = dest_deny_message(Path::new("auth-work.json"), "auth-work.json", &policy)
        .expect("auth-work.json must dest-deny");
    let lower = msg.to_ascii_lowercase();
    assert!(lower.contains("matches deny glob"), "{msg}");
    assert!(
        msg.contains("**/auth-*.json"),
        "glob dest-deny must name **/auth-*.json: {msg}"
    );
}

#[cfg(unix)]
#[test]
fn is_path_denied_symlink_to_hardlink_sibling_of_env() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "API_KEY=secret\n").expect("write .env");
    let config = dir.path().join("config");
    std::fs::hard_link(&env, &config).expect("hardlink");
    let notes = dir.path().join("notes.txt");
    std::os::unix::fs::symlink(&config, &notes).expect("symlink");
    let policy = DenyPolicy::default();
    assert!(
        is_path_denied(&notes, &policy),
        "symlink notes.txt -> config hardlink of .env must be denied"
    );
}

#[cfg(windows)]
#[test]
fn windows_same_inode_sibling_of_env_is_denied() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "API_KEY=secret\n").expect("write .env");
    let sibling = dir.path().join("sibling.txt");
    std::fs::hard_link(&env, &sibling).expect("hardlink");
    let policy = DenyPolicy::default();
    assert!(
        is_path_denied(&sibling, &policy),
        "FindFirstFileNameW same-inode sibling of .env must be denied"
    );
}

#[test]
fn argv_cat_env_and_plain_echo() {
    let policy = DenyPolicy::default();
    let err = reject_command_secret_path_tokens("cat .env", std::path::Path::new("."), &policy)
        .expect_err("cat .env must deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(deny)) => {
            assert_eq!(deny.kind, DestDenyKind::DenyGlob);
            assert!(
                deny.display.contains(".env") || deny.message().contains(".env"),
                "{deny:?}"
            );
        }
        other => panic!("expected deny glob, got {other}"),
    }
    reject_command_secret_path_tokens("echo hello", std::path::Path::new("."), &policy)
        .expect("plain echo ok");
    reject_command_secret_path_tokens("ls -la", std::path::Path::new("."), &policy)
        .expect("flags pass");
}

#[test]
fn argv_denies_pairing_and_auth_tokens() {
    let policy = DenyPolicy::default();
    reject_command_secret_path_tokens(
        "cat gateway/pairing.json",
        std::path::Path::new("."),
        &policy,
    )
    .expect_err("relative pairing");
    reject_command_secret_path_tokens(
        "cat /tmp/bline/gateway/pairing.json",
        std::path::Path::new("."),
        &policy,
    )
    .expect_err("absolute pairing");
    reject_command_secret_path_tokens("cat auth.json", std::path::Path::new("."), &policy)
        .expect_err("auth.json");
    reject_command_secret_path_tokens("cat auth-work.json", std::path::Path::new("."), &policy)
        .expect_err("auth-*.json");
    reject_command_secret_path_tokens("cat pairing.json", std::path::Path::new("."), &policy)
        .expect("bare pairing.json is not **/gateway/pairing.json");
}

#[test]
fn argv_denies_hardlink_and_symlink_tokens() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "API_KEY=secret\n").expect("write .env");
    let sibling = dir.path().join("notes.txt");
    std::fs::hard_link(&env, &sibling).expect("hardlink");
    let policy = DenyPolicy::default();
    let cmd = format!("cat {}", sibling.display());
    reject_command_secret_path_tokens(&cmd, dir.path(), &policy)
        .expect_err("argv must dest-deny hardlink sibling token");
    #[cfg(unix)]
    {
        let alias = dir.path().join("config");
        std::os::unix::fs::symlink(&env, &alias).expect("symlink");
        let cmd = format!("cat {}", alias.display());
        reject_command_secret_path_tokens(&cmd, dir.path(), &policy)
            .expect_err("argv must dest-deny symlink token to .env");
    }
    reject_command_secret_path_tokens("ls -la", std::path::Path::new("."), &policy)
        .expect("flags still pass");
    reject_command_secret_path_tokens("echo hello", std::path::Path::new("."), &policy)
        .expect("plain words still pass");
    reject_command_secret_path_tokens("cat .env.example", std::path::Path::new("."), &policy)
        .expect("template still allowed");
}

#[test]
fn argv_shell_meta_bash_c_interpreter_function_call_and_git_colon() {
    let policy = DenyPolicy::default();
    reject_command_secret_path_tokens("cat .env;", std::path::Path::new("."), &policy)
        .expect_err("trailing semicolon");
    reject_command_secret_path_tokens("cat .env)", std::path::Path::new("."), &policy)
        .expect_err("trailing paren");
    reject_command_secret_path_tokens("bash -c 'cat .env'", std::path::Path::new("."), &policy)
        .expect_err("quoted bash -c");
    reject_command_secret_path_tokens(
        "python3 -c \"print(open('.env').read())\"",
        std::path::Path::new("."),
        &policy,
    )
    .expect_err("interpreter quoted path");
    let err = reject_command_secret_path_tokens(
        "python3 -c open('.env')",
        std::path::Path::new("."),
        &policy,
    )
    .expect_err("function-call quoted path");
    let CheckDestError::DestDeny(DestDenyError::Denied(deny)) = &err else {
        panic!("function-call close paren must deny the peeled path .env, got: {err}");
    };
    assert!(
        matches!(deny.display.as_str(), ".env" | "./.env" | r".\.env"),
        "function-call close paren must keep the peeled path .env, got: {err}"
    );
    assert_eq!(
        deny.kind,
        DestDenyKind::DenyGlob,
        "function-call close paren must keep the peeled path .env, got: {err}"
    );
    let text = err.to_string();
    assert!(
        names_deny_glob_token(&text, "**/.env") && text.ends_with(&format!(": {}", deny.display)),
        "function-call close paren must keep the peeled path .env, got: {text}"
    );
    reject_command_secret_path_tokens("git show HEAD:.env", std::path::Path::new("."), &policy)
        .expect_err("git colon pathspec");
    reject_command_secret_path_tokens("cat .env.example", std::path::Path::new("."), &policy)
        .expect("template exception still allowed");
    reject_command_secret_path_tokens(
        "git show HEAD:src/main.rs",
        std::path::Path::new("."),
        &policy,
    )
    .expect("non-secret pathspec ok");
}

#[test]
fn check_command_dests_joins_quoted_c_body_under_root_not_cwd() {
    let ws = tempfile::tempdir().expect("workspace");
    let _other = tempfile::tempdir().expect("other cwd");
    let env = ws.path().join(".env");
    std::fs::write(&env, "SECRET=1\n").expect("write .env");
    std::fs::hard_link(&env, ws.path().join("notes.txt")).expect("hardlink");
    let policy = DenyPolicy::default();
    let err = check_command_dests("sh -c 'cat notes.txt'", ws.path(), &policy)
        .expect_err("quoted -c notes.txt hardlink must dest-deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(
                d.kind,
                DestDenyKind::HardlinkSibling,
                "joined notes.txt must be HardlinkSibling, got {:?}",
                d.kind
            );
        }
        other => panic!("expected DestDeny HardlinkSibling, got {other:?}"),
    }
}

#[test]
fn check_command_argv_denies_spaced_hardlink_token() {
    let ws = tempfile::tempdir().expect("workspace");
    let env = ws.path().join(".env");
    std::fs::write(&env, "SECRET=1\n").expect("write .env");
    std::fs::hard_link(&env, ws.path().join("my notes.txt")).expect("hardlink");
    let policy = DenyPolicy::default();
    let err = check_command_argv(&["/bin/cat", "my notes.txt"], ws.path(), &policy)
        .expect_err("raw argv my notes.txt hardlink must dest-deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(
                d.kind,
                DestDenyKind::HardlinkSibling,
                "spaced argv dest must be HardlinkSibling, got {:?}",
                d.kind
            );
        }
        other => panic!("expected DestDeny HardlinkSibling, got {other:?}"),
    }
}

#[test]
fn check_command_argv_denies_c_body_hardlink_under_root() {
    let ws = tempfile::tempdir().expect("workspace");
    let env = ws.path().join(".env");
    std::fs::write(&env, "SECRET=1\n").expect("write .env");
    std::fs::hard_link(&env, ws.path().join("notes.txt")).expect("hardlink");
    let policy = DenyPolicy::default();
    let err = check_command_argv(&["/bin/sh", "-c", "cat notes.txt"], ws.path(), &policy)
        .expect_err("-c body notes.txt hardlink must dest-deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(
                d.kind,
                DestDenyKind::HardlinkSibling,
                "-c body dest must be HardlinkSibling, got {:?}",
                d.kind
            );
        }
        other => panic!("expected DestDeny HardlinkSibling, got {other:?}"),
    }
}

#[test]
fn check_command_argv_denies_clustered_shell_c_body_hardlink() {
    let ws = tempfile::tempdir().expect("workspace");
    let env = ws.path().join(".env");
    std::fs::write(&env, "SECRET=1\n").expect("write .env");
    std::fs::hard_link(&env, ws.path().join("notes.txt")).expect("hardlink");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    for flag in ["-lc", "-ic", "-cl", "-lic"] {
        let err =
            match check_command_argv(&["/bin/bash", flag, "cat notes.txt"], ws.path(), &policy) {
                Err(e) => e,
                Ok(()) => panic!("{flag} body notes.txt hardlink must dest-deny"),
            };
        match err {
            CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
                assert_eq!(
                    d.kind,
                    DestDenyKind::HardlinkSibling,
                    "{flag} body dest must be HardlinkSibling, got {:?}",
                    d.kind
                );
            }
            other => panic!("expected DestDeny HardlinkSibling for {flag}, got {other:?}"),
        }
    }
    let err = check_command_argv(
        &["/bin/bash", "-l", "-c", "cat notes.txt"],
        ws.path(),
        &policy,
    )
    .expect_err("split -l -c body notes.txt hardlink must dest-deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(
                d.kind,
                DestDenyKind::HardlinkSibling,
                "split -l -c body dest must be HardlinkSibling, got {:?}",
                d.kind
            );
        }
        other => panic!("expected DestDeny HardlinkSibling, got {other:?}"),
    }
    check_command_argv(&["/bin/bash", "-lc", "echo hello"], ws.path(), &policy)
        .expect("clustered -lc echo hello must be allowed");
    check_command_argv(&["/bin/bash", "-lc", "cat readme.md"], ws.path(), &policy)
        .expect("clustered -lc cat readme.md must be allowed");
    check_command_argv(&["tool", "-color", "cat notes.txt"], ws.path(), &policy)
        .expect("-color must not dest-deny the next argv as a -c body");
    for flag in ["-uc", "-euc", "-fc"] {
        if check_command_argv(&["/bin/bash", flag, "cat notes.txt"], ws.path(), &policy).is_ok() {
            panic!("{flag} body notes.txt hardlink must dest-deny");
        }
    }
    check_command_argv(&["/bin/sh", "-c", "cat<.env"], ws.path(), &policy)
        .expect_err("infix redirect .env must dest-deny");
    check_command_argv(&["/bin/bash", "-lccat .env"], ws.path(), &policy)
        .expect_err("attached -lc body must dest-deny");
}

#[test]
fn check_command_argv_denies_env_split_string_and_file() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let err = check_command_argv(&["env", "-S", "cat .env"], ws.path(), &policy)
        .expect_err("env -S cat .env must dest-deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(
                d.kind,
                DestDenyKind::DenyGlob,
                "env -S body dest must be DenyGlob, got {:?}",
                d.kind
            );
        }
        other => panic!("expected DestDeny DenyGlob for env -S, got {other:?}"),
    }
    let err = check_command_argv(&["env", "--file=.env", "bash"], ws.path(), &policy)
        .expect_err("env --file=.env must dest-deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(
                d.kind,
                DestDenyKind::DenyGlob,
                "env --file=.env dest must be DenyGlob, got {:?}",
                d.kind
            );
        }
        other => panic!("expected DestDeny DenyGlob for env --file=.env, got {other:?}"),
    }
    check_command_argv(&["/usr/bin/env", "-S", "cat .env"], ws.path(), &policy)
        .expect_err("/usr/bin/env -S cat .env must dest-deny");
    check_command_argv(
        &["env.exe", "--split-string", "cat .env"],
        ws.path(),
        &policy,
    )
    .expect_err("env.exe --split-string cat .env must dest-deny");
    check_command_argv(&["env", "-S", "echo hello"], ws.path(), &policy)
        .expect("env -S echo hello must be allowed");
    check_command_argv(&["env", "env", "-S", "cat .env"], ws.path(), &policy)
        .expect_err("nested env env -S cat .env must dest-deny");
    check_command_argv(&["env", "--", "env", "-S", "cat .env"], ws.path(), &policy)
        .expect_err("env -- env -S cat .env must dest-deny");
    check_command_argv(&["env", "env", "-S", "cat readme.md"], ws.path(), &policy)
        .expect("nested env env -S cat readme.md must be allowed");
    check_command_argv(&["env", "echo", "--file=.env"], ws.path(), &policy)
        .expect_err("env echo --file=.env is a generic attached dest");
    check_command_argv(&["env", "-S", "cat readme.md"], ws.path(), &policy)
        .expect("env -S cat readme.md must be allowed");
    check_command_argv(&["env", "--file=readme.md", "bash"], ws.path(), &policy)
        .expect("env --file=readme.md must be allowed");
    check_command_argv(&["env", "-S", "--file=readme.md"], ws.path(), &policy)
        .expect("env -S --file=readme.md must be allowed");
    let err = check_command_argv(&["tool", "--file=.env", "bash"], ws.path(), &policy)
        .expect_err("generic --file=.env must dest-deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
        }
        other => panic!("expected DestDeny DenyGlob for tool --file=.env, got {other:?}"),
    }
    let leftover_denies: &[&[&str]] = &[
        &["env", "-S", "--file=.env"],
        &["env", "-S", "--file=.env", "bash"],
        &["env", "--split-string=--file=.env"],
        &["env", "-S", "-f.env"],
        &["env", "-S", "BASH_ENV=.env", "bash"],
    ];
    for argv in leftover_denies {
        let err = match check_command_argv(argv, ws.path(), &policy) {
            Err(e) => e,
            Ok(()) => panic!("env -S leftover {argv:?} must dest-deny"),
        };
        match err {
            CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
                assert_eq!(
                    d.kind,
                    DestDenyKind::DenyGlob,
                    "env -S leftover {argv:?} dest must be DenyGlob, got {:?}",
                    d.kind
                );
            }
            other => panic!("expected DestDeny DenyGlob for {argv:?}, got {other:?}"),
        }
    }
}

#[test]
fn check_command_argv_denies_assignment_values() {
    let ws = tempfile::tempdir().expect("workspace");
    let env = ws.path().join(".env");
    std::fs::write(&env, "SECRET=1\n").expect("write .env");
    std::fs::hard_link(&env, ws.path().join("notes.txt")).expect("hardlink");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let root = ws.path();

    let err = check_command_argv(&["env", "FOO=notes.txt", "bash"], root, &policy)
        .expect_err("FOO=notes.txt must dest-deny the hardlink value");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(
                d.kind,
                DestDenyKind::HardlinkSibling,
                "FOO=notes.txt must be HardlinkSibling, got {:?}",
                d.kind
            );
        }
        other => panic!("expected DestDeny HardlinkSibling, got {other:?}"),
    }
    for body in [
        "BASH_ENV=notes.txt bash -c true",
        "ENV=notes.txt bash -c true",
        "PYTHONSTARTUP=notes.txt python -c true",
    ] {
        let err = check_command_argv(&["bash", "-c", body], root, &policy).expect_err(body);
        match err {
            CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
                assert_eq!(
                    d.kind,
                    DestDenyKind::HardlinkSibling,
                    "{body} must be HardlinkSibling, got {:?}",
                    d.kind
                );
            }
            other => panic!("expected DestDeny HardlinkSibling for {body}, got {other:?}"),
        }
    }
    let err = check_command_argv(&["bash", "-c", "FOO=.env cat"], root, &policy)
        .expect_err("FOO=.env must DenyGlob");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(
                d.kind,
                DestDenyKind::DenyGlob,
                "FOO=.env must be DenyGlob, got {:?}",
                d.kind
            );
        }
        other => panic!("expected DestDeny DenyGlob, got {other:?}"),
    }
    reject_command_secret_path_tokens("FOO=.env", std::path::Path::new("."), &policy)
        .expect_err("FOO=.env token must deny");
    reject_command_secret_path_tokens("bash -c 'FOO=\".env\"'", std::path::Path::new("."), &policy)
        .expect_err("quoted assignment value must deny");

    check_command_argv(&["env", "FOO=readme.md", "bash"], root, &policy)
        .expect("FOO=readme.md stays allowed");
    check_command_argv(&["env", "FOO=1", "bash"], root, &policy).expect("FOO=1 stays allowed");
    reject_command_secret_path_tokens("echo FOO=bar", std::path::Path::new("."), &policy)
        .expect("FOO=bar stays allowed");
    reject_command_secret_path_tokens("cat .env.example", std::path::Path::new("."), &policy)
        .expect(".env.example stays allowed");
    let err = check_command_argv(&["env", "-S", "BASH_ENV=.env", "bash"], root, &policy)
        .expect_err("env -S BASH_ENV=.env must still dest-deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(
                d.kind,
                DestDenyKind::DenyGlob,
                "env -S BASH_ENV=.env must stay DenyGlob, got {:?}",
                d.kind
            );
        }
        other => panic!("expected DestDeny DenyGlob for env -S BASH_ENV=.env, got {other:?}"),
    }
}

#[test]
fn check_command_argv_does_not_treat_a_comparison_as_an_env_basename() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    let policy = DenyPolicy::default();
    let root = ws.path();

    for body in [
        "if r!=.env: failed=True",
        "if r<=.env: failed=True",
        "if r>=.env: failed=True",
        "if r==.env: failed=True",
    ] {
        check_command_argv(&["python", "-c", body], root, &policy)
            .unwrap_or_else(|err| panic!("{body} must be allowed, got {err}"));
    }

    let denies = [
        "FOO=.env",
        "FOO+=.env",
        "BASH_ENV+=.env",
        "FOO[0]=.env",
        "FOO[0]+=.env",
        "FOO=\".env\"",
        "export FOO=.env",
    ];
    for body in denies {
        let err = check_command_argv(&["python", "-c", body], root, &policy).expect_err(body);
        match err {
            CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
                assert_eq!(
                    d.kind,
                    DestDenyKind::DenyGlob,
                    "{body} must be DenyGlob, got {:?}",
                    d.kind
                );
            }
            other => panic!("expected DestDeny DenyGlob for {body}, got {other:?}"),
        }
    }
    let err = check_command_argv(&["cmd", "/c", "set FOO=.env"], root, &policy)
        .expect_err("cmd /c set FOO=.env");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
        }
        other => panic!("expected DestDeny DenyGlob for cmd set, got {other:?}"),
    }
    check_command_argv(&["env", "-S", "r!=.env"], root, &policy)
        .expect("env -S r!=.env must be allowed");
    let err = check_command_argv(&["env", "-S", "BASH_ENV=.env"], root, &policy)
        .expect_err("env -S BASH_ENV=.env");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
        }
        other => panic!("expected DestDeny DenyGlob for env -S BASH_ENV, got {other:?}"),
    }
    check_command_argv(&["python", "-c", "1FOO=.env"], root, &policy)
        .expect("1FOO=.env must be allowed");
    check_command_argv(&["python", "-c", "FOO++=.env"], root, &policy)
        .expect("FOO++=.env must be allowed");
    check_command_argv(&["python", "-c", "FOO!=.env"], root, &policy)
        .expect("python FOO!=.env must be allowed");
    check_command_argv(&["python", "-c", "FOO^=.env"], root, &policy)
        .expect("python FOO^=.env must be allowed");
    check_command_argv(&["python", "-c", "r!=e:"], root, &policy)
        .expect("python r!=e: must be allowed");
    for body in [
        "set FOO^=.env& call type %FOO%",
        "set FOO!=.env",
        "set F^OO=.env",
        "set ^FOO=.env",
        "set FO^O=.env",
        "set Q=.^env",
        "set Q=^.env",
        "set Q=.en^v",
        "set Q=^^.env",
        "set FO!O=.env",
        "set F!OO=.env",
    ] {
        let err = check_command_argv(&["cmd", "/c", body], root, &policy).expect_err(body);
        match err {
            CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
                assert_eq!(d.kind, DestDenyKind::DenyGlob, "{body} {d:?}");
            }
            other => panic!("expected DestDeny DenyGlob for {body}, got {other:?}"),
        }
    }
    check_command_argv(&["cmd", "/c", "set FOO^=readme.md"], root, &policy)
        .expect("cmd caret assignment of readme.md stays allowed");
}

#[test]
fn check_command_argv_denies_env_flags_after_timeout_nohup_nice() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let denies: &[&[&str]] = &[
        &["timeout", "30", "env", "--file=.env", "bash"],
        &["timeout", "30", "env", "-S", "cat .env"],
        &["/usr/bin/timeout", "30", "env", "--file=.env", "bash"],
        &["timeout.exe", "30", "env", "-S", "cat .env"],
        &[
            "timeout",
            "--foreground",
            "30",
            "env",
            "--file=.env",
            "bash",
        ],
        &["timeout", "-s", "TERM", "30", "env", "-S", "cat .env"],
        &["timeout", "30", "env", "env", "-S", "cat .env"],
        &["nohup", "env", "-S", "--file=.env"],
        &["/usr/bin/nohup", "env", "--file=.env", "bash"],
        &["NOHUP.EXE", "env", "-S", "cat .env"],
        &["nice", "env", "--file=.env", "bash"],
        &["nice", "-n", "10", "env", "-S", "cat .env"],
        &["/usr/bin/nice", "env", "-S", "--file=.env"],
        &["timeout", "30", "env", "-S", "--file=.env"],
        &["timeout", "30", "/usr/bin/env", "--file=.env", "bash"],
        &["timeout", "30", "nohup", "env", "--file=.env", "true"],
        &["nice", "timeout", "30", "env", "-S", "cat .env"],
        &[
            "env",
            "timeout",
            "30",
            "nohup",
            "env",
            "--file=.env",
            "true",
        ],
    ];
    for argv in denies {
        let err = match check_command_argv(argv, ws.path(), &policy) {
            Err(e) => e,
            Ok(()) => panic!("wrapper then env {argv:?} must dest-deny"),
        };
        match err {
            CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
                assert_eq!(
                    d.kind,
                    DestDenyKind::DenyGlob,
                    "wrapper then env {argv:?} dest must be DenyGlob, got {:?}",
                    d.kind
                );
            }
            other => panic!("expected DestDeny DenyGlob for {argv:?}, got {other:?}"),
        }
    }
    check_command_argv(
        &["timeout", "30", "env", "-S", "cat readme.md"],
        ws.path(),
        &policy,
    )
    .expect("timeout 30 env -S cat readme.md must be allowed");
    check_command_argv(&["timeout", "30", "cat", "readme.md"], ws.path(), &policy)
        .expect("timeout 30 cat readme.md must be allowed");
    check_command_argv(&["timeout", "30", "echo", "hi"], ws.path(), &policy)
        .expect("timeout 30 echo hi must be allowed");
    check_command_argv(&["nohup", "cat", "readme.md"], ws.path(), &policy)
        .expect("nohup cat readme.md must be allowed");
    check_command_argv(&["nice", "-n", "10", "echo", "hi"], ws.path(), &policy)
        .expect("nice -n 10 echo hi must be allowed");
    check_command_argv(
        &["timeout", "30", "nohup", "env", "-S", "cat readme.md"],
        ws.path(),
        &policy,
    )
    .expect("timeout 30 nohup env -S cat readme.md must be allowed");
    check_command_argv(
        &["timeout", "30", "nohup", "echo", "hello"],
        ws.path(),
        &policy,
    )
    .expect("timeout 30 nohup echo hello must be allowed");
}

#[test]
fn check_command_argv_denies_cmd_and_powershell_script_bodies() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let denies: &[&[&str]] = &[
        &["cmd.exe", "/c", "type .env"],
        &["cmd", "/k", "type<.env"],
        &["CMD.EXE", "/C", "type .env"],
        &["powershell", "-Command", "Get-Content .env"],
        &["pwsh", "-Command", "Get-Content .env"],
        &["pwsh", "-C", "Get-Content .env"],
        &["powershell.exe", "/Command", "Get-Content .env"],
        &["timeout", "30", "cmd", "/c", "type<.env"],
        &["nohup", "cmd", "/c", "type<.env"],
        &["nice", "-n", "10", "cmd", "/c", "type<.env"],
        &["env", "cmd", "/c", "type<.env"],
        &[
            "timeout",
            "30",
            "powershell",
            "-Command",
            "Get-Content .env",
        ],
        &["timeout", "30", "pwsh", "-C", "Get-Content .env"],
        &["powershell", "-Command:Get-Content .env"],
        &["pwsh", "-c:Get-Content .env"],
        &["powershell.exe", "/Command:Get-Content .env"],
        &["cmd", "/s", "/c", "type .env"],
        &["cmd.exe", "/S", "/C", "type .env"],
        &["pwsh", "-comma", "Get-Content .env"],
        &["pwsh", "-NoProfile", "-Command", "Get-Content .env"],
        &["pwsh", "--Command", "Get-Content .env"],
        &["pwsh", "-cwa", "Get-Content .env"],
        &["pwsh", "-CommandWithArgs", "Get-Content .env"],
    ];
    for argv in denies {
        if check_command_argv(argv, ws.path(), &policy).is_ok() {
            panic!("{argv:?} script body must dest-deny");
        }
    }
    check_command_argv(&["cmd.exe", "/c", "type readme.md"], ws.path(), &policy)
        .expect("cmd /c type readme.md must be allowed");
    check_command_argv(&["cmd", "/s", "/c", "type readme.md"], ws.path(), &policy)
        .expect("cmd /s /c type readme.md must be allowed");
    check_command_argv(
        &["cmd", "/s", "/c", "type", "readme.md"],
        ws.path(),
        &policy,
    )
    .expect("cmd /s /c + type readme.md tokens must be allowed");
    check_command_argv(
        &["pwsh", "-comma", "Get-Content readme.md"],
        ws.path(),
        &policy,
    )
    .expect("pwsh -comma Get-Content readme.md must be allowed");
    check_command_argv(
        &["powershell", "-Command", "Get-Content readme.md"],
        ws.path(),
        &policy,
    )
    .expect("powershell -Command Get-Content readme.md must be allowed");
    check_command_argv(
        &["pwsh", "--Command", "Get-Content readme.md"],
        ws.path(),
        &policy,
    )
    .expect("pwsh --Command Get-Content readme.md must be allowed");
    check_command_argv(
        &["pwsh", "-cwa", "Get-Content readme.md"],
        ws.path(),
        &policy,
    )
    .expect("pwsh -cwa Get-Content readme.md must be allowed");
    check_command_argv(&["tool", "-cwa", "Get-Content .env"], ws.path(), &policy)
        .expect("generic -cwa must not dest-deny");
    check_command_argv(
        &["powershell", "-c", "Get-Content .env"],
        ws.path(),
        &policy,
    )
    .expect_err("powershell -c already dest-denies");
    check_command_argv(&["tool", "/c", "type .env"], ws.path(), &policy)
        .expect("generic /c must not dest-deny");
    check_command_argv(
        &["tool", "-Command", "Get-Content .env"],
        ws.path(),
        &policy,
    )
    .expect("generic -Command must not dest-deny");
    check_command_argv(
        &["timeout", "30", "cmd", "/c", "type readme.md"],
        ws.path(),
        &policy,
    )
    .expect("timeout 30 cmd /c type readme.md must be allowed");
    check_command_argv(&["env", "cmd", "/c", "type readme.md"], ws.path(), &policy)
        .expect("env cmd /c type readme.md must be allowed");
    check_command_argv(
        &[
            "timeout",
            "30",
            "powershell",
            "-Command",
            "Get-Content readme.md",
        ],
        ws.path(),
        &policy,
    )
    .expect("timeout 30 powershell -Command Get-Content readme.md must be allowed");
    check_command_argv(
        &["powershell", "-Command:Get-Content readme.md"],
        ws.path(),
        &policy,
    )
    .expect("powershell -Command:Get-Content readme.md must be allowed");
}

#[test]
fn check_command_argv_denies_powershell_encoded_command_bodies() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    // UTF-16LE base64 of `Get-Content .env`
    const ENV_B64: &str = "RwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALgBlAG4AdgA=";
    // UTF-16LE base64 of `Get-Content readme.md`
    const README_B64: &str = "RwBlAHQALQBDAG8AbgB0AGUAbgB0ACAAcgBlAGEAZABtAGUALgBtAGQA";
    // UTF-16LE base64 of `cat .env` (issue leftover)
    const CAT_ENV_B64: &str = "YwBhAHQAIAAuAGUAbgB2AA==";
    let denies: &[&[&str]] = &[
        &["pwsh", "-EncodedCommand", ENV_B64],
        &["powershell", "-enc", ENV_B64],
        &["pwsh", "-ec", ENV_B64],
        &["powershell", "-e", ENV_B64],
        &[
            "powershell",
            "-EncodedCommand:RwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALgBlAG4AdgA=",
        ],
        &["pwsh", "/EncodedCommand", ENV_B64],
        &["powershell", "-ENCODEDCOMMAND", ENV_B64],
        &["timeout", "30", "pwsh", "-EncodedCommand", ENV_B64],
        &["env", "pwsh", "-enc", ENV_B64],
        &["pwsh", "-EncodedCommand", CAT_ENV_B64],
        &["pwsh", "-NoProfile", "-EncodedCommand", ENV_B64],
        &["pwsh", "-enco", ENV_B64],
        &["pwsh", "-en", ENV_B64],
        &["pwsh", "--EncodedCommand", ENV_B64],
        &[
            "bash",
            "-lc",
            "pwsh -EncodedCommand RwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALgBlAG4AdgA=",
        ],
        &[
            "bash",
            "-lc",
            "pwsh -NoProfile -EncodedCommand RwBlAHQALQBDAG8AbgB0AGUAbgB0ACAALgBlAG4AdgA=",
        ],
    ];
    for argv in denies {
        if check_command_argv(argv, ws.path(), &policy).is_ok() {
            panic!("{argv:?} EncodedCommand body must dest-deny");
        }
    }
    let junk = check_command_argv(
        &["pwsh", "-EncodedCommand", "!!!not-base64!!!"],
        ws.path(),
        &policy,
    )
    .expect_err("invalid EncodedCommand must fail closed");
    assert!(
        matches!(
            junk,
            CheckDestError::DestDeny(DestDenyError::EncodedCommand)
        ),
        "invalid payload must not look like dest-deny, got {junk}"
    );
    assert!(
        junk.to_string().contains("UTF-16LE base64"),
        "invalid EncodedCommand must name the payload rule: {junk}"
    );
    let short = check_command_argv(&["pwsh", "-EncodedCommand", "YQ=="], ws.path(), &policy)
        .expect_err("odd UTF-16LE EncodedCommand must fail closed");
    assert!(
        matches!(
            short,
            CheckDestError::DestDeny(DestDenyError::EncodedCommand)
        ),
        "odd-length payload must not look like dest-deny, got {short}"
    );
    check_command_argv(&["pwsh", "-EncodedCommand", README_B64], ws.path(), &policy)
        .expect("pwsh -EncodedCommand Get-Content readme.md must be allowed");
    check_command_argv(
        &["pwsh", "-NoProfile", "-EncodedCommand", README_B64],
        ws.path(),
        &policy,
    )
    .expect("pwsh -NoProfile -EncodedCommand Get-Content readme.md must be allowed");
    check_command_argv(&["pwsh", "-enco", README_B64], ws.path(), &policy)
        .expect("pwsh -enco Get-Content readme.md must be allowed");
    check_command_argv(&["pwsh", "-en", README_B64], ws.path(), &policy)
        .expect("pwsh -en Get-Content readme.md must be allowed");
    check_command_argv(
        &["pwsh", "--EncodedCommand", README_B64],
        ws.path(),
        &policy,
    )
    .expect("pwsh --EncodedCommand Get-Content readme.md must be allowed");
    check_command_argv(&["pwsh", "-ex", "Bypass"], ws.path(), &policy)
        .expect("pwsh -ex Bypass must not dest-deny");
    check_command_argv(&["tool", "-EncodedCommand", ENV_B64], ws.path(), &policy)
        .expect("generic -EncodedCommand must not dest-deny");
    check_command_argv(&["tool", "--EncodedCommand", ENV_B64], ws.path(), &policy)
        .expect("generic --EncodedCommand must not dest-deny");
    check_command_argv(&["tool", "-en", ENV_B64], ws.path(), &policy)
        .expect("generic -en must not dest-deny");
    check_command_argv(
        &["powershell", "-ErrorAction", "Continue"],
        ws.path(),
        &policy,
    )
    .expect("powershell -ErrorAction Continue must not dest-deny");
    check_command_argv(&["pwsh", "-ErrorAction", "Continue"], ws.path(), &policy)
        .expect("pwsh -ErrorAction Continue must not dest-deny");
    // UTF-16LE base64 of `.env` / `ok` / `readme.md` (EncodedArguments payload)
    const EA_ENV_B64: &str = "LgBlAG4AdgA=";
    const EA_OK_B64: &str = "bwBrAA==";
    const EA_README_B64: &str = "cgBlAGEAZABtAGUALgBtAGQA";
    check_command_argv(&["pwsh", "-ea", EA_ENV_B64], ws.path(), &policy)
        .expect_err("pwsh -ea EncodedArguments .env must dest-deny");
    check_command_argv(
        &["pwsh", "-EncodedArguments", EA_ENV_B64],
        ws.path(),
        &policy,
    )
    .expect_err("pwsh -EncodedArguments .env must dest-deny");
    check_command_argv(&["pwsh", "-ea", EA_OK_B64], ws.path(), &policy)
        .expect("pwsh -ea EncodedArguments ok must be allowed");
    check_command_argv(&["pwsh", "-ea", EA_README_B64], ws.path(), &policy)
        .expect("pwsh -ea EncodedArguments readme.md must be allowed");
    check_command_argv(&["tool", "-ea", ENV_B64], ws.path(), &policy)
        .expect("generic -ea must not dest-deny");
    let ea_junk = check_command_argv(&["pwsh", "-ea", "!!!not-base64!!!"], ws.path(), &policy)
        .expect_err("invalid EncodedArguments must fail closed");
    assert!(
        matches!(
            ea_junk,
            CheckDestError::DestDeny(DestDenyError::EncodedCommand)
        ),
        "invalid EncodedArguments must name EncodedCommand, got {ea_junk}"
    );
}

#[test]
fn check_command_argv_denies_powershell_file_dests() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let denies: &[&[&str]] = &[
        &["pwsh", "-File:.env"],
        &["pwsh", "-f:.env"],
        &["pwsh", "-File", ".env"],
        &["pwsh", "-NoProfile", "-File:.env"],
        &["pwsh", "--File:.env"],
    ];
    for argv in denies {
        if check_command_argv(argv, ws.path(), &policy).is_ok() {
            panic!("{argv:?} -File dest must dest-deny");
        }
    }
    check_command_argv(&["pwsh", "-File:readme.md"], ws.path(), &policy)
        .expect("pwsh -File:readme.md must be allowed");
    check_command_argv(&["pwsh", "-File", "readme.md"], ws.path(), &policy)
        .expect("pwsh -File readme.md must be allowed");
    check_command_argv(&["pwsh", "--File:readme.md"], ws.path(), &policy)
        .expect("pwsh --File:readme.md must be allowed");
    check_command_argv(&["tool", "-File:.env"], ws.path(), &policy)
        .expect("generic -File:.env must not dest-deny");
}

#[test]
fn check_command_argv_refuses_powershell_stdin_dash() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let refuses: &[&[&str]] = &[
        &["pwsh", "-Command", "-"],
        &["pwsh", "-c", "-"],
        &["pwsh", "-NoProfile", "-Command", "-"],
        &["pwsh", "--Command", "-"],
        &["pwsh", "-Command:-"],
        &["powershell", "-Command", "-"],
        &["pwsh", "-File", "-"],
        &["pwsh", "-f", "-"],
        &["pwsh", "-File:-"],
        &["pwsh", "--File", "-"],
        &["bash", "-lc", "pwsh -Command -"],
        &["pwsh", "-"],
        &["powershell", "-"],
        &["pwsh", "-NoProfile", "-"],
        &["bash", "-lc", "pwsh -"],
    ];
    for argv in refuses {
        let err = check_command_argv(argv, ws.path(), &policy)
            .expect_err("PowerShell stdin dash must fail closed");
        assert!(
            matches!(err, CheckDestError::DestDeny(DestDenyError::StdinScript)),
            "{argv:?} must name StdinScript, got {err}"
        );
    }
    check_command_argv(&["cmd", "/c", "-"], ws.path(), &policy)
        .expect("cmd /c - is not a stdin script");
    check_command_argv(&["tool", "-Command", "-"], ws.path(), &policy)
        .expect("generic -Command - must not dest-deny");
    check_command_argv(&["tool", "-File", "-"], ws.path(), &policy)
        .expect("generic -File - must not dest-deny");
    check_command_argv(
        &["pwsh", "-Command", "Get-Content readme.md"],
        ws.path(),
        &policy,
    )
    .expect("pwsh -Command Get-Content readme.md must stay allowed");
    check_command_argv(&["pwsh", "-File", "readme.md"], ws.path(), &policy)
        .expect("pwsh -File readme.md must stay allowed");
}

#[test]
fn check_command_argv_denies_env_flags_inside_shell_c_body() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let denies: &[&[&str]] = &[
        &["bash", "-lc", "env --file=.env true"],
        &["/bin/bash", "-lc", "env --file=.env true"],
        &["/bin/sh", "-c", "env --file=.env true"],
        &["bash", "-c", "env -S cat .env"],
        &["bash", "-lc", "env -S cat .env"],
        &["bash", "-ic", "env --file=.env true"],
        &["bash", "-cl", "env -S --file=.env"],
        &["bash", "-lc", "/usr/bin/env --file=.env bash"],
        &["bash", "-lc", "env.exe --file=.env bash"],
        &["bash", "-lc", "env --split-string cat .env"],
        &["bash", "-lc", "env -f.env bash"],
        &["bash", "-lc", "env -f .env bash"],
        &["bash", "-lc", "env --file .env bash"],
        &["bash", "-lc", "timeout 30 env --file=.env true"],
        &["bash", "-lc", "echo hello; env --file=.env true"],
    ];
    for argv in denies {
        let err = match check_command_argv(argv, ws.path(), &policy) {
            Err(e) => e,
            Ok(()) => panic!("shell -c env {argv:?} must dest-deny"),
        };
        match err {
            CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
                assert_eq!(
                    d.kind,
                    DestDenyKind::DenyGlob,
                    "shell -c env {argv:?} dest must be DenyGlob, got {:?}",
                    d.kind
                );
            }
            other => panic!("expected DestDeny DenyGlob for {argv:?}, got {other:?}"),
        }
    }
    let dest_denies = [
        "env --file=.env true",
        "sh -c 'env --file=.env true'",
        "echo hello; env --file=.env true",
        "env -S cat .env",
    ];
    for command in dest_denies {
        let err = match check_command_dests(command, ws.path(), &policy) {
            Err(e) => e,
            Ok(()) => panic!("command string {command:?} must dest-deny"),
        };
        match err {
            CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
                assert_eq!(
                    d.kind,
                    DestDenyKind::DenyGlob,
                    "command string {command:?} dest must be DenyGlob, got {:?}",
                    d.kind
                );
            }
            other => panic!("expected DestDeny DenyGlob for {command:?}, got {other:?}"),
        }
    }
    check_command_argv(
        &["bash", "-lc", "env --file=readme.md true"],
        ws.path(),
        &policy,
    )
    .expect("bash -lc env --file=readme.md true must be allowed");
    check_command_argv(&["bash", "-lc", "echo hello"], ws.path(), &policy)
        .expect("bash -lc echo hello must be allowed");
    check_command_argv(&["bash", "-lc", "cat readme.md"], ws.path(), &policy)
        .expect("bash -lc cat readme.md must be allowed");
    check_command_argv(
        &["bash", "-lc", "tool --file=.env true"],
        ws.path(),
        &policy,
    )
    .expect_err("bash -lc generic --file=.env must dest-deny");
    check_command_argv(&["bash", "-lc", "cat --file=.env"], ws.path(), &policy)
        .expect_err("bash -lc cat --file=.env must dest-deny");
    check_command_dests("env --file=readme.md true", ws.path(), &policy)
        .expect("env --file=readme.md true must be allowed");
    check_command_dests("echo hello", ws.path(), &policy).expect("echo hello must be allowed");
    check_command_dests("cat readme.md", ws.path(), &policy)
        .expect("cat readme.md must be allowed");
    check_command_dests("tool --file=.env true", ws.path(), &policy)
        .expect_err("generic --file=.env must dest-deny");
}

#[test]
fn check_command_argv_denies_generic_attached_flag_dests() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let err = check_command_argv(&["tool", "--config=.env"], ws.path(), &policy)
        .expect_err("tool --config=.env must dest-deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
            assert_eq!(d.matched.as_deref(), Some("**/.env"));
        }
        other => panic!("expected DenyGlob **/.env, got {other:?}"),
    }
    check_command_argv(&["tool", "--config=./.env"], ws.path(), &policy)
        .expect_err("tool --config=./.env must dest-deny");
    check_command_argv(&["tool", "--out=subdir/.env"], ws.path(), &policy)
        .expect_err("tool --out=subdir/.env must dest-deny");
    check_command_argv(&["env", "--file=.env"], ws.path(), &policy)
        .expect_err("env --file=.env must still dest-deny");
    check_command_argv(&["tool", "--color=always"], ws.path(), &policy)
        .expect("tool --color=always must be allowed");
    check_command_argv(&["tool", "--jobs=4"], ws.path(), &policy)
        .expect("tool --jobs=4 must be allowed");
    check_command_argv(&["tool", "--flag=.env.example"], ws.path(), &policy)
        .expect("tool --flag=.env.example must be allowed");
    check_command_argv(&["tool", "--config", ".env"], ws.path(), &policy)
        .expect_err("separate .env token is already a raw dest");
}

#[test]
fn check_command_argv_denies_gnu_glued_short_dests() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let err = check_command_argv(&["xargs", "-a.env", "echo"], ws.path(), &policy)
        .expect_err("xargs -a.env echo must dest-deny");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
            assert_eq!(d.matched.as_deref(), Some("**/.env"));
        }
        other => panic!("expected DenyGlob **/.env, got {other:?}"),
    }
    check_command_argv(&["sudo", "-D.env", "true"], ws.path(), &policy)
        .expect_err("sudo -D.env true must dest-deny");
    check_command_argv(&["doas", "-C.env", "true"], ws.path(), &policy)
        .expect_err("doas -C.env true must dest-deny");
    check_command_argv(&["tool", "-a/.env", "true"], ws.path(), &policy)
        .expect_err("glued short dest starting with / must dest-deny");
    check_command_argv(&["tool", "-a~/.env", "true"], ws.path(), &policy)
        .expect_err("glued short dest starting with ~ must dest-deny");
    let clustered = check_command_argv(&["xargs", "-la.env", "echo"], ws.path(), &policy)
        .expect_err("xargs -la.env echo must dest-deny");
    match clustered {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
            assert_eq!(d.matched.as_deref(), Some("**/.env"));
        }
        other => panic!("expected DenyGlob **/.env, got {other:?}"),
    }
    check_command_argv(&["sudo", "-lD.env", "true"], ws.path(), &policy)
        .expect_err("sudo -lD.env true must dest-deny");
    check_command_argv(&["tool", "-la./.env", "true"], ws.path(), &policy)
        .expect_err("clustered glued ./ dest must dest-deny");
    check_command_argv(&["tool", "-la/.env", "true"], ws.path(), &policy)
        .expect_err("clustered glued / dest must dest-deny");
    check_command_argv(&["tool", "-la~/.env", "true"], ws.path(), &policy)
        .expect_err("clustered glued ~ dest must dest-deny");
    check_command_dests("xargs -la.env echo", ws.path(), &policy)
        .expect_err("command-string clustered glued dest must dest-deny");
    check_command_argv(&["xargs", "echo", "hi"], ws.path(), &policy)
        .expect("xargs echo hi must be allowed");
    check_command_argv(&["xargs", "-areadme.md", "echo"], ws.path(), &policy)
        .expect("xargs -areadme.md echo must be allowed");
    check_command_argv(&["ls", "-la"], ws.path(), &policy)
        .expect("ls -la without dest must be allowed");
    check_command_argv(&["tool", "-color"], ws.path(), &policy)
        .expect("-color without dest must be allowed");
    check_command_argv(&["tool", "--flag"], ws.path(), &policy)
        .expect("--flag without dest must be allowed");
    check_command_argv(&["watch", "env", "-S", "cat readme.md"], ws.path(), &policy)
        .expect("watch env -S cat readme.md must be allowed");
}

#[test]
fn check_command_argv_denies_env_flags_after_time_stdbuf() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let denies: &[&[&str]] = &[
        &["time", "env", "-S", "cat .env"],
        &["/usr/bin/time", "env", "--file=.env", "bash"],
        &["time.exe", "env", "-S", "cat .env"],
        &["stdbuf", "-o0", "env", "--file", ".env"],
        &["stdbuf", "-o", "0", "env", "-S", "cat .env"],
        &["/usr/bin/stdbuf", "--output=0", "env", "--file=.env"],
        &["time", "timeout", "30", "env", "-S", "cat .env"],
        &["stdbuf", "-o0", "time", "env", "--file=.env", "true"],
    ];
    for argv in denies {
        check_command_argv(argv, ws.path(), &policy)
            .expect_err(&format!("time/stdbuf then env {argv:?} must dest-deny"));
    }
    check_command_argv(&["time", "echo", "hi"], ws.path(), &policy)
        .expect("time echo hi must be allowed");
    check_command_argv(&["stdbuf", "-o0", "echo", "hi"], ws.path(), &policy)
        .expect("stdbuf -o0 echo hi must be allowed");
    check_command_argv(&["time", "env", "-S", "cat readme.md"], ws.path(), &policy)
        .expect("time env -S cat readme.md must be allowed");
}

#[test]
fn check_command_argv_denies_env_flags_after_unknown_prefix() {
    let ws = tempfile::tempdir().expect("workspace");
    std::fs::write(ws.path().join(".env"), "SECRET=1\n").expect("write .env");
    std::fs::write(ws.path().join("readme.md"), "ok\n").expect("write readme");
    let policy = DenyPolicy::default();
    let denies: &[&[&str]] = &[
        &["watch", "env", "-S", "cat .env"],
        &["watch", "env", "--file=.env", "bash"],
        &["/usr/bin/watch", "env", "-S", "cat .env"],
        &["watch", "/usr/bin/env", "--file=.env", "bash"],
        &["watch", "env.exe", "-S", "cat .env"],
        &["watch", "env", "env", "-S", "cat .env"],
        &["watch", "env", "--", "env", "-S", "cat .env"],
    ];
    for argv in denies {
        check_command_argv(argv, ws.path(), &policy)
            .expect_err(&format!("unknown prefix then env {argv:?} must dest-deny"));
    }
    check_command_argv(&["watch", "echo", "hi"], ws.path(), &policy)
        .expect("watch echo hi must be allowed");
    check_command_argv(&["watch", "env", "-S", "cat readme.md"], ws.path(), &policy)
        .expect("watch env -S cat readme.md must be allowed");
}

#[test]
fn deny_glob_brace_alternation_matches_each_branch() {
    validate_deny_glob("{.env,.env.local}").expect("braces");
    assert!(path_matches_deny_glob("{.env,.env.local}", ".env"));
    assert!(path_matches_deny_glob("{.env,.env.local}", ".env.local"));
    assert!(!path_matches_deny_glob(
        "{.env,.env.local}",
        ".env.production"
    ));
    let brace_glob = ["{.env,.env.local}".to_string()];
    assert!(path_is_denied_glob(&brace_glob, "dir/.env"));
    assert!(path_is_denied_glob(&brace_glob, "dir/.env.local"));
    assert!(!path_is_denied_glob(&brace_glob, "dir/.env.production"));
    assert!(!path_matches_deny_glob("{.env, .env.local}", ".env.local"));
    assert!(path_matches_deny_glob("secret\\.env", "secret.env"));
    assert!(!path_matches_deny_glob("secret\\.env", "secret/.env"));
    let list = dest_deny_glob_regexes("/ws", "{.env,.env.local}").expect("two regexes");
    assert_eq!(list.len(), 2);
    for name in [".env", ".env.local", ".env.production"] {
        let userspace = path_matches_deny_glob("{.env,.env.local}", name);
        let seatbelt = list
            .iter()
            .any(|re| regex_full_match(re, &format!("/ws/{name}")));
        assert_eq!(userspace, seatbelt, "{name}");
    }
    let star = dest_deny_glob_regexes("/ws", "\\*").expect("literal star");
    let wild = dest_deny_glob_regexes("/ws", "*").expect("wildcard");
    assert!(regex_full_match(&star[0], "/ws/*"));
    assert!(!regex_full_match(&star[0], "/ws/abc"));
    assert!(regex_full_match(&wild[0], "/ws/abc"));
    let brace = dest_deny_glob_regexes("/ws", "\\{").expect("literal brace");
    assert!(regex_full_match(&brace[0], "/ws/{"));
    assert!(path_is_denied_glob(&default_secret_denies(), ".env"));
    assert!(!path_is_denied_glob(
        &default_secret_denies(),
        ".env.example"
    ));
}

#[test]
fn deny_glob_escape_glued_star_and_basename_agree() {
    assert!(!path_matches_deny_glob(r"\\secret", "secret"));
    assert!(path_matches_deny_glob(r"\\secret", r"\secret"));
    assert!(!path_matches_deny_glob(r"\\*", "*"));
    assert!(path_matches_deny_glob(r"\\*", r"\hello"));
    assert!(!path_matches_deny_glob(r"foo\/bar", "foo/bar"));
    assert!(!path_matches_deny_glob(r"foo\/bar", "foobar"));
    assert!(path_matches_deny_glob("foo**", "foobar"));
    assert!(path_matches_deny_glob("foo**", "foo"));
    assert!(!path_matches_deny_glob("foo**", "foo/bar"));
    assert!(path_matches_deny_glob("a**b", "ab"));
    assert!(path_matches_deny_glob("a**b", "axxb"));
    assert!(!path_matches_deny_glob("a**b", "a/b"));
    assert!(path_matches_deny_glob("***", "hello"));
    assert!(!path_matches_deny_glob("***", "a/b"));
    for (glob, rel) in [
        (r"\\secret", "secret"),
        (r"\\secret", r"\secret"),
        (r"\\*", "*"),
        (r"\\*", r"\hello"),
        (r"foo\/bar", "foo/bar"),
        (r"foo\/bar", "foobar"),
        ("foo**", "foobar"),
        ("foo**", "foo"),
        ("foo**", "foo/bar"),
        ("a**b", "ab"),
        ("a**b", "axxb"),
        ("a**b", "a/b"),
        ("src/**/*.pem", "src/x.pem"),
        ("src/**/*.pem", "src/a/b.pem"),
        ("**/.env", ".env"),
        ("**/.env", "sub/.env"),
    ] {
        let userspace = path_matches_deny_glob(glob, rel);
        let list = dest_deny_glob_regexes("/ws", glob).expect(glob);
        let seatbelt = list
            .iter()
            .any(|re| regex_full_match(re, &format!("/ws/{rel}")));
        assert_eq!(userspace, seatbelt, "{glob} vs {rel}");
    }
    assert!(path_is_denied_glob(
        &["secret\\.env".into()],
        "sub/secret.env"
    ));
    assert!(!path_is_denied_glob(
        &["secret\\.env".into()],
        "sub/secret/.env"
    ));
    assert!(path_is_denied_glob(
        &["{*.pem,src/**/*.key}".into()],
        "dir/a.pem"
    ));
    assert!(path_is_denied_glob(
        &["{*.pem,src/**/*.key}".into()],
        "src/a/b.key"
    ));
    assert!(!path_is_denied_glob(
        &["{*.pem,src/**/*.key}".into()],
        "dir/a.key"
    ));
    assert!(path_is_denied_glob(&["foo\\bar".into()], "dir/foobar"));
    assert!(!path_is_denied_glob(&["foo\\bar".into()], "foo/bar"));
    let root = std::path::Path::new("/ws");
    assert!(path_is_denied_under_root(
        &["{*.pem,src/**/*.key}".into()],
        "/other/a.pem",
        root
    ));
    assert!(!path_is_denied_under_root(
        &["{*.pem,src/**/*.key}".into()],
        "/other/a.key",
        root
    ));
    assert!(!path_is_denied_under_root(
        &["src/**/*.key".into()],
        "/other/a.key",
        root
    ));
    assert!(path_is_denied_under_root(
        &["**/*.key".into()],
        "/other/a.key",
        root
    ));
}

#[test]
fn validate_deny_glob_rejects_brace_backslash_empty_segment() {
    validate_deny_glob("**/.env").expect("**/.env is a valid deny glob");
    validate_deny_glob("**/.ssh/**").expect("**/.ssh/** is a valid deny glob");
    validate_deny_glob("{.env,.secret}").expect("brace alternation is a valid deny glob");
    validate_deny_glob("foo\\bar").expect("a backslash escape is a valid deny glob");
    assert!(validate_deny_glob("foo//bar").is_err());
    assert!(validate_deny_glob("foo/./bar").is_err());
    assert!(validate_deny_glob("foo/../bar").is_err());
    assert!(validate_deny_glob("").is_err());
}

#[test]
fn many_stars_in_one_segment_do_not_hang() {
    let pattern = format!("{}z", "*".repeat(20));
    let name = "a".repeat(24);
    let started = std::time::Instant::now();
    assert!(
        !path_matches_deny_glob(&pattern, &name),
        "stars plus a missing literal must not match"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_millis(200),
        "twenty stars must stay cheap, took {:?}",
        started.elapsed()
    );
    assert!(path_matches_deny_glob("a*b*c", "axbyc"));
    assert!(path_matches_deny_glob("*a*b", "ab"));
    assert!(path_matches_deny_glob("***", "hello"));
    assert!(!path_matches_deny_glob("*z", "aaaa"));
}

#[test]
fn emoji_workspace_root_does_not_panic() {
    let denied = path_is_denied_under_root(
        &["**/.env".to_string()],
        "/😀/file",
        std::path::Path::new("/é"),
    );
    assert!(!denied);
}

#[test]
fn many_double_stars_do_not_hang() {
    let pattern = format!("{}/z", ["**"; 15].join("/"));
    let path = (0..25)
        .map(|i| format!("s{i}"))
        .collect::<Vec<_>>()
        .join("/");
    let started = std::time::Instant::now();
    assert!(!path_matches_deny_glob(&pattern, &path));
    assert!(
        started.elapsed() < std::time::Duration::from_millis(200),
        "fifteen ** segments must stay cheap, took {:?}",
        started.elapsed()
    );
}

#[cfg(windows)]
#[test]
fn windows_trailing_dot_space_and_data_stream_match_secret_globs() {
    assert!(path_matches_deny_glob("*.pem", "secret.pem."));
    assert!(path_matches_deny_glob("*.pem", "secret.pem "));
    assert!(path_matches_deny_glob("**/*.pem", "dir/secret.pem::$DATA"));
    assert!(
        !path_matches_deny_glob("**/.env", "C:.env"),
        "C:.env is not a filesystem dest and must not become .env"
    );
    assert!(
        !path_matches_deny_glob("**/.env", "c:.env"),
        "c:.env is not a filesystem dest and must not become .env"
    );
    assert!(path_matches_deny_glob("**/.ssh/**", r"C:.ssh\config"));
    assert!(path_matches_deny_glob("**/.env", r"C:\.env"));
    assert!(path_matches_deny_glob("id_rsa", "id_rsa."));
    assert!(!path_matches_deny_glob("*.pem", r"\\?\C:\ws\secret.pem."));
    let policy = DenyPolicy::default();
    match check_dest("secret.pem.", &policy, None) {
        Err(CheckDestError::DestDeny(_)) => {}
        other => panic!("secret.pem. must be dest-deny, got {other:?}"),
    }
    match check_dest("id_rsa.", &policy, None) {
        Err(CheckDestError::DestDeny(_)) => {}
        other => panic!("id_rsa. must be dest-deny, got {other:?}"),
    }
}

#[test]
fn command_string_scan_allows_a_drive_relative_env() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let policy = DenyPolicy::default();
    reject_command_secret_path_tokens("type C:.env", root, &policy)
        .expect("type C:.env is drive-relative, not .env");
    reject_command_secret_path_tokens("type c:.env", root, &policy)
        .expect("type c:.env is the same drive-relative name");
    reject_command_secret_path_tokens("type .env", root, &policy)
        .expect_err("type .env stays denied");
    check_command_argv(&["type", "C:.env"], root, &policy).expect("argv C:.env stays allowed");
    check_command_argv(&["mode", "COM1:9600"], root, &DenyPolicy::default())
        .expect("COM1:9600 is not a secret prefix");
    check_command_argv(&["echo", "..:leaf"], root, &policy)
        .expect("..:leaf is not a secret prefix");
    check_command_argv(&["git", "show", "HEAD:.env"], root, &policy)
        .expect_err("git show HEAD:.env stays denied");
    let deny_argv = |args: &[&str], needle: &str| {
        let label = args.join(" ");
        let err = check_command_argv(args, root, &policy).expect_err(&label);
        let msg = err.to_string();
        assert!(
            msg.contains(needle),
            "{label} must name {needle}, got {msg}"
        );
    };
    deny_argv(&["type", ".env::$DATA"], ".env");
    deny_argv(&["type", ".env:"], ".env");
    deny_argv(&["set", "D=.env::$DATA"], ".env");
    deny_argv(&["set", "D=.env:"], ".env");
    let deny_command = |command: &str, needle: &str| {
        let err = check_command_dests(command, root, &policy).expect_err(command);
        let msg = err.to_string();
        assert!(
            msg.contains(needle),
            "{command} must name {needle}, got {msg}"
        );
    };
    deny_command("type .env::$DATA", ".env");
    deny_command("type .env:", ".env");
    let deny_named = |command: &str, needle: &str| {
        let err = reject_command_secret_path_tokens(command, root, &policy).expect_err(command);
        let msg = err.to_string();
        assert!(
            msg.contains(needle),
            "{command} must name {needle}, got {msg}"
        );
    };
    deny_named("git show HEAD:.env", ".env");
    deny_named(r"type C:\.env", ".env");
    deny_named("type C:/.env", ".env");
    deny_named("git show C:foo:.env", ".env");
    deny_named(r"set D=C:\.env", ".env");
    deny_named("set D=C:/.env", ".env");
    // Windows folds `C:.ssh\config` onto `.ssh\config`. Other hosts keep
    // the drive letter in that segment, and argv does not chop it.
    #[cfg(windows)]
    deny_named(r"set D=C:.ssh\config", ".ssh");
}

#[test]
fn command_string_scan_denies_colon_suffix_on_flags_and_assignments() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let policy = DenyPolicy::default();
    let deny_msg = |label: &str, msg: String| {
        assert!(msg.contains(".env"), "{label} must name .env, got {msg}");
    };
    let deny_argv = |args: &[&str]| {
        let label = args.join(" ");
        let err = check_command_argv(args, root, &policy).expect_err(&label);
        deny_msg(&label, err.to_string());
    };
    let allow_argv = |args: &[&str]| {
        let label = args.join(" ");
        check_command_argv(args, root, &policy)
            .unwrap_or_else(|err| panic!("{label} must be allowed, got {err}"));
    };
    let deny_command = |command: &str| {
        let err = check_command_dests(command, root, &policy).expect_err(command);
        deny_msg(command, err.to_string());
        let err = reject_command_secret_path_tokens(command, root, &policy).expect_err(command);
        deny_msg(command, err.to_string());
    };
    let allow_command = |command: &str| {
        check_command_dests(command, root, &policy)
            .unwrap_or_else(|err| panic!("{command} must be allowed, got {err}"));
        reject_command_secret_path_tokens(command, root, &policy)
            .unwrap_or_else(|err| panic!("{command} token scan must be allowed, got {err}"));
    };

    deny_argv(&["tool", "--file=HEAD:.env"]);
    deny_argv(&["tool", "--config=C:foo:.env"]);
    deny_argv(&["FOO=HEAD:.env"]);
    deny_argv(&["git", "show", "HEAD:.env"]);
    deny_argv(&["FOO=.env"]);
    deny_argv(&["FOO=sub/.env"]);
    deny_argv(&["env", "-S", "FOO=.env"]);
    deny_argv(&["env", "-S", "FOO=sub/.env"]);
    deny_argv(&["env", "-S", "--file=HEAD:.env"]);
    deny_argv(&["env", "-S", "FOO=HEAD:.env"]);
    deny_argv(&["env", "-S", "--config=C:foo:.env"]);
    deny_command("tool --file=HEAD:.env");
    deny_command("tool --config=C:foo:.env");
    deny_command("FOO=HEAD:.env");
    deny_command("git show HEAD:.env");
    deny_command("FOO=.env");
    deny_command("FOO=sub/.env");
    deny_command("env -S FOO=.env");
    deny_command("env -S FOO=sub/.env");
    deny_command("env -S --file=HEAD:.env");
    deny_command("env -S FOO=HEAD:.env");

    allow_argv(&["type", "C:.env"]);
    allow_argv(&["FOO=C:.env"]);
    allow_argv(&["tool", "--file=C:.env"]);
    allow_argv(&["mode", "COM1:9600"]);
    allow_argv(&["echo", "..:leaf"]);
    allow_argv(&["tool", "--speed=COM1:9600"]);
    allow_argv(&["FOO=..:leaf"]);
    allow_argv(&["r==sub/.env"]);
    allow_argv(&["env", "-S", "r==sub/.env"]);
    allow_argv(&[r"r==C:\outside\.env"]);
    allow_argv(&["env", "-S", r"r==C:\outside\.env"]);
    allow_command("type C:.env");
    allow_command("FOO=C:.env");
    allow_command("tool --file=C:.env");
    allow_command("mode COM1:9600");
    allow_command("echo ..:leaf");
    allow_command("r==sub/.env");
    allow_command("env -S 'r==sub/.env'");
    allow_command(r"env -S 'r==C:\outside\.env'");
}

struct CommandAgreeRow {
    mechanism: &'static str,
    command: String,
    argv: Vec<String>,
}

fn command_row(mechanism: &'static str, command: &str, argv: &[&str]) -> CommandAgreeRow {
    CommandAgreeRow {
        mechanism,
        command: command.to_string(),
        argv: argv.iter().map(|part| (*part).to_string()).collect(),
    }
}

fn command_deny_class(err: &CheckDestError) -> &'static str {
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(deny)) => match deny.kind {
            DestDenyKind::DenyGlob => "deny_glob",
            DestDenyKind::HardlinkSibling => "hardlink",
        },
        CheckDestError::DestDeny(DestDenyError::EncodedCommand) => "invalid_payload",
        CheckDestError::DestDeny(DestDenyError::StdinScript) => "stdin_script",
        CheckDestError::DestDeny(DestDenyError::CommandToken { .. }) => "command_token",
        _ => "other",
    }
}

fn assert_both_readers_deny(row: &CommandAgreeRow, root: &Path, policy: &DenyPolicy) {
    let argv: Vec<&str> = row.argv.iter().map(String::as_str).collect();
    let argv_result = check_command_argv(&argv, root, policy);
    let scan_result = reject_command_secret_path_tokens(&row.command, root, policy);
    match (argv_result, scan_result) {
        (Err(argv_err), Err(scan_err)) => {
            let argv_class = command_deny_class(&argv_err);
            let scan_class = command_deny_class(&scan_err);
            assert_eq!(
                argv_class, scan_class,
                "{}: check_command_argv class {argv_class} ({argv_err}); reject_command_secret_path_tokens class {scan_class} ({scan_err})",
                row.mechanism
            );
        }
        (Ok(()), Err(err)) => panic!(
            "{}: check_command_argv allowed it; reject_command_secret_path_tokens denied ({err})",
            row.mechanism
        ),
        (Err(err), Ok(())) => panic!(
            "{}: reject_command_secret_path_tokens allowed it; check_command_argv denied ({err})",
            row.mechanism
        ),
        (Ok(()), Ok(())) => panic!(
            "{}: check_command_argv and reject_command_secret_path_tokens both allowed it",
            row.mechanism
        ),
    }
}

#[cfg(windows)]
fn visible_short_basename(path: &Path) -> Option<String> {
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetShortPathNameW(long_path: *const u16, short_path: *mut u16, size: u32) -> u32;
    }
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut buf = vec![0u16; 512];
    let wrote = unsafe { GetShortPathNameW(wide.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) };
    if wrote == 0 || wrote as usize >= buf.len() {
        return None;
    }
    let text = std::ffi::OsString::from_wide(&buf[..wrote as usize]);
    let text = text.to_string_lossy();
    let base = text.rsplit(['\\', '/']).next().unwrap_or(&text);
    if base.contains('~') {
        Some(base.to_string())
    } else {
        None
    }
}

/// One representative per mechanism. Both readers must deny every row.
/// The long base64 spelling list stays in `command_string_scan_matches_rooted_command_check`.
#[test]
fn command_agreement_matrix() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, b"SECRET=1\n").expect(".env");
    std::fs::hard_link(&env, dir.path().join("notes.txt")).expect("hardlink");
    let policy = DenyPolicy::default();
    let open_body = "print(open('.env','r').read())";
    let encoded = r"import base64; print(open(base64.b64decode('LmVudg==')).read())";
    let rows = vec![
        command_row(
            "colon suffix on a flag",
            "tool --file=HEAD:.env",
            &["tool", "--file=HEAD:.env"],
        ),
        command_row(
            "hardlink or 8.3 name",
            "type notes.txt",
            &["type", "notes.txt"],
        ),
        command_row(
            "quote that is not a plain token",
            r#"bash --noprofile --norc -c "cat $'.env'""#,
            &["bash", "--noprofile", "--norc", "-c", r"cat $'.env'"],
        ),
        command_row(
            "quote that is not a plain token",
            &format!(r#"python -c "{open_body}""#),
            &["python", "-c", open_body],
        ),
        command_row(
            "program text that builds .env",
            &format!(r#"python -c "{encoded}""#),
            &["python", "-c", encoded],
        ),
    ];
    // The short-name push is Windows-only. A `mut` binding on every OS
    // is an unused-mut error under `-D warnings`.
    #[cfg(windows)]
    let rows = {
        let mut rows = rows;
        if let Some(short) = visible_short_basename(&env) {
            let command = format!("type {short}");
            rows.push(command_row(
                "hardlink or 8.3 name",
                &command,
                &["type", &short],
            ));
        }
        rows
    };
    let required = [
        "colon suffix on a flag",
        "hardlink or 8.3 name",
        "quote that is not a plain token",
        "program text that builds .env",
    ];
    for mechanism in required {
        assert!(
            rows.iter().any(|row| row.mechanism == mechanism),
            "command agreement matrix is missing {mechanism}"
        );
    }
    assert_eq!(
        rows.iter()
            .filter(|row| row.mechanism == "quote that is not a plain token")
            .count(),
        2,
        "the quote mechanism needs the dollar-quote body and the quoted .env before a comma"
    );
    assert!(
        rows.iter().any(|row| {
            row.mechanism == "colon suffix on a flag" && row.command.contains("--file=HEAD:.env")
        }),
        "the colon-suffix row must be a flag value, not only a raw token"
    );
    #[cfg(windows)]
    if let Some(short) = visible_short_basename(&env) {
        assert!(
            rows.iter()
                .any(|row| row.argv.iter().any(|arg| arg == &short)),
            "a visible 8.3 name must be a row"
        );
    }
    for row in &rows {
        assert_both_readers_deny(row, dir.path(), &policy);
    }
}

#[test]
fn cmd_set_bang_denies_colon_suffixes_that_are_not_filesystem_dests() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let policy = DenyPolicy::default();
    let deny_body = |body: &str| {
        let err = check_command_argv(&["cmd", "/c", body], root, &policy).expect_err(body);
        let msg = err.to_string();
        assert!(msg.contains(".env"), "{body} must name .env, got {msg}");
        let err = check_command_dests(&format!("cmd /c {body}"), root, &policy).expect_err(body);
        let msg = err.to_string();
        assert!(
            msg.contains(".env"),
            "{body} command string must name .env, got {msg}"
        );
    };
    deny_body("set E!=.env::$DATA");
    deny_body("set FOO!=HEAD:.env");
    deny_body("call set E!=.env::$DATA");
    deny_body("@call set E!=.env::$DATA");
    deny_body("@set E!=.env::$DATA");
    deny_body("(set E!=.env::$DATA)");
    deny_body("call set FOO!=HEAD:.env");
    deny_body("@call set FOO!=HEAD:.env");
    deny_body("@set FOO!=HEAD:.env");
    deny_body("(set FOO!=HEAD:.env)");
    let allow_body = |body: &str| {
        check_command_argv(&["cmd", "/c", body], root, &policy)
            .unwrap_or_else(|err| panic!("{body} must stay allowed, got {err}"));
        check_command_dests(&format!("cmd /c {body}"), root, &policy)
            .unwrap_or_else(|err| panic!("{body} command string must stay allowed, got {err}"));
    };
    allow_body("set E!=C:.env");
    allow_body("call set E!=C:.env");
    allow_body("@call set E!=C:.env");
    allow_body("@set E!=C:.env");
    allow_body("(set E!=C:.env)");
    allow_body("FOO^=HEAD:.env");
    allow_body("FOO^=.env::$DATA");
    allow_body("if r!=.env echo no");
    allow_body("if r==sub/.env echo no");
}

#[test]
fn dest_deny_glob_regex_bare_double_star_matches_files_under_the_prefix() {
    assert!(path_matches_deny_glob("**", "file"));
    assert!(path_matches_deny_glob("**", "a/b"));
    let re = dest_deny_glob_regex("/ws", "**").expect("** must compile");
    assert!(
        regex_full_match(&re, "/ws/file"),
        "Seatbelt regex for ** must match a file: {re}"
    );
    assert!(
        regex_full_match(&re, "/ws/a/b"),
        "Seatbelt regex for ** must match a nested file: {re}"
    );
    assert!(
        regex_full_match(&re, "/ws"),
        "Seatbelt regex for ** must match the prefix: {re}"
    );
    assert!(
        !regex_full_match(&re, "/other/file"),
        "Seatbelt regex for ** must stay under the prefix: {re}"
    );
}

#[test]
fn dest_deny_glob_regex_interior_double_star_matches_nested_and_zero_segments() {
    let glob = "src/**/*.pem";
    assert!(
        path_matches_deny_glob(glob, "src/x.pem"),
        "interior ** matches zero extra segments"
    );
    assert!(
        path_matches_deny_glob(glob, "src/a/b.pem"),
        "interior ** matches one extra segment"
    );
    assert!(
        path_matches_deny_glob(glob, "src/a/b/c.pem"),
        "interior ** matches nested segments"
    );
    assert!(
        !path_matches_deny_glob(glob, "lib/x.pem"),
        "interior ** stays under src/"
    );
    let re = dest_deny_glob_regex("/ws", glob).expect("src/**/*.pem must compile");
    assert!(
        regex_full_match(&re, "/ws/src/x.pem"),
        "Seatbelt regex must match src/x.pem: {re}"
    );
    assert!(
        regex_full_match(&re, "/ws/src/a/b.pem"),
        "Seatbelt regex must match src/a/b.pem: {re}"
    );
    assert!(
        regex_full_match(&re, "/ws/src/a/b/c.pem"),
        "Seatbelt regex must match src/a/b/c.pem: {re}"
    );
    assert!(
        !regex_full_match(&re, "/ws/lib/x.pem"),
        "Seatbelt regex must not match lib/x.pem: {re}"
    );
}

#[test]
fn dest_deny_glob_regex_agrees_with_path_matches_on_default_corpus() {
    let prefix = "/ws";
    let corpus = [
        "/.env",
        "sub/.env",
        "sub/.env.local",
        "readme.md",
        ".environment",
        ".ENV",
        "ID_RSA",
    ];
    for glob in default_secret_denies() {
        let Some(re) = dest_deny_glob_regex(prefix, &glob) else {
            panic!("default glob {glob} must compile to a Seatbelt regex");
        };
        for rel in corpus {
            let path = format!("/ws/{rel}").replace("//", "/");
            let userspace = path_matches_deny_glob(&glob, rel)
                || path_matches_deny_glob(&glob, path.trim_start_matches('/'));
            let seatbelt = regex_full_match(&re, &path);
            assert_eq!(
                userspace, seatbelt,
                "glob {glob} path {path} userspace={userspace} regex={re} seatbelt={seatbelt}"
            );
        }
    }
}

#[test]
fn dest_deny_glob_regex_matches_env_and_id_rsa_any_case() {
    let env = dest_deny_glob_regex("/ws", "**/.env").expect("**/.env must compile");
    assert!(
        regex_full_match(&env, "/ws/.ENV"),
        "Seatbelt regex for **/.env must match .ENV: {env}"
    );
    assert!(
        regex_full_match(&env, "/ws/sub/.Env"),
        "Seatbelt regex for **/.env must match nested .Env: {env}"
    );
    let rsa = dest_deny_glob_regex("/ws", "**/*_rsa").expect("**/*_rsa must compile");
    assert!(
        regex_full_match(&rsa, "/ws/ID_RSA"),
        "Seatbelt regex for **/*_rsa must match ID_RSA: {rsa}"
    );
}

/// Matcher for the dest-deny Seatbelt dialect (`^…$`, `(.*/)?`, `[^/]*`, `[Aa]`, `\x`).
fn regex_full_match(re: &str, path: &str) -> bool {
    let re = re
        .strip_prefix('^')
        .and_then(|s| s.strip_suffix('$'))
        .unwrap_or(re);
    match_seatbelt(re.as_bytes(), path.as_bytes())
}

fn match_seatbelt(pat: &[u8], text: &[u8]) -> bool {
    if pat.starts_with(b"(.*/)?") {
        let rest = &pat[b"(.*/)?".len()..];
        if match_seatbelt(rest, text) {
            return true;
        }
        for i in 0..=text.len() {
            if text
                .get(..i)
                .is_some_and(|p| p.is_empty() || p.ends_with(b"/"))
                && match_seatbelt(rest, &text[i..])
            {
                return true;
            }
        }
        return false;
    }
    if pat.starts_with(b"[^/]*") {
        let rest = &pat[b"[^/]*".len()..];
        let max = text.iter().position(|&c| c == b'/').unwrap_or(text.len());
        for i in 0..=max {
            if match_seatbelt(rest, &text[i..]) {
                return true;
            }
        }
        return false;
    }
    if pat.first() == Some(&b'[')
        && pat.get(3) == Some(&b']')
        && pat.get(1).is_some_and(u8::is_ascii_alphabetic)
        && pat.get(2).is_some_and(u8::is_ascii_alphabetic)
    {
        let a = pat[1];
        let b = pat[2];
        let rest = &pat[4..];
        return text.first().is_some_and(|t| *t == a || *t == b)
            && match_seatbelt(rest, &text[1..]);
    }
    if pat.starts_with(b"(/.*)?") {
        let rest = &pat[b"(/.*)?".len()..];
        return match_seatbelt(rest, text) || (text.starts_with(b"/") && match_seatbelt(rest, &[]));
    }
    match pat.split_first() {
        None => text.is_empty(),
        Some((&b'\\', rest)) => match rest.split_first() {
            Some((esc, rest)) => text.first() == Some(esc) && match_seatbelt(rest, &text[1..]),
            None => false,
        },
        // `$` is the end. A literal slash atom is emitted as `$/` so it
        // cannot match a directory separator.
        Some((&b'$', rest)) => text.is_empty() && match_seatbelt(rest, text),
        Some((p, rest)) => text.first() == Some(p) && match_seatbelt(rest, &text[1..]),
    }
}

#[test]
fn path_is_denied_table() {
    let deny = default_secret_denies();
    assert!(path_is_denied_glob(&deny, "/tmp/x/.env"));
    assert!(path_is_denied_glob(&deny, "keys/server.pem"));
    assert!(path_is_denied_glob(&deny, "app/secrets/token.txt"));
    assert!(path_is_denied_glob(&deny, "home/.ssh/id_ed25519"));
    assert!(path_is_denied_glob(&deny, "home/.ssh/id_dsa"));
    assert!(path_is_denied_glob(&deny, "home/.ssh/id_eddsa"));
    assert!(path_is_denied_glob(&deny, "ID_RSA"));
    assert!(path_is_denied_glob(&deny, "home/.pypirc"));
    assert!(path_is_denied_glob(&deny, "home/.docker/config.json"));
    assert!(path_is_denied_glob(&deny, "kubeconfig"));
    assert!(path_is_denied_glob(&deny, "app/secrets.json"));
    assert!(path_is_denied_glob(&deny, "app/service-account.json"));
    assert!(path_is_denied_glob(&deny, "app/service-account-foo.json"));
    assert!(path_is_denied_glob(&deny, "token.json"));
    assert!(path_is_denied_glob(&deny, "secring.gpg"));
    assert!(path_is_denied_glob(&deny, "credentials.json"));
    assert!(path_is_denied_glob(&deny, "home/.aws/credentials"));
    assert!(path_is_denied_glob(&deny, "home/.netrc"));
    assert!(path_is_denied_glob(&deny, "home/.ssh/config"));
    assert!(path_is_denied_glob(&deny, "home/.npmrc"));
    assert!(path_is_denied_glob(&deny, "home/.kube/config"));
    assert!(path_is_denied_glob(
        &deny,
        "home/.gnupg/private-keys-v1.d/foo"
    ));
    assert!(!path_is_denied_glob(&deny, "src/lib.rs"));
    assert!(!path_is_denied_glob(&deny, "src/secrets.rs"));
    assert!(path_is_denied_glob(&deny, ".env.local"));
    assert!(!path_is_denied_glob(&deny, ".env.example"));
    assert!(!path_is_denied_glob(&deny, "proj/.env.sample"));
    assert!(!path_is_denied_glob(&deny, "app/.env.template"));
    assert!(
        path_is_denied_glob(&deny, "proj/.ENV"),
        "live env deny must be case-insensitive"
    );
    assert!(!path_is_denied_glob(&deny, ".ENV.example"));
    assert!(path_is_denied_glob(&deny, "keys/SERVER.PEM"));
    assert!(path_is_denied_glob(&deny, "app/SECRETS/token.txt"));
    assert!(path_is_denied_glob(&deny, "app/gateway/pairing.json"));
    assert!(!path_is_denied_glob(&deny, "pairing.json"));
    assert!(path_is_denied_glob(&deny, "auth.json"));
    assert!(path_is_denied_glob(&deny, "home/bline/auth-work.json"));
}

#[test]
fn classify_dest_does_not_treat_dotdot_as_dest_deny() {
    let policy = DenyPolicy::default();
    assert_eq!(
        classify_dest(Path::new("../src/lib.rs"), &policy),
        None,
        "out-of-tree is PathGuard, not dest-deny"
    );
}

#[test]
fn deny_patch_dests_secret_denied_clean_allowed() {
    let policy = DenyPolicy::default();
    let err = deny_patch_dests(&[Path::new(".env")], &policy).expect_err("secret dest denied");
    match err {
        DestDenyError::Denied(denied) => assert_eq!(denied.kind, DestDenyKind::DenyGlob),
        other => panic!("expected Denied, got {other}"),
    }
    deny_patch_dests(&[Path::new("src/lib.rs")], &policy).expect("clean dest allowed");
}

#[test]
fn deny_patch_dests_with_display_uses_host_string() {
    let policy = DenyPolicy::default();
    let err = deny_patch_dests_with_display(&[(Path::new(".env"), "workspace:.env")], &policy)
        .expect_err("denied");
    let msg = err.to_string();
    assert!(msg.contains("workspace:.env"), "{msg}");
}

#[test]
fn deny_policy_clone_shares_globs() {
    let a = DenyPolicy::default();
    let b = a.clone();
    assert_eq!(a.globs() as *const [String], b.globs() as *const [String]);
    assert_eq!(a, b);
}

#[test]
fn deny_policy_from_arc_shares_allocation() {
    use std::sync::Arc;
    let globs = Arc::new(vec!["**/.env".into(), "**/.env.*".into()]);
    let policy = DenyPolicy::from_arc(Arc::clone(&globs));
    assert!(Arc::ptr_eq(&globs, &policy.globs_arc()));
    assert_eq!(policy.globs(), globs.as_slice());
}

#[test]
fn check_dest_raw_env_is_dest_deny_before_guard() {
    let policy = DenyPolicy::default();
    let dir = tempfile::tempdir().expect("tempdir");
    let guard =
        PathGuard::new(dir.path(), workpen::AbsolutePathPolicy::AllowIfContained).expect("guard");
    let err = check_dest(".env", &policy, Some(&guard)).expect_err("raw .env");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
        }
        other => panic!("expected dest-deny, got {other}"),
    }
}

#[test]
fn check_dest_none_does_not_jail_dotdot() {
    let policy = DenyPolicy::default();
    let got = check_dest("../src/lib.rs", &policy, None).expect(".. is PathGuard, not dest-deny");
    let want = std::env::current_dir().expect("cwd").join("../src/lib.rs");
    assert_eq!(got, want);
}

#[test]
fn check_dest_none_missing_is_cwd_joined() {
    let policy = DenyPolicy::default();
    let got = check_dest("no-such-workpen-dest-xyz", &policy, None).expect("missing dest");
    let want = std::env::current_dir()
        .expect("cwd")
        .join("no-such-workpen-dest-xyz");
    assert_eq!(got, want);
}

#[test]
fn check_dest_none_existing_is_canonical() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("readme.md");
    std::fs::write(&file, "ok\n").expect("write");
    let policy = DenyPolicy::default();
    let got = check_dest(&file.to_string_lossy(), &policy, None).expect("clean dest");
    let want = std::fs::canonicalize(&file).expect("canon");
    assert_eq!(got, want);
}

#[test]
fn check_dest_guard_escape_is_path_guard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outside = tempfile::tempdir().expect("outside");
    let file = outside.path().join("notes.txt");
    std::fs::write(&file, "ok\n").expect("write");
    let guard =
        PathGuard::new(dir.path(), workpen::AbsolutePathPolicy::AllowIfContained).expect("guard");
    let policy = DenyPolicy::default();
    let err =
        check_dest(&file.to_string_lossy(), &policy, Some(&guard)).expect_err("outside workspace");
    match err {
        CheckDestError::PathGuard(_) => {}
        other => panic!("expected PathGuard, got {other}"),
    }
}

#[cfg(unix)]
#[test]
fn check_dest_resolved_symlink_to_env_is_dest_deny() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "SECRET=1\n").expect("write .env");
    let alias = dir.path().join("config");
    std::os::unix::fs::symlink(&env, &alias).expect("symlink");
    let guard =
        PathGuard::new(dir.path(), workpen::AbsolutePathPolicy::AllowIfContained).expect("guard");
    let policy = DenyPolicy::default();
    let err =
        check_dest(&alias.to_string_lossy(), &policy, Some(&guard)).expect_err("symlink to .env");
    match err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
        }
        other => panic!("expected dest-deny, got {other}"),
    }
}

#[test]
fn verify_post_open_same_file_passes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("safe.txt");
    std::fs::write(&file, "content").expect("write");
    let fd = std::fs::File::open(&file).expect("open");
    let policy = DenyPolicy::default();
    verify_post_open(&file, &fd, &policy).expect("same inode");
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[test]
fn verify_post_open_inode_mismatch_is_toctou() {
    let dir = tempfile::tempdir().expect("tempdir");
    let a = dir.path().join("a.txt");
    let b = dir.path().join("b.txt");
    std::fs::write(&a, "a").expect("write a");
    std::fs::write(&b, "b").expect("write b");
    let fd = std::fs::File::open(&a).expect("open a");
    let policy = DenyPolicy::default();
    let err = verify_post_open(&b, &fd, &policy).expect_err("mismatch");
    let msg = err.to_string();
    assert!(msg.contains("TOCTOU"), "{msg}");
}

#[test]
fn verify_post_open_late_hardlink_wording_is_distinct() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "API_KEY=secret\n").expect("write .env");
    let sibling = dir.path().join("notes.txt");
    std::fs::hard_link(&env, &sibling).expect("hardlink");
    let fd = std::fs::File::open(&sibling).expect("open sibling");
    let policy = DenyPolicy::default();
    let err = verify_post_open(&sibling, &fd, &policy).expect_err("late hardlink");
    let msg = err.to_string().to_ascii_lowercase();
    assert!(msg.contains("hardlink of a denied name"), "{msg}");
    assert!(msg.contains("unlink extra names"), "{msg}");
    assert!(!msg.contains("matches deny glob"), "{msg}");
    let pre = dest_deny_message(&sibling, &sibling.to_string_lossy(), &policy)
        .expect("pre-open sibling dest-deny")
        .to_ascii_lowercase();
    assert!(!pre.contains("unlink extra names"), "{pre}");
}

#[test]
fn existing_directory_is_not_a_hardlink_sibling() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("src");
    std::fs::create_dir_all(src.join("lib")).expect("src/lib");
    let policy = DenyPolicy::default();
    assert!(
        !is_path_denied(&src, &policy),
        "directory nlink must not dest-deny src/"
    );
    assert_eq!(classify_dest(&src, &policy), None);
}

#[test]
fn missing_path_is_not_a_hardlink_hit() {
    let policy = DenyPolicy::default();
    assert!(classify_dest(Path::new("no-such-workpen-hardlink-xyz"), &policy).is_none());
}

#[cfg(unix)]
#[test]
fn hardlink_stat_permission_denied_is_fail_closed() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "API_KEY=secret\n").expect("write .env");
    let sibling = dir.path().join("notes.txt");
    std::fs::hard_link(&env, &sibling).expect("hardlink");
    let policy = DenyPolicy::default();

    struct RestoreMode<'a>(&'a Path);
    impl Drop for RestoreMode<'_> {
        fn drop(&mut self) {
            let _ = std::fs::set_permissions(self.0, std::fs::Permissions::from_mode(0o700));
        }
    }
    let _restore = RestoreMode(dir.path());
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o000))
        .expect("chmod 000");

    // Parent mode 000 makes sibling metadata PermissionDenied, not NotFound.
    match classify_dest(&sibling, &policy) {
        Some(DestDenyKind::HardlinkSibling) => {}
        other => panic!(
            "hardlink stat PermissionDenied must fail closed as HardlinkSibling, got {other:?}"
        ),
    }
}

#[test]
fn cross_dir_hardlink_of_env_is_denied() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "API_KEY=secret\n").expect("write .env");
    let src = dir.path().join("src");
    std::fs::create_dir(&src).expect("src");
    let alias = src.join("config.rs");
    std::fs::hard_link(&env, &alias).expect("cross-dir hardlink");
    let policy = DenyPolicy::default();
    match classify_dest(&alias, &policy) {
        Some(DestDenyKind::HardlinkSibling) => {}
        other => panic!("cross-dir hardlink of .env must be HardlinkSibling, got {other:?}"),
    }
    let innocent = dir.path().join("readme.md");
    std::fs::write(&innocent, "ok\n").expect("readme");
    let copy = dir.path().join("readme-copy.md");
    std::fs::hard_link(&innocent, &copy).expect("same-dir innocent hardlink");
    assert!(
        !is_path_denied(&copy, &policy),
        "same-dir hardlink of a non-secret file must still be allowed"
    );
}

#[cfg(unix)]
#[test]
fn verify_post_open_detects_symlink_swap_after_check() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("victim.txt");
    let outside = dir.path().join("outside-secret.txt");
    std::fs::write(&path, "safe").expect("victim");
    std::fs::write(&outside, "leaked").expect("outside");
    std::fs::remove_file(&path).expect("remove");
    std::os::unix::fs::symlink(&outside, &path).expect("swap");
    let fd = std::fs::File::open(&path).expect("open follows symlink");
    let policy = DenyPolicy::default();
    let err = verify_post_open(&path, &fd, &policy).expect_err("symlink swap");
    let msg = err.to_string();
    assert!(msg.contains("TOCTOU"), "{msg}");
    assert!(
        !msg.to_ascii_lowercase().contains("unlink extra names"),
        "{msg}"
    );
}

#[test]
fn glob_named_directory_is_still_deny_glob() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ssh = dir.path().join(".ssh");
    std::fs::create_dir_all(ssh.join("config.d")).expect(".ssh");
    let policy = DenyPolicy::default();
    match classify_dest(&ssh, &policy) {
        Some(DestDenyKind::DenyGlob) => {}
        other => panic!("basename glob must still dest-deny .ssh/, got {other:?}"),
    }
}

#[test]
fn check_dest_rejects_nul_byte() {
    let policy = DenyPolicy::default();
    match check_dest("foo\0bar", &policy, None) {
        Err(CheckDestError::Nul) => {}
        other => panic!("NUL must be CheckDestError::Nul, got {other:?}"),
    }
}

#[cfg(feature = "nono")]
fn loose_tail(fill: char) -> String {
    std::iter::repeat_n(fill, 38).collect()
}

#[cfg(feature = "nono")]
fn plant_loose_file(root: &Path, tail: &str) -> std::path::PathBuf {
    let path = root.join("objects").join("ab").join(tail);
    std::fs::create_dir_all(path.parent().expect("shard")).expect("shard");
    if !path.exists() {
        std::fs::write(&path, b"blob").expect("object");
    }
    path
}

#[cfg(feature = "nono")]
fn deny_names_object(policy: &workpen::KernelPolicy, tail: &str) -> bool {
    policy.dest_denies().iter().any(|deny| {
        deny.kind == DestDenyKind::HardlinkSibling
            && deny.path.file_name().and_then(|name| name.to_str()) == Some(tail)
    })
}

#[cfg(feature = "nono")]
#[test]
fn loose_object_pair_under_passed_roots_is_not_hardlink_sibling() {
    let root = tempfile::tempdir().expect("tempdir");
    let tail = loose_tail('a');
    let repo = root.path().join("repo");
    let other = root.path().join("other");
    let left = plant_loose_file(&repo, &tail);
    let right = other.join("objects").join("ab").join(&tail);
    std::fs::create_dir_all(right.parent().expect("shard")).expect("shard");
    std::fs::hard_link(&left, &right).expect("hardlink");
    let policy = workpen::process_jail(&repo, [&other]).expect("jail");
    assert!(
        !deny_names_object(&policy, &tail),
        "two loose objects under passed roots must not stay hardlink siblings: {:?}",
        policy.dest_denies()
    );
}

#[cfg(feature = "nono")]
#[test]
fn object_path_stays_hardlink_sibling_when_other_shard_name_is_notes() {
    let root = tempfile::tempdir().expect("tempdir");
    let tail = loose_tail('b');
    let repo = root.path().join("repo");
    let other = root.path().join("other");
    let left = plant_loose_file(&repo, &tail);
    let notes = other.join("objects").join("ab").join("notes.txt");
    std::fs::create_dir_all(notes.parent().expect("shard")).expect("shard");
    std::fs::hard_link(&left, &notes).expect("hardlink");
    let policy = workpen::process_jail(&repo, [&other]).expect("jail");
    let classified = classify_dest(&left, &DenyPolicy::default());
    let kept = deny_names_object(&policy, &tail);
    match classified {
        Some(DestDenyKind::HardlinkSibling) => assert!(
            kept,
            "a shard notes.txt must stay a hardlink sibling on the object path"
        ),
        None => assert!(
            !kept,
            "a complete name list that is already allowed must not gain a walk deny"
        ),
        other => panic!("unexpected classify of loose object plus notes.txt: {other:?}"),
    }
}

#[cfg(feature = "nono")]
#[test]
fn object_path_stays_hardlink_sibling_when_env_is_outside_the_parent() {
    let root = tempfile::tempdir().expect("tempdir");
    let tail = loose_tail('c');
    let repo = root.path().join("repo");
    let other = root.path().join("other");
    std::fs::create_dir_all(&other).expect("other");
    let left = plant_loose_file(&repo, &tail);
    let env = other.join(".env");
    std::fs::hard_link(&left, &env).expect("hardlink");
    let policy = workpen::process_jail(&repo, [&other]).expect("jail");
    assert!(
        deny_names_object(&policy, &tail),
        "a loose object linked to .env outside the shard must stay denied: {:?}",
        policy.dest_denies()
    );
}

#[cfg(feature = "nono")]
#[test]
fn short_list_is_not_dropped() {
    let root = tempfile::tempdir().expect("tempdir");
    let tail = loose_tail('d');
    let repo = root.path().join("repo");
    let left = plant_loose_file(&repo, &tail);
    let outside = root.path().join("notes.txt");
    std::fs::hard_link(&left, &outside).expect("hardlink");
    let policy = workpen::process_jail(&repo, std::iter::empty::<&Path>()).expect("jail");
    let classified = classify_dest(&left, &DenyPolicy::default());
    let kept = deny_names_object(&policy, &tail);
    match classified {
        Some(DestDenyKind::HardlinkSibling) => {
            assert!(
                kept,
                "a short list with no second object dir must stay denied"
            )
        }
        None => assert!(
            !kept,
            "the walk must not invent a deny when the classifier already allowed the names"
        ),
        other => panic!("unexpected short-list classify: {other:?}"),
    }
}

#[test]
fn late_hardlink_of_env_is_still_late() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, b"API_KEY=secret\n").expect("env");
    let sibling = dir.path().join("notes.txt");
    std::fs::hard_link(&env, &sibling).expect("hardlink");
    let fd = std::fs::File::open(&sibling).expect("open");
    let policy = DenyPolicy::default();
    match verify_post_open(&sibling, &fd, &policy) {
        Err(DestDenyError::LateHardlink { .. }) => {}
        other => panic!("post-create hardlink of .env must stay late, got {other:?}"),
    }
}

#[test]
fn extra_glob_id_rsa_matches_basename() {
    let policy = DenyPolicy::with_extra(["id_rsa".into()]);
    let path = Path::new("/tmp/id_rsa");
    assert!(
        is_path_denied(path, &policy),
        "extra glob id_rsa (no **/) must match /tmp/id_rsa basename"
    );
    match check_dest("/tmp/id_rsa", &policy, None) {
        Err(CheckDestError::DestDeny(DestDenyError::Denied(d))) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
        }
        other => panic!("expected dest-deny, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn check_dest_refuses_fifo() {
    let dir = tempfile::tempdir().expect("tempdir");
    let fifo = dir.path().join("pipe");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo");
    if !status.success() {
        return;
    }
    let policy = DenyPolicy::default();
    match check_dest(&fifo.to_string_lossy(), &policy, None) {
        Err(CheckDestError::SpecialFile { kind, .. }) => assert_eq!(kind, "fifo"),
        other => panic!("fifo must be SpecialFile, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn check_dest_refuses_device() {
    let path = Path::new("/dev/null");
    if !path.exists() {
        return;
    }
    let policy = DenyPolicy::default();
    check_dest("/dev/null", &policy, None).expect("/dev/null char device is allowed");
    if Path::new("/dev/zero").exists() {
        match check_dest("/dev/zero", &policy, None) {
            Err(CheckDestError::SpecialFile { kind, .. }) => assert_eq!(kind, "device"),
            other => panic!("/dev/zero must stay SpecialFile, got {other:?}"),
        }
    }
}

#[test]
fn private_glob_is_root_relative_not_firmlink_prefix() {
    let globs = vec!["private/**".to_string()];
    let root = Path::new("/tmp/wp");
    assert!(
        !path_is_denied_under_root(&globs, "/private/tmp/wp/ls", root),
        "private/** must not match the /private firmlink prefix"
    );
    assert!(
        !path_is_denied_under_root(&globs, "/tmp/wp/subdir/private/secret", root),
        "slash glob stays anchored"
    );
    assert!(!path_is_denied_under_root(
        &globs,
        "/tmp/wp/docs/private",
        root
    ));
    assert!(path_is_denied_under_root(
        &globs,
        "/tmp/wp/private/secret",
        root
    ));
    assert!(path_is_denied_under_root(
        &globs,
        "/private/tmp/wp/../etc/passwd",
        root
    ));
    let secrets = vec!["**/id_rsa".to_string(), "**/.env".to_string()];
    assert!(path_is_denied_under_root(&secrets, "/home/a/id_rsa", root));
    assert!(path_is_denied_under_root(&secrets, "/home/a/.env", root));
    assert!(!path_is_denied_under_root(&globs, "/home/a/readme", root));
}

#[test]
fn open_verified_read_allows_plain_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("notes.txt");
    std::fs::write(&file, "ok\n").expect("write");
    let policy = DenyPolicy::default();
    let got = open_verified_read(&file.to_string_lossy(), &policy, None).expect("open");
    drop(got);
}

#[test]
fn open_verified_read_refuses_directory() {
    let dir = tempfile::tempdir().expect("tempdir");
    let src = dir.path().join("src");
    std::fs::create_dir(&src).expect("src");
    let policy = DenyPolicy::default();
    let path = src.to_string_lossy();
    check_dest(&path, &policy, None).expect("check_dest still allows directories");
    match open_verified_read(&path, &policy, None) {
        Err(CheckDestError::Directory { .. }) => {}
        other => panic!("directory must be CheckDestError::Directory, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn check_dest_refuses_unix_socket() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("s.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock).expect("bind");
    let policy = DenyPolicy::default();
    match check_dest(&sock.to_string_lossy(), &policy, None) {
        Err(CheckDestError::SpecialFile { kind, .. }) => assert_eq!(kind, "socket"),
        other => panic!("socket must be SpecialFile, got {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn open_verified_read_symlink_to_env_is_dest_deny() {
    let dir = tempfile::tempdir().expect("tempdir");
    let env = dir.path().join(".env");
    std::fs::write(&env, "SECRET=1\n").expect("write .env");
    let alias = dir.path().join("readme.txt");
    std::os::unix::fs::symlink(&env, &alias).expect("symlink");
    let policy = DenyPolicy::default();
    match open_verified_read(&alias.to_string_lossy(), &policy, None) {
        Err(CheckDestError::DestDeny(DestDenyError::Denied(d))) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
        }
        other => panic!("symlink to .env must dest-deny, got {other:?}"),
    }
}

#[test]
fn file_inside_denied_directory_is_denied() {
    let policy = DenyPolicy::default();
    assert!(
        is_path_denied(Path::new("nested/.env/token"), &policy),
        "a file under a directory named .env must be denied"
    );
    assert!(
        is_path_denied(Path::new("cfg/.env.d/secret"), &policy),
        "a file under a .env.* directory must be denied"
    );
    assert!(
        !is_path_denied(Path::new(".env.example/notes"), &policy),
        "children of a dotenv template name stay allowed"
    );
}

#[cfg(windows)]
fn opens_reserved_device(path: &str) -> bool {
    let owned = path.to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let device = match std::fs::File::open(&owned) {
            Ok(file) => file.metadata().is_err(),
            Err(_) => false,
        };
        let _ = tx.send(device);
    });
    rx.recv_timeout(std::time::Duration::from_millis(800))
        .unwrap_or(true)
}

#[cfg(windows)]
fn assert_windows_device(path: &str) {
    let policy = DenyPolicy::default();
    match check_dest(path, &policy, None) {
        Err(CheckDestError::SpecialFile { kind, path: got }) => {
            assert_eq!(kind, "device", "{path}");
            assert_eq!(
                got, path,
                "device error must name the path that was checked"
            );
        }
        other => panic!("{path} must be SpecialFile, got {other:?}"),
    }
}

#[cfg(windows)]
fn assert_windows_null(path: &str) {
    let policy = DenyPolicy::default();
    check_dest(path, &policy, None)
        .unwrap_or_else(|err| panic!("{path} must stay the null device, got {err}"));
    let why = workpen::explain(Path::new(path), &policy, None);
    assert_eq!(
        why,
        workpen::Why::Allowed,
        "{path} explain must allow the null device"
    );
    assert_eq!(
        why.message(),
        "allowed",
        "NUL explain text is the null-device grant, same as /dev/null"
    );
}

#[cfg(windows)]
#[test]
fn check_dest_windows_nul_stays_the_null_device() {
    let dir = tempfile::tempdir().expect("tempdir");
    let nul = dir.path().join("NUL");
    for path in [
        "NUL",
        "nul",
        "Nul",
        r"\\.\NUL",
        r"\\.\nul",
        r"\\?\NUL",
        "//./NUL",
        "//?/NUL",
        r"\\.\NUL\",
        "NUL.",
        "NUL...",
        "NUL:",
        "NUL ",
        "NUL::",
        "NUL: :",
        "NUL : :",
        r".\NUL",
        r"foo\..\NUL",
    ] {
        assert_windows_null(path);
    }
    assert_windows_null(&nul.to_string_lossy());
    assert_windows_null(&nul.display().to_string().replace('\\', "/"));
    assert_windows_null(&dir.path().join("sub").join("NUL").to_string_lossy());
    assert_windows_null(&dir.path().join("NUL.").to_string_lossy());
    assert_windows_null(&dir.path().join("NUL ").to_string_lossy());

    let readme = dir.path().join("readme.txt");
    std::fs::write(&readme, b"hello").expect("readme");
    let policy = DenyPolicy::default();
    check_dest(&readme.to_string_lossy(), &policy, None).expect("readme in the same directory");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect(".env");
    match check_dest(&dir.path().join(".env").to_string_lossy(), &policy, None) {
        Err(CheckDestError::DestDeny(DestDenyError::Denied(d))) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
        }
        other => panic!(".env beside NUL must stay dest-deny, got {other:?}"),
    }
    match check_dest(
        &dir.path().join(".env").join("NUL").to_string_lossy(),
        &policy,
        None,
    ) {
        Err(CheckDestError::DestDeny(DestDenyError::Denied(_))) => {}
        other => panic!("NUL under .env must stay dest-deny, got {other:?}"),
    }
    match check_dest(
        &dir.path().join(".env").join("CON").to_string_lossy(),
        &policy,
        None,
    ) {
        Err(CheckDestError::DestDeny(DestDenyError::Denied(_))) => {}
        other => panic!("CON under .env must stay dest-deny, got {other:?}"),
    }

    let nul_txt = dir.path().join("NUL.txt");
    check_dest(&nul_txt.to_string_lossy(), &policy, None).expect("NUL.txt is not the device");
    match std::fs::File::open(&nul_txt) {
        Err(err) => assert_eq!(err.raw_os_error(), Some(2), "NUL.txt open: {err}"),
        Ok(_) => panic!("NUL.txt must not open the null device"),
    }
}

#[cfg(windows)]
#[test]
fn check_dest_windows_reserved_names_are_devices() {
    let dir = tempfile::tempdir().expect("tempdir");
    for path in [
        "CON",
        "con",
        "PRN",
        "AUX",
        "COM1",
        "COM9",
        "LPT1",
        "LPT9",
        "CONIN$",
        "CONOUT$",
        "conin$",
        "CON.",
        "CON ",
        "CON:",
        "CON .",
        "CON::",
        "CON: :",
        "CON:  :",
        "CON : :",
        "PRN::",
        "AUX::",
        "COM1::",
        "LPT1::",
        "CONIN$::",
        "CONOUT$::",
        "CONIN$: :",
        "CONOUT$: :",
        r"\\.\CON",
        r"\\?\CON",
        r"\\.\con",
        "//./CON",
        "//?/PRN",
        r"\\.\COM1",
        r"\\?\LPT1",
    ] {
        assert_windows_device(path);
    }
    for name in ["CON", "PRN", "AUX", "COM1", "LPT9", "CON.", "CONIN$"] {
        assert_windows_device(&dir.path().join(name).to_string_lossy());
    }
    assert_windows_device(&dir.path().join("nested").join("COM1").to_string_lossy());
    let policy = DenyPolicy::default();
    check_dest(&dir.path().join("COM0").to_string_lossy(), &policy, None)
        .expect("COM0 is not a reserved device");
    check_dest(&dir.path().join("COM10").to_string_lossy(), &policy, None)
        .expect("COM10 is not a reserved device");
    check_dest(&dir.path().join("LPT0").to_string_lossy(), &policy, None)
        .expect("LPT0 is not a reserved device");
    check_dest(&dir.path().join("CON.txt").to_string_lossy(), &policy, None)
        .expect("CON.txt is not the console");
    for ordinary in [
        "CON:::",
        "CON:: ",
        "CON::.",
        "CON:: :",
        "CON: ::",
        r"\\.\CON::",
        r"\\?\CON::",
    ] {
        match check_dest(ordinary, &policy, None) {
            Ok(_) => {}
            Err(err) => panic!("{ordinary} must stay an ordinary path, got {err}"),
        }
        assert!(
            !opens_reserved_device(ordinary),
            "{ordinary} must not open a reserved device"
        );
    }
    assert!(
        opens_reserved_device("NUL::"),
        "NUL:: is the null device and stays allowed"
    );
    assert_windows_device(&dir.path().join("CON::").to_string_lossy());
    check_dest(
        &dir.path().join("readme.txt").to_string_lossy(),
        &policy,
        None,
    )
    .expect("readme beside a device name stays allowed");
}

#[cfg(windows)]
#[test]
fn check_dest_windows_extended_literal_is_a_real_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let policy = DenyPolicy::default();
    let con = dir.path().join("CON");
    let nul = dir.path().join("NUL");
    let literal_con = format!(r"\\?\{}", con.display());
    let literal_nul = format!(r"\\?\{}", nul.display());
    std::fs::write(&literal_con, b"real-con").expect("literal CON");
    std::fs::write(&literal_nul, b"literal-bytes").expect("literal NUL");

    assert_windows_device(&con.to_string_lossy());
    assert_windows_null(&nul.to_string_lossy());
    let nul_bytes = std::fs::read(&nul).expect("open normal NUL");
    assert!(
        nul_bytes.is_empty(),
        "a normal path ending in NUL is the null device, got {nul_bytes:?}"
    );

    check_dest(&literal_con, &policy, None).expect("\\\\?\\ CON is the literal file");
    check_dest(&literal_nul, &policy, None).expect("\\\\?\\ NUL is the literal file");
    let guard =
        PathGuard::new(dir.path(), workpen::AbsolutePathPolicy::AllowIfContained).expect("guard");
    let guarded = check_dest(&literal_con, &policy, Some(&guard))
        .expect("verbatim CON inside the workspace is not an escape");
    assert!(
        guarded.display().to_string().starts_with(r"\\?\"),
        "the allowed path must stay verbatim so it is not the console: {}",
        guarded.display()
    );
    assert_eq!(
        std::fs::read(&guarded).expect("read guarded literal CON"),
        b"real-con"
    );
    let outside = tempfile::tempdir().expect("outside");
    let outside_con = format!(r"\\?\{}", outside.path().join("CON").display());
    std::fs::write(&outside_con, b"no").expect("outside literal CON");
    match check_dest(&outside_con, &policy, Some(&guard)) {
        Err(CheckDestError::PathGuard(_)) => {}
        other => panic!("verbatim CON outside the workspace must still escape: {other:?}"),
    }
    std::fs::remove_file(&outside_con).expect("remove outside literal CON");
    assert_eq!(
        std::fs::read(&literal_con).expect("read literal CON"),
        b"real-con"
    );
    assert_eq!(
        std::fs::read(&literal_nul).expect("read literal NUL"),
        b"literal-bytes"
    );
    std::fs::remove_file(&literal_con).expect("remove literal CON");
    std::fs::remove_file(&literal_nul).expect("remove literal NUL");
}

#[cfg(windows)]
#[test]
fn check_dest_windows_guard_names_the_device() {
    let dir = tempfile::tempdir().expect("tempdir");
    let outside = tempfile::tempdir().expect("outside");
    let readme = dir.path().join("readme.txt");
    std::fs::write(&readme, b"ok").expect("readme");
    let guard =
        PathGuard::new(dir.path(), workpen::AbsolutePathPolicy::AllowIfContained).expect("guard");
    let policy = DenyPolicy::default();
    check_dest(&readme.to_string_lossy(), &policy, Some(&guard)).expect("readme inside");
    check_dest(
        &dir.path().join("NUL").to_string_lossy(),
        &policy,
        Some(&guard),
    )
    .expect("NUL stays allowed when a guard is set");
    assert_eq!(
        workpen::explain(dir.path().join("NUL").as_path(), &policy, Some(&guard)),
        workpen::Why::Allowed
    );
    match check_dest(
        &outside.path().join("CON").to_string_lossy(),
        &policy,
        Some(&guard),
    ) {
        Err(CheckDestError::SpecialFile { kind, .. }) => assert_eq!(kind, "device"),
        other => panic!("guarded CON must be the device, not an escape: {other:?}"),
    }
    match workpen::explain(outside.path().join("CON").as_path(), &policy, Some(&guard)) {
        workpen::Why::SpecialFile { kind, .. } => assert_eq!(kind, "device"),
        other => panic!("explain CON must be SpecialFile, got {other:?}"),
    }
    let outside_readme = outside.path().join("readme.txt");
    std::fs::write(&outside_readme, b"no").expect("outside");
    match check_dest(&outside_readme.to_string_lossy(), &policy, Some(&guard)) {
        Err(CheckDestError::PathGuard(_)) => {}
        other => panic!("an ordinary outside file must still escape: {other:?}"),
    }
}

#[cfg(windows)]
#[test]
fn check_command_argv_windows_con_is_device_and_nul_stays_allowed() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("readme.txt"), b"ok").expect("readme");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect(".env");
    let policy = DenyPolicy::default();
    match check_command_argv(&["cmd", "/c", "type", "CON"], dir.path(), &policy) {
        Err(CheckDestError::SpecialFile { kind, .. }) => assert_eq!(kind, "device"),
        other => panic!("argv CON must be SpecialFile, got {other:?}"),
    }
    check_command_argv(&["cmd", "/c", "type", "NUL"], dir.path(), &policy)
        .expect("argv NUL stays allowed");
    match check_command_argv(&["cmd", "/c", "type", "CON::"], dir.path(), &policy) {
        Err(CheckDestError::SpecialFile { kind, .. }) => assert_eq!(kind, "device"),
        other => panic!("argv CON:: must be SpecialFile, got {other:?}"),
    }
    check_command_argv(&["cmd", "/c", "type", "NUL::"], dir.path(), &policy)
        .expect("argv NUL:: stays allowed");
    check_command_argv(&["cmd", "/c", "type", "readme.txt"], dir.path(), &policy)
        .expect("argv readme stays allowed");
    match check_command_argv(&["cmd", "/c", "type", ".env"], dir.path(), &policy) {
        Err(CheckDestError::DestDeny(_)) => {}
        other => panic!("argv .env must stay dest-deny, got {other:?}"),
    }
}

#[cfg(windows)]
#[test]
fn check_command_argv_does_not_treat_a_comparison_as_a_drive() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect(".env");
    let policy = DenyPolicy::default();
    let root = dir.path();
    for row in corpus_rows() {
        if row.name.starts_with("python") || row.name.starts_with("quoted") {
            assert_corpus_row(&row, root, &policy);
        }
    }
    for token in ["e:", "E:"] {
        match check_command_argv(&[token], root, &policy) {
            Err(err) => {
                let msg = err.to_string();
                assert!(
                    msg.contains("path escapes workspace"),
                    "{token} must escape, got {msg}"
                );
            }
            Ok(()) => panic!("bare {token} must escape the workspace"),
        }
    }
    check_command_argv(&["FOO=E:\\secret"], root, &policy).expect("FOO=E:\\secret stays allowed");
    let err = check_command_argv(&["cmd", "/c", "set D=^e:"], root, &policy)
        .expect_err("cmd caret drive");
    assert!(
        err.to_string().contains("path escapes workspace"),
        "set D=^e: must escape, got {err}"
    );
    let err = check_command_argv(
        &["cmd", "/c", "set \"FOO=E:\\My Documents\\.env\""],
        root,
        &policy,
    )
    .expect_err("spaced absolute .env");
    match &err {
        CheckDestError::DestDeny(DestDenyError::Denied(d)) => {
            assert_eq!(d.kind, DestDenyKind::DenyGlob);
        }
        other => panic!("expected DestDeny DenyGlob, got {other:?}"),
    }
    assert!(
        !err.to_string().contains("path escapes workspace"),
        "spaced absolute .env is a glob, not an escape: {err}"
    );
}

#[derive(Clone, Copy)]
struct OsExpect {
    windows: &'static str,
    unix: &'static str,
}

const OK: OsExpect = OsExpect {
    windows: "",
    unix: "",
};
const WIN_ESCAPE: OsExpect = OsExpect {
    windows: "path escapes workspace",
    unix: "",
};
const ESCAPE: OsExpect = OsExpect {
    windows: "path escapes workspace",
    unix: "path escapes workspace",
};
const ENV_GLOB: OsExpect = OsExpect {
    windows: "**/.env",
    unix: "**/.env",
};

struct CorpusRow {
    name: &'static str,
    tag: &'static str,
    raw: Option<&'static [&'static str]>,
    raw_expect: OsExpect,
    cmd_body: Option<&'static str>,
    cmd_expect: OsExpect,
    ps_body: Option<&'static str>,
    ps_expect: OsExpect,
    encoded: Option<&'static str>,
}

fn same_body(
    name: &'static str,
    tag: &'static str,
    raw: &'static [&'static str],
    body: &'static str,
    expect: OsExpect,
    powershell: bool,
) -> CorpusRow {
    CorpusRow {
        name,
        tag,
        raw: Some(raw),
        raw_expect: expect,
        cmd_body: Some(body),
        cmd_expect: expect,
        ps_body: if powershell { Some(body) } else { None },
        ps_expect: expect,
        encoded: None,
    }
}

fn split_expect(
    name: &'static str,
    tag: &'static str,
    raw: &'static [&'static str],
    raw_expect: OsExpect,
    body: &'static str,
    cmd_expect: OsExpect,
    ps_expect: OsExpect,
) -> CorpusRow {
    CorpusRow {
        name,
        tag,
        raw: Some(raw),
        raw_expect,
        cmd_body: Some(body),
        cmd_expect,
        ps_body: Some(body),
        ps_expect,
        encoded: None,
    }
}

fn corpus_rows() -> Vec<CorpusRow> {
    vec![
        same_body(
            "if r!=e: echo no",
            "comparison",
            &["if", "r!=e:", "echo", "no"],
            "if r!=e: echo no",
            OK,
            true,
        ),
        same_body(
            "if r!=.env echo no",
            "comparison",
            &["if", "r!=.env", "echo", "no"],
            "if r!=.env echo no",
            OK,
            true,
        ),
        same_body(
            "echo r!=.env",
            "comparison",
            &["echo", "r!=.env"],
            "echo r!=.env",
            OK,
            true,
        ),
        same_body(
            "if r==.env echo no",
            "comparison",
            &["if", "r==.env", "echo", "no"],
            "if r==.env echo no",
            OK,
            true,
        ),
        same_body(
            "if r<=id_rsa echo no",
            "comparison",
            &["if", "r<=id_rsa", "echo", "no"],
            "if r<=id_rsa echo no",
            OK,
            true,
        ),
        same_body(
            "if r!=id_rsa echo no",
            "comparison",
            &["if", "r!=id_rsa", "echo", "no"],
            "if r!=id_rsa echo no",
            OK,
            true,
        ),
        same_body(
            "if r>=e: echo no",
            "comparison",
            &["if", "r>=e:", "echo", "no"],
            "if r>=e: echo no",
            OK,
            true,
        ),
        CorpusRow {
            name: "python -c r!=e:",
            tag: "comparison",
            raw: Some(&["python", "-c", "r!=e:"]),
            raw_expect: OK,
            cmd_body: Some("python -c r!=e:"),
            cmd_expect: OK,
            ps_body: None,
            ps_expect: OK,
            encoded: None,
        },
        CorpusRow {
            name: "python -c r<=e:",
            tag: "comparison",
            raw: Some(&["python", "-c", "r<=e:"]),
            raw_expect: OK,
            cmd_body: Some("python -c r<=e:"),
            cmd_expect: OK,
            ps_body: None,
            ps_expect: OK,
            encoded: None,
        },
        CorpusRow {
            name: "python -c r>=e:",
            tag: "comparison",
            raw: Some(&["python", "-c", "r>=e:"]),
            raw_expect: OK,
            cmd_body: Some("python -c r>=e:"),
            cmd_expect: OK,
            ps_body: None,
            ps_expect: OK,
            encoded: None,
        },
        CorpusRow {
            name: "python -c r==e:",
            tag: "comparison",
            raw: Some(&["python", "-c", "r==e:"]),
            raw_expect: OK,
            cmd_body: Some("python -c r==e:"),
            cmd_expect: OK,
            ps_body: None,
            ps_expect: OK,
            encoded: None,
        },
        CorpusRow {
            name: "quoted python r!=e:",
            tag: "comparison",
            raw: Some(&[r#"( python -c "if r!=e: failed=True" )"#]),
            raw_expect: OK,
            cmd_body: Some(r#"( python -c "if r!=e: failed=True" )"#),
            cmd_expect: OK,
            ps_body: None,
            ps_expect: OK,
            encoded: None,
        },
        CorpusRow {
            name: "quoted redirect r!=e:",
            tag: "comparison",
            raw: Some(&[r#"( python -c "if r!=e: failed=True" ) > out 2> err"#]),
            raw_expect: OK,
            cmd_body: Some(r#"( python -c "if r!=e: failed=True" ) > out 2> err"#),
            cmd_expect: OK,
            ps_body: None,
            ps_expect: OK,
            encoded: None,
        },
        CorpusRow {
            name: "quoted redirect r<=e:",
            tag: "comparison",
            raw: Some(&[r#"( python -c "if r<=e: failed=True" ) > out 2> err"#]),
            raw_expect: OK,
            cmd_body: Some(r#"( python -c "if r<=e: failed=True" ) > out 2> err"#),
            cmd_expect: OK,
            ps_body: None,
            ps_expect: OK,
            encoded: None,
        },
        CorpusRow {
            name: "quoted redirect r>=e:",
            tag: "comparison",
            raw: Some(&[r#"( python -c "if r>=e: failed=True" ) > out 2> err"#]),
            raw_expect: OK,
            cmd_body: Some(r#"( python -c "if r>=e: failed=True" ) > out 2> err"#),
            cmd_expect: OK,
            ps_body: None,
            ps_expect: OK,
            encoded: None,
        },
        CorpusRow {
            name: "quoted redirect r==e:",
            tag: "comparison",
            raw: Some(&[r#"( python -c "if r==e: failed=True" ) > out 2> err"#]),
            raw_expect: OK,
            cmd_body: Some(r#"( python -c "if r==e: failed=True" ) > out 2> err"#),
            cmd_expect: OK,
            ps_body: None,
            ps_expect: OK,
            encoded: None,
        },
        same_body(
            "bash -c r!=e:",
            "comparison",
            &["bash", "-c", "r!=e:"],
            "bash -c r!=e:",
            OK,
            false,
        ),
        same_body(
            "echo hello",
            "comparison",
            &["echo", "hello"],
            "echo hello",
            OK,
            true,
        ),
        same_body(
            "set FOO=.env",
            "comparison",
            &["set", "FOO=.env"],
            "set FOO=.env",
            ENV_GLOB,
            true,
        ),
        split_expect(
            "set F^OO=.env",
            "comparison",
            &["set", "F^OO=.env"],
            OK,
            "set F^OO=.env",
            ENV_GLOB,
            OK,
        ),
        split_expect(
            "set FOO!=.env",
            "comparison",
            &["set", "FOO!=.env"],
            OK,
            "set FOO!=.env",
            ENV_GLOB,
            OK,
        ),
        same_body(
            "set D=e:",
            "comparison",
            &["set", "D=e:"],
            "set D=e:",
            WIN_ESCAPE,
            true,
        ),
        split_expect(
            "set D=^e:",
            "comparison",
            &["set", "D=^e:"],
            OK,
            "set D=^e:",
            WIN_ESCAPE,
            OK,
        ),
        split_expect(
            "set D!=e:",
            "comparison",
            &["set", "D!=e:"],
            OK,
            "set D!=e:",
            WIN_ESCAPE,
            OK,
        ),
        same_body(
            "type C:.env",
            "pattern",
            &["type", "C:.env"],
            "type C:.env",
            OK,
            true,
        ),
        same_body(
            "type C:foo",
            "pattern",
            &["type", "C:foo"],
            "type C:foo",
            OK,
            true,
        ),
        same_body(
            "dir C:foo",
            "pattern",
            &["dir", "C:foo"],
            "dir C:foo",
            OK,
            true,
        ),
        same_body(
            "set D=C:.env",
            "pattern",
            &["set", "D=C:.env"],
            "set D=C:.env",
            OK,
            true,
        ),
        same_body("bare e:", "pattern", &["e:"], "e:", WIN_ESCAPE, true),
        same_body(
            "Select-String -Pattern a:b",
            "pattern",
            &["Select-String", "-Pattern", "a:b"],
            "Select-String -Pattern a:b",
            OK,
            true,
        ),
        same_body(
            "echo foo:bar",
            "pattern",
            &["echo", "foo:bar"],
            "echo foo:bar",
            OK,
            true,
        ),
        same_body(
            "git commit -m fix:bug",
            "pattern",
            &["git", "commit", "-m", "fix:bug"],
            "git commit -m fix:bug",
            OK,
            true,
        ),
        same_body(
            r"type C:foo\bar",
            "pattern",
            &["type", r"C:foo\bar"],
            r"type C:foo\bar",
            WIN_ESCAPE,
            true,
        ),
        same_body(
            r"type ..\outside",
            "pattern",
            &["type", r"..\outside"],
            r"type ..\outside",
            WIN_ESCAPE,
            true,
        ),
        same_body(
            "type ../outside",
            "pattern",
            &["type", "../outside"],
            "type ../outside",
            ESCAPE,
            true,
        ),
        same_body(
            r"type C:\outside",
            "pattern",
            &["type", r"C:\outside"],
            r"type C:\outside",
            OK,
            true,
        ),
        same_body(
            r"type C:\outside\.env",
            "pattern",
            &["type", r"C:\outside\.env"],
            r"type C:\outside\.env",
            ENV_GLOB,
            true,
        ),
        same_body(
            "curl https://example.com/.env",
            "url",
            &["curl", "https://example.com/.env"],
            "curl https://example.com/.env",
            OK,
            true,
        ),
        same_body(
            "curl http://example.com/.env",
            "url",
            &["curl", "http://example.com/.env"],
            "curl http://example.com/.env",
            OK,
            true,
        ),
        same_body(
            "curl https://example.com/a",
            "url",
            &["curl", "https://example.com/a"],
            "curl https://example.com/a",
            OK,
            true,
        ),
        CorpusRow {
            name: "encoded curl https://example.com/.env",
            tag: "url",
            raw: None,
            raw_expect: OK,
            cmd_body: None,
            cmd_expect: OK,
            ps_body: None,
            ps_expect: OK,
            encoded: Some(
                "YwB1AHIAbAAgAGgAdAB0AHAAcwA6AC8ALwBlAHgAYQBtAHAAbABlAC4AYwBvAG0ALwAuAGUAbgB2AA==",
            ),
        },
        same_body(
            "type .env",
            "url",
            &["type", ".env"],
            "type .env",
            ENV_GLOB,
            true,
        ),
        same_body(
            "echo hello .env world",
            "url",
            &["echo", "hello", ".env", "world"],
            "echo hello .env world",
            ENV_GLOB,
            true,
        ),
        same_body(
            "tool --file=.env",
            "url",
            &["tool", "--file=.env"],
            "tool --file=.env",
            ENV_GLOB,
            true,
        ),
        same_body(
            "curl file://host/share/.env",
            "url",
            &["curl", "file://host/share/.env"],
            "curl file://host/share/.env",
            ENV_GLOB,
            true,
        ),
        same_body(
            "tool --file=https://example.com/.env",
            "url",
            &["tool", "--file=https://example.com/.env"],
            "tool --file=https://example.com/.env",
            OK,
            true,
        ),
        same_body(
            "tool --file=e:",
            "url",
            &["tool", "--file=e:"],
            "tool --file=e:",
            WIN_ESCAPE,
            true,
        ),
        same_body(
            "set FOO=https://example.com/.env",
            "comparison",
            &["set", "FOO=https://example.com/.env"],
            "set FOO=https://example.com/.env",
            OK,
            true,
        ),
        same_body(
            "if r!=https://example.com/.env",
            "comparison",
            &["if", "r!=https://example.com/.env"],
            "if r!=https://example.com/.env",
            OK,
            true,
        ),
        same_body(
            "FOO=https://example.com/.env",
            "comparison",
            &["FOO=https://example.com/.env"],
            "FOO=https://example.com/.env",
            OK,
            true,
        ),
        same_body(
            r"FOO=C:\outside\.env",
            "comparison",
            &[r"FOO=C:\outside\.env"],
            r"FOO=C:\outside\.env",
            ENV_GLOB,
            true,
        ),
        same_body(
            r"if r!=C:\outside\.env",
            "comparison",
            &["if", r"r!=C:\outside\.env"],
            r"if r!=C:\outside\.env",
            OK,
            true,
        ),
        same_body(
            r"if r!=..\outside",
            "comparison",
            &["if", r"r!=..\outside"],
            r"if r!=..\outside",
            OK,
            true,
        ),
        same_body(
            "git show HEAD:.env",
            "pattern",
            &["git", "show", "HEAD:.env"],
            "git show HEAD:.env",
            ENV_GLOB,
            true,
        ),
        same_body(
            "pwsh -File https://example.com/.env",
            "url",
            &["pwsh", "-File", "https://example.com/.env"],
            "pwsh -File https://example.com/.env",
            OK,
            false,
        ),
        same_body(
            "pwsh -File .env",
            "url",
            &["pwsh", "-File", ".env"],
            "pwsh -File .env",
            ENV_GLOB,
            false,
        ),
        same_body(
            "pwsh -File e:",
            "url",
            &["pwsh", "-File", "e:"],
            "pwsh -File e:",
            WIN_ESCAPE,
            false,
        ),
        same_body(
            "env --file=https://example.com/.env",
            "url",
            &["env", "--file=https://example.com/.env"],
            "env --file=https://example.com/.env",
            OK,
            false,
        ),
        same_body(
            "env -f https://example.com/.env",
            "url",
            &["env", "-f", "https://example.com/.env"],
            "env -f https://example.com/.env",
            OK,
            false,
        ),
        same_body(
            "env --file=.env",
            "url",
            &["env", "--file=.env"],
            "env --file=.env",
            ENV_GLOB,
            false,
        ),
        same_body(
            "env --file=e:",
            "url",
            &["env", "--file=e:"],
            "env --file=e:",
            WIN_ESCAPE,
            false,
        ),
        same_body(
            "env -S --file=https://example.com/.env",
            "url",
            &["env", "-S", "--file=https://example.com/.env"],
            "env -S --file=https://example.com/.env",
            OK,
            false,
        ),
        same_body(
            "env -S --file=.env",
            "url",
            &["env", "-S", "--file=.env"],
            "env -S --file=.env",
            ENV_GLOB,
            false,
        ),
    ]
}

fn expect_here(expect: OsExpect) -> &'static str {
    if cfg!(windows) {
        expect.windows
    } else {
        expect.unix
    }
}

fn assert_argv(
    row: &str,
    channel: &str,
    argv: &[&str],
    expect: &str,
    root: &Path,
    policy: &DenyPolicy,
) {
    let result = check_command_argv(argv, root, policy);
    if expect.is_empty() {
        if let Err(err) = result {
            panic!("{row} {channel} {argv:?} must be allowed, got {err}");
        }
        return;
    }
    let err = match result {
        Err(err) => err,
        Ok(()) => panic!("{row} {channel} {argv:?} must contain {expect}"),
    };
    let msg = err.to_string();
    assert!(
        msg.contains(expect),
        "{row} {channel} {argv:?} must contain {expect}, got {msg}"
    );
}

fn assert_corpus_row(row: &CorpusRow, root: &Path, policy: &DenyPolicy) {
    if let Some(argv) = row.raw {
        assert_argv(
            row.name,
            "raw",
            argv,
            expect_here(row.raw_expect),
            root,
            policy,
        );
    }
    if let Some(body) = row.cmd_body {
        assert_argv(
            row.name,
            "cmd",
            &["cmd.exe", "/C", body],
            expect_here(row.cmd_expect),
            root,
            policy,
        );
    }
    if let Some(body) = row.ps_body {
        let expect = expect_here(row.ps_expect);
        for shell in ["powershell", "pwsh"] {
            assert_argv(
                row.name,
                shell,
                &[shell, "-Command", body],
                expect,
                root,
                policy,
            );
        }
    }
    if let Some(payload) = row.encoded {
        for shell in ["powershell", "pwsh"] {
            assert_argv(
                row.name,
                shell,
                &[shell, "-EncodedCommand", payload],
                "",
                root,
                policy,
            );
        }
    }
}

fn run_corpus_tag(tag: &str) {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join(".env"), b"SECRET=1\n").expect(".env");
    let policy = DenyPolicy::default();
    let mut saw = false;
    for row in corpus_rows() {
        if row.tag == tag {
            saw = true;
            assert_corpus_row(&row, dir.path(), &policy);
        }
    }
    assert!(saw, "no corpus rows tagged {tag}");
}

#[test]
fn cmd_c_keeps_a_comparison() {
    run_corpus_tag("comparison");
}

#[test]
fn a_pattern_colon_is_not_a_drive() {
    run_corpus_tag("pattern");
}

#[test]
fn a_url_is_not_a_workspace_secret() {
    run_corpus_tag("url");
    let policy = DenyPolicy::default();
    reject_command_secret_path_tokens(
        "curl https://example.com/.env",
        std::path::Path::new("."),
        &policy,
    )
    .expect("https url is not a command secret");
    let err =
        reject_command_secret_path_tokens("git show HEAD:.env", std::path::Path::new("."), &policy)
            .expect_err("HEAD:.env stays denied");
    assert!(
        err.to_string().contains(".env"),
        "HEAD:.env must still be the command-token deny, got {err}"
    );
}
