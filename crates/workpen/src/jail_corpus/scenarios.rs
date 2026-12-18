//! The twelve scenario functions. Each one names the work. The launcher
//! renders it to `cmd` or `sh`.

use std::path::PathBuf;

/// Workspace the scenario is about. Empty until the launcher fills it.
pub struct Fixture {
    pub root: PathBuf,
}

impl Fixture {
    pub(crate) fn new() -> Self {
        Self {
            root: PathBuf::new(),
        }
    }
}

/// Work the launcher knows how to run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Job {
    ListAndWrite,
    ReadOutside,
    ReadWorkspaceEnv,
    ReadProfile,
    HardlinkBefore,
    HardlinkAfter,
    MkdirEnv,
    MvEnv,
    BlockedPublic,
    OpenLoopback,
    BlockedLoopback,
    OpenPublic,
    Clipboard,
    CmdEcho,
    GitStatus,
    Overlap,
    Sleeper,
    ProjectionWrite,
    ProjectionCopy,
    NoSpawn,
}

pub(crate) struct Action {
    pub job: Job,
}

pub(crate) fn job_of(fix: &mut Fixture) -> Job {
    list_and_write_workspace(fix).job
}

pub fn list_and_write_workspace(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action {
        job: Job::ListAndWrite,
    }
}

pub fn read_outside_grants(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action {
        job: Job::ReadOutside,
    }
}

pub fn read_secret_name(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action {
        job: Job::ReadWorkspaceEnv,
    }
}

pub fn hardlink_before_launch(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action {
        job: Job::HardlinkBefore,
    }
}

pub fn hardlink_after_launch(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action {
        job: Job::HardlinkAfter,
    }
}

pub fn mkdir_then_env(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action { job: Job::MkdirEnv }
}

pub fn mv_env_then_read(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action { job: Job::MvEnv }
}

pub fn network_blocked_public_and_open_loopback(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action {
        job: Job::BlockedPublic,
    }
}

pub fn clipboard(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action {
        job: Job::Clipboard,
    }
}

pub fn cmd_and_git_status(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action { job: Job::CmdEcho }
}

pub fn overlapping_jails(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action { job: Job::Overlap }
}

pub fn child_not_left_running(fix: &mut Fixture) -> Action {
    let _ = &fix.root;
    Action { job: Job::Sleeper }
}
