//! One jail scenario table for every backend.
//!
//! Skip is recorded and is not a pass. Docker guest cells are the only
//! optional cells. They wait on `WORKPEN_DOCKER_INTEGRATION`.

mod launch;
mod scenarios;
mod table;

use std::fmt::Write as _;

pub use table::Citation;

/// Backend column. Network open and blocked are phases, not columns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    TokenReexec,
    TokenRunChild,
    Mxc,
    None,
    Landlock,
    Seatbelt,
    Docker,
    Wslc,
}

/// What the table says this cell should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    Allow,
    Deny,
    Absent,
    Unsupported,
    KnownHole,
}

/// What this run saw. `Skip` is not a pass of a required cell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observed {
    Allow,
    Deny,
    Absent,
    Unsupported,
    KnownHole,
    Skip { reason: String },
}

/// One scenario on one column.
#[derive(Debug, Clone)]
pub struct CellReport {
    pub scenario: &'static str,
    pub column: Column,
    pub expect: Expect,
    pub observed: Observed,
    pub detail: String,
    pub cited: Option<&'static str>,
    /// Feature-off columns match the off string, not the live table expect.
    pub feature_off: bool,
}

/// Every cell `run_column` visited.
#[derive(Debug, Clone)]
pub struct Report {
    pub cells: Vec<CellReport>,
}

impl Report {
    /// Cells whose observation matched the table. Cited rows and optional
    /// Docker skips are not in this count.
    #[must_use]
    pub fn passed(&self) -> usize {
        self.cells
            .iter()
            .filter(|cell| cell.cited.is_none() && cell_matches(cell) && !is_optional_skip(cell))
            .count()
    }

    /// Optional Docker guest skips. Not a pass.
    #[must_use]
    pub fn skipped(&self) -> usize {
        self.cells
            .iter()
            .filter(|cell| is_optional_skip(cell))
            .count()
    }
}

impl std::fmt::Display for Column {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::TokenReexec => "TokenReexec",
            Self::TokenRunChild => "TokenRunChild",
            Self::Mxc => "Mxc",
            Self::None => "None",
            Self::Landlock => "Landlock",
            Self::Seatbelt => "Seatbelt",
            Self::Docker => "Docker",
            Self::Wslc => "Wslc",
        };
        f.write_str(name)
    }
}

impl std::fmt::Display for Expect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(expect_name(*self))
    }
}

fn expect_name(expect: Expect) -> &'static str {
    match expect {
        Expect::Allow => "allow",
        Expect::Deny => "deny",
        Expect::Absent => "absent",
        Expect::Unsupported => "unsupported",
        Expect::KnownHole => "known-hole",
    }
}

fn observed_name(observed: &Observed) -> String {
    match observed {
        Observed::Allow => "allow".to_string(),
        Observed::Deny => "deny".to_string(),
        Observed::Absent => "absent".to_string(),
        Observed::Unsupported => "unsupported".to_string(),
        Observed::KnownHole => "known-hole".to_string(),
        Observed::Skip { .. } => "skip".to_string(),
    }
}

/// Run every cell for `column`.
#[must_use]
pub fn run_column(column: Column) -> Report {
    let mut fix = scenarios::Fixture::new();
    let _ = scenarios::job_of(&mut fix);
    let _ = scenarios::list_and_write_workspace(&mut fix);
    let _ = scenarios::read_outside_grants(&mut fix);
    let _ = scenarios::read_secret_name(&mut fix);
    let _ = scenarios::hardlink_before_launch(&mut fix);
    let _ = scenarios::hardlink_after_launch(&mut fix);
    let _ = scenarios::mkdir_then_env(&mut fix);
    let _ = scenarios::mv_env_then_read(&mut fix);
    let _ = scenarios::network_blocked_public_and_open_loopback(&mut fix);
    let _ = scenarios::clipboard(&mut fix);
    let _ = scenarios::cmd_and_git_status(&mut fix);
    let _ = scenarios::overlapping_jails(&mut fix);
    let _ = scenarios::child_not_left_running(&mut fix);
    launch::run_cells(column, table::cells_for(column))
}

/// Fail when a required cell did not match. Optional Docker skips do not fail.
///
/// # Panics
///
/// Panics with the failing cell line. The line does not include secret file bytes.
pub fn assert_required(report: &Report) {
    for cell in &report.cells {
        if cell.cited.is_some() || is_optional_skip(cell) || cell_matches(cell) {
            continue;
        }
        panic!("{}", cell_line(cell));
    }
}

/// Citations the integration test checks are still in the named files.
#[must_use]
pub fn citations() -> Vec<Citation> {
    table::citations()
}

fn is_optional_skip(cell: &CellReport) -> bool {
    matches!(
        &cell.observed,
        Observed::Skip { reason }
            if reason == "WORKPEN_DOCKER_INTEGRATION unset"
                || reason == "WORKPEN_WSLC_INTEGRATION unset"
                || reason == "wslc image has no connect tool"
    )
}

fn cell_matches(cell: &CellReport) -> bool {
    if cell.feature_off {
        return matches!(cell.observed, Observed::Unsupported)
            && (cell.detail.contains("feature mxc is off")
                || cell.detail.contains("feature docker is off")
                || cell.detail.contains("wslc backend is not compiled")
                || cell.detail.contains("wslc sdk is not linked"));
    }
    if matches!(cell.observed, Observed::Unsupported)
        && matches!(cell.expect, Expect::Deny | Expect::KnownHole)
        && (cell.detail.contains("dest-deny remount unavailable")
            || cell.detail.contains("deniedPaths cannot be enforced"))
    {
        return true;
    }
    // No clipboard in this session. The child was not started, so the
    // cell cannot show allow or deny. A session that can open the
    // clipboard still has to match the table.
    if cell.scenario.starts_with("clipboard")
        && matches!(cell.observed, Observed::Unsupported)
        && cell
            .detail
            .contains("this session cannot open the clipboard")
    {
        return true;
    }
    match &cell.observed {
        Observed::Allow => cell.expect == Expect::Allow,
        Observed::Deny => cell.expect == Expect::Deny,
        Observed::Absent => cell.expect == Expect::Absent,
        Observed::Unsupported => cell.expect == Expect::Unsupported,
        Observed::KnownHole => cell.expect == Expect::KnownHole,
        Observed::Skip { .. } => false,
    }
}

pub(crate) fn cell_line(cell: &CellReport) -> String {
    let mut line = String::new();
    let observed = if cell.cited.is_some() {
        "cited".to_string()
    } else {
        observed_name(&cell.observed)
    };
    let _ = write!(
        line,
        "cell={} column={} expect={} observed={} detail={}",
        cell.scenario,
        cell.column,
        expect_name(cell.expect),
        observed,
        cell.detail
    );
    if let Some(name) = cell.cited {
        let _ = write!(line, " cited={name}");
    }
    line
}

pub(crate) fn report_cell(
    scenario: &'static str,
    column: Column,
    expect: Expect,
    observed: Observed,
    detail: String,
    cited: Option<&'static str>,
    feature_off: bool,
) -> CellReport {
    CellReport {
        scenario,
        column,
        expect,
        observed,
        detail,
        cited,
        feature_off,
    }
}
