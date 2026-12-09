//! Required jail columns for this host. A skip is not a pass.

use workpen::jail_corpus::{CellReport, Report};
use workpen::jail_corpus::{Column, Expect, Observed, assert_required, citations, run_column};

fn required() -> Vec<Column> {
    let mut columns = vec![Column::Wslc, Column::Docker];
    #[cfg(windows)]
    columns.extend([
        Column::TokenReexec,
        Column::TokenRunChild,
        Column::Mxc,
        Column::None,
    ]);
    #[cfg(target_os = "linux")]
    columns.push(Column::Landlock);
    #[cfg(target_os = "macos")]
    columns.push(Column::Seatbelt);
    columns
}

#[test]
fn this_host_runs_required_columns() {
    for column in required() {
        let report = run_column(column);
        assert_required(&report);
    }
}

#[test]
fn skip_is_not_a_pass() {
    let report = Report {
        cells: vec![CellReport {
            scenario: "read_secret_name",
            column: Column::Landlock,
            expect: Expect::Deny,
            observed: Observed::Skip {
                reason: "not a docker guest".to_string(),
            },
            detail: "not a docker guest".to_string(),
            cited: None,
            feature_off: false,
        }],
    };
    let failed = std::panic::catch_unwind(|| assert_required(&report));
    assert!(failed.is_err(), "a required skip must fail");
    let optional = Report {
        cells: vec![CellReport {
            scenario: "cmd_and_git_status.git",
            column: Column::Docker,
            expect: Expect::Absent,
            observed: Observed::Skip {
                reason: "WORKPEN_DOCKER_INTEGRATION unset".to_string(),
            },
            detail: "WORKPEN_DOCKER_INTEGRATION unset".to_string(),
            cited: None,
            feature_off: false,
        }],
    };
    assert_eq!(optional.passed(), 0);
    assert_eq!(optional.skipped(), 1);
    assert_required(&optional);
}

#[test]
fn citations_name_live_fns() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let cites = citations();
    assert!(!cites.is_empty());
    for cite in cites {
        let path = root.join(cite.file);
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        let signature = format!("fn {}", cite.function);
        assert!(
            text.contains(&signature),
            "{} missing {signature}",
            cite.file
        );
        assert!(
            text.contains(cite.needle),
            "{} missing {}",
            cite.file,
            cite.needle
        );
    }
}
