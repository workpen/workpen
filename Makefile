.PHONY: help check

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

check: ## fmt, clippy, test, deny, trigger lock, feature graph, actionlint, zizmor; Windows also: cargo check -p workpen -p workpen-cli --locked --features gc,nono,mxc,docker --tests; cargo check -p workpen --locked --features nono,mxc,jail-corpus --tests; cargo check -p workpen-cli --locked --features wslc --tests; cargo test -p workpen --locked --features gc,nono,mxc,docker --lib wrap::windows_mxc::tests::working_directory_folds_slashes_to_the_grant -- --exact; cargo test -p workpen --locked --features gc,nono,mxc,docker --lib -- --exact wrap::psec_pool::tests::two_threads_install_the_pool_once wrap::psec_pool::tests::two_threads_hold_the_install_lock wrap::psec_pool::tests::create_security_environment_accepts_both_x64_prologues wrap::psec_pool::tests::x64_pool_hook_still_checks_the_prologue
	@command -v cargo-deny >/dev/null || { \
		printf '%s\n' 'cargo-deny 0.20.2 is required, same as CI: cargo install cargo-deny --version 0.20.2 --locked'; \
		exit 1; \
	}
	@command -v actionlint >/dev/null || { \
		printf '%s\n' 'actionlint 1.7.12 is required, same as CI: curl -sSfL https://github.com/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz (sha256 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8). Do not cargo-install actionlint.'; \
		exit 1; \
	}
	@command -v shellcheck >/dev/null || { \
		printf '%s\n' 'shellcheck is required, same as CI: apt-get install shellcheck'; \
		exit 1; \
	}
	@command -v zizmor >/dev/null || { \
		printf '%s\n' 'zizmor 1.16.0 is required, same as CI: install zizmor 1.16.0 (taiki-e/install-action tool zizmor@1.16.0)'; \
		exit 1; \
	}
	cargo fmt --check
	RUSTFLAGS="-D warnings" cargo clippy --locked --workspace --all-targets --features gc,nono -- -D warnings
	# -j 1: the workpen library and the workpen binary share doc/workpen (cargo#6313).
	RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --workspace --features gc,nono -j 1
	RUSTFLAGS="-D warnings" cargo test --locked --workspace --features gc,nono
	RUSTFLAGS="-D warnings" cargo test -p workpen --locked --features nono,docker --lib windows_docker::
	RUSTFLAGS="-D warnings" cargo clippy -p workpen --locked --all-targets --features nono,docker,jail-corpus -- -D warnings
	RUSTFLAGS="-D warnings" cargo test -p workpen --locked --features nono,docker --test windows_docker
	RUSTFLAGS="-D warnings" cargo test -p workpen --locked --features nono,jail-corpus --test jail_corpus
	RUSTFLAGS="-D warnings" cargo test -p workpen --locked --features nono,docker,jail-corpus --test jail_corpus
	RUSTFLAGS="-D warnings" cargo test -p workpen --locked --features nono,docker --test unix_docker
ifeq ($(OS),Windows_NT)
	# MXC SDK compile (windows-latest), then jail-corpus and wslc, then the two windows-latest lib tests. Linux and macOS do not run these.
	RUSTFLAGS="-D warnings" cargo check -p workpen -p workpen-cli --locked --features gc,nono,mxc,docker --tests
	RUSTFLAGS="-D warnings" cargo check -p workpen --locked --features nono,mxc,jail-corpus --tests
	RUSTFLAGS="-D warnings" cargo check -p workpen-cli --locked --features wslc --tests
	RUSTFLAGS="-D warnings" cargo test -p workpen --locked --features gc,nono,mxc,docker --lib wrap::windows_mxc::tests::working_directory_folds_slashes_to_the_grant -- --exact
	RUSTFLAGS="-D warnings" cargo test -p workpen --locked --features gc,nono,mxc,docker --lib -- --exact wrap::psec_pool::tests::two_threads_install_the_pool_once wrap::psec_pool::tests::two_threads_hold_the_install_lock wrap::psec_pool::tests::create_security_environment_accepts_both_x64_prologues wrap::psec_pool::tests::x64_pool_hook_still_checks_the_prologue
endif
	cargo deny check
	python3 scripts/test_workflow_triggers.py
	python3 scripts/check_feature_graph.py
	actionlint
	zizmor --min-severity=high .github/workflows
