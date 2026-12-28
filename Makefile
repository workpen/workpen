.PHONY: help check

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | \
		awk 'BEGIN {FS = ":.*?## "}; {printf "  %-12s %s\n", $$1, $$2}'

check: ## fmt, clippy, test, deny, trigger lock, feature graph
	@command -v cargo-deny >/dev/null || { \
		printf '%s\n' 'cargo-deny 0.20.2 is required, same as CI: cargo install cargo-deny --version 0.20.2 --locked'; \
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
	cargo deny check
	python3 scripts/test_workflow_triggers.py
	python3 scripts/check_feature_graph.py
