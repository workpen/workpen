#!/usr/bin/env python3
"""Lock Recipe A and the cheap release-please split."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"


def _on_block(text: str) -> str:
    start = text.index("\non:")
    rest = text[start + 1 :]
    end = rest.index("\njobs:")
    block = rest[:end]
    lines = []
    for line in block.splitlines():
        stripped = line.split("#", 1)[0].rstrip()
        if stripped:
            lines.append(stripped)
    return "\n".join(lines)


class WorkflowTriggerTests(unittest.TestCase):
    def test_ci_has_no_push_compile(self) -> None:
        on_block = _on_block((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
        self.assertIn("pull_request:", on_block)
        self.assertIn("workflow_dispatch:", on_block)
        self.assertNotIn("push:", on_block)
        self.assertNotIn("tags:", on_block)

    def test_actionlint_is_not_an_install_action_tool(self) -> None:
        # actionlint is a Go binary, not a crates.io crate. install-action
        # falls back to cargo-binstall and fails with "actionlint is not found".
        # The rhysd action builds that binary in Docker, and anonymous
        # Docker Hub pulls return 401 and 429.
        text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        self.assertNotIn("tool: actionlint@", text)
        self.assertNotIn("rhysd/actionlint@", text)
        self.assertIn("rhysd/actionlint/releases/download/", text)
        self.assertIn("ver=1.7.12", text)
        self.assertIn(
            "8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8",
            text,
        )

    def test_gitleaks_is_not_an_install_action_tool(self) -> None:
        # Same class as actionlint: gitleaks is Go, not crates.io.
        text = (WORKFLOWS / "security.yml").read_text(encoding="utf-8")
        self.assertNotIn("tool: gitleaks@", text)
        self.assertIn("gitleaks/gitleaks/releases/download/", text)
        self.assertIn("ver=8.30.1", text)
        self.assertNotIn("ver=8.24.3", text)

    def test_security_has_trivy_and_weekly_deny(self) -> None:
        text = (WORKFLOWS / "security.yml").read_text(encoding="utf-8")
        script = (ROOT / ".github/scripts/trivy-fs.sh").read_text(encoding="utf-8")
        self.assertIn("aquasecurity/setup-trivy@", text)
        self.assertIn(".github/scripts/trivy-fs.sh", text)
        self.assertIn("restore-keys: cache-trivy-", text)
        self.assertIn("failed to download vulnerability DB", script)
        self.assertIn("--skip-db-update", script)
        self.assertIn("name: cargo-deny", text)
        self.assertIn("github.event_name == 'schedule'", text)

    def test_fossa_analyzes_when_key_present(self) -> None:
        text = (WORKFLOWS / "fossa.yml").read_text(encoding="utf-8")
        self.assertIn("fossas/fossa-action@", text)
        self.assertIn("steps.check-key.outputs.skip != 'true'", text)

    def test_release_please_uses_simple_for_virtual_workspace(self) -> None:
        text = (ROOT / "release-please-config.json").read_text(encoding="utf-8")
        self.assertIn('"release-type": "simple"', text)
        self.assertNotIn('"release-type": "rust"', text)
        self.assertIn("crates/workpen/Cargo.toml", text)
        self.assertIn("crates/workpen-cli/Cargo.toml", text)

    def test_release_please_is_main_only(self) -> None:
        text = (WORKFLOWS / "release-please.yml").read_text(encoding="utf-8")
        on_block = _on_block(text)
        self.assertIn("push:", on_block)
        self.assertIn("branches: [main]", on_block)
        self.assertIn("workflow_dispatch:", on_block)
        self.assertNotIn("pull_request:", on_block)
        self.assertNotRegex(text, r"cargo (test|nextest|clippy|fuzz)")

    def test_release_please_syncs_cargo_lock(self) -> None:
        text = (WORKFLOWS / "release-please.yml").read_text(encoding="utf-8")
        self.assertIn("sync-release-pr-versions:", text)
        self.assertIn("scripts/sync-cargo-lock-workspace-versions.sh", text)
        self.assertIn("tag_name: ${{ steps.rp.outputs.tag_name }}", text)
        self.assertIn("needs.release-please.outputs.release_created == 'true'", text)
        self.assertIn("uses: ./.github/workflows/sign-release.yml", text)
        self.assertIn("uses: ./.github/workflows/publish-crates.yml", text)
        self.assertEqual(text.count("tag: ${{ needs.release-please.outputs.tag_name }}"), 2)
        self.assertNotIn("cargo generate-lockfile", text)
        script = (ROOT / "scripts" / "sync-cargo-lock-workspace-versions.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn("cargo check -p workpen", script)
        self.assertIn("cargo metadata --locked", script)
        self.assertNotIn("generate-lockfile", script)

    def test_release_please_uses_app_token(self) -> None:
        text = (WORKFLOWS / "release-please.yml").read_text(encoding="utf-8")
        pin = "actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc"
        token = "token: ${{ steps.app-token.outputs.token }}"
        self.assertEqual(text.count(pin), 3)
        self.assertEqual(text.count("id: app-token"), 3)
        self.assertEqual(
            text.count("client-id: ${{ vars.AUTO_APPROVE_CLIENT_ID }}"), 3
        )
        self.assertEqual(
            text.count("private-key: ${{ secrets.AUTO_APPROVE_PRIVATE_KEY }}"),
            3,
        )
        self.assertEqual(text.count(token), 2)
        release, sync = text.split("sync-release-pr-versions:", 1)
        self.assertIn(token, release)
        self.assertIn(token, sync)
        self.assertNotIn("secrets.GITHUB_TOKEN", text)
        self.assertNotIn("x-access-token:", text)
        self.assertNotIn("persist-credentials:", text)

    def test_auto_merge_uses_app_token(self) -> None:
        pin = "actions/create-github-app-token@f418cff399f7aef4c2f0ad47e25ca7a6abbdd6fc"
        token = "GH_TOKEN: ${{ steps.app-token.outputs.token }}"
        text = (WORKFLOWS / "auto-approve.yml").read_text(encoding="utf-8")
        self.assertIn(pin, text)
        self.assertIn("permission-contents: write", text)
        merge = text.split("name: Enable auto-merge", 1)[1]
        self.assertIn(token, merge)
        self.assertNotIn("secrets.GITHUB_TOKEN", merge)
        self.assertIn("!startsWith(github.head_ref, 'release-please')", merge)
        dependabot = (WORKFLOWS / "dependabot-auto-merge.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn(pin, dependabot)
        approve, merge_dep = dependabot.split(
            "name: Enable auto-merge for patch and minor updates", 1
        )
        self.assertIn("secrets.GITHUB_TOKEN", approve)
        self.assertIn(token, merge_dep)
        self.assertNotIn("secrets.GITHUB_TOKEN", merge_dep)

    def test_auto_merge_skips_release_please_head(self) -> None:
        text = (WORKFLOWS / "auto-approve.yml").read_text(encoding="utf-8")
        self.assertIn("!startsWith(github.head_ref, 'release-please')", text)
        self.assertIn("autorelease: pending", text)

    def test_auto_approve_release_please_without_self_approve(self) -> None:
        text = (WORKFLOWS / "auto-approve.yml").read_text(encoding="utf-8")
        approve_idx = text.index("name: Auto-approve PR")
        skip_idx = text.index("name: Skip self-approve")
        merge_idx = text.index("name: Enable auto-merge")
        self.assertLess(approve_idx, skip_idx)
        approve_block = text[approve_idx:skip_idx]
        self.assertIn("github-actions[bot]", approve_block)
        self.assertNotIn("release-please", approve_block)
        self.assertIn("hmarr/auto-approve-action@", approve_block)
        merge_block = text[merge_idx:]
        self.assertIn("!startsWith(github.head_ref, 'release-please')", merge_block)

    def test_release_please_parses_commits_since_latest_release(self) -> None:
        # The pull request token cannot read squash_merge_commit_message.
        # A job that requires that field stays red. The main parse job
        # reads commits, which contents:read can see.
        release = (WORKFLOWS / "release-please.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/release_please_commit_parse.mjs", release)
        self.assertIn("@conventional-commits/parser@0.4.1", release)
        self.assertNotIn("squash_merge_commit_message", (WORKFLOWS / "pr-title.yml").read_text(encoding="utf-8"))

    def test_release_please_parser_rejects_nested_parentheses(self) -> None:
        node = shutil.which("node")
        npm = shutil.which("npm")
        if node is None or npm is None:
            self.fail("node and npm are required to parse release commits")
        prefix = Path(tempfile.gettempdir()) / "workpen-rp-parse"
        module = prefix / "node_modules" / "@conventional-commits" / "parser"
        if not module.exists():
            subprocess.check_call(
                [
                    npm,
                    "install",
                    "--prefix",
                    str(prefix),
                    "@conventional-commits/parser@0.4.1",
                ],
            )
        env = os.environ.copy()
        env["NODE_PATH"] = str(prefix / "node_modules")
        subprocess.check_call(
            [
                node,
                str(ROOT / "scripts" / "release_please_commit_parse.mjs"),
                "--self-test",
            ],
            env=env,
        )

    def test_cheap_pr_status_checks_do_not_cancel(self) -> None:
        for name in ("pr-title.yml", "dco.yml"):
            text = (WORKFLOWS / name).read_text(encoding="utf-8")
            self.assertIn("cancel-in-progress: false", text, name)

    def test_publish_crates_is_tag_or_dispatch(self) -> None:
        text = (WORKFLOWS / "publish-crates.yml").read_text(encoding="utf-8")
        on_block = _on_block(text)
        self.assertIn("workflow_call:", on_block)
        self.assertIn("workflow_dispatch:", on_block)
        self.assertNotIn("tags:", on_block)
        self.assertNotIn("pull_request:", on_block)
        self.assertNotIn("branches:", on_block)
        self.assertIn("id-token: write", text)
        self.assertIn("crates-io-auth-action", text)
        self.assertNotIn("CARGO_REGISTRY_TOKEN: ${{ secrets.", text)

    def test_publish_crates_refuses_before_oidc(self) -> None:
        text = (WORKFLOWS / "publish-crates.yml").read_text(encoding="utf-8")
        refuse_idx = text.index("name: Refuse while unpublished")
        auth_idx = text.index("name: Authenticate with crates.io")
        self.assertLess(refuse_idx, auth_idx)
        refuse_block = text[refuse_idx:auth_idx]
        self.assertNotIn("crates-io-auth-action", refuse_block)
        self.assertIn("skip=true", refuse_block)
        self.assertIn("id: unpublished", refuse_block)
        auth_block = text[auth_idx:]
        self.assertIn("steps.unpublished.outputs.skip != 'true'", auth_block)
        self.assertIn("cargo publish -p workpen", text)
        self.assertIn("cargo publish -p workpen-cli", text)

    def test_stealth_job_is_launch_standin(self) -> None:
        text = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("name: Stealth", text)
        self.assertIn("Stealth assert retired after launch", text)
        self.assertNotIn("assert-stealth.sh", text)

    def test_msrv_is_1_95(self) -> None:
        toolchain = (ROOT / "rust-toolchain.toml").read_text(encoding="utf-8")
        self.assertIn('channel = "1.95"', toolchain)
        ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        self.assertIn('toolchain: "1.95"', ci)
        self.assertNotIn('toolchain: "1.85"', ci)
        publish = (WORKFLOWS / "publish-crates.yml").read_text(encoding="utf-8")
        self.assertIn('toolchain: "1.95"', publish)
        cargo = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
        self.assertIn('rust-version = "1.95"', cargo)

    def test_zizmor_ignores_dependabot_pull_request_target(self) -> None:
        text = (ROOT / ".github" / "zizmor.yml").read_text(encoding="utf-8")
        self.assertIn("dangerous-triggers:", text)
        self.assertIn("dependabot-auto-merge.yml", text)
        wf = (WORKFLOWS / "dependabot-auto-merge.yml").read_text(encoding="utf-8")
        self.assertIn("pull_request_target:", wf)
        self.assertIn("does not checkout the PR HEAD", wf)
        self.assertNotIn("actions/checkout@", wf)

    def test_dependabot_write_is_job_level(self) -> None:
        text = (WORKFLOWS / "dependabot-auto-merge.yml").read_text(encoding="utf-8")
        top = text.split("\njobs:", 1)[0]
        self.assertIn("contents: read", top)
        self.assertNotIn("contents: write", top)
        self.assertNotIn("pull-requests: write", top)
        job = text.split("\njobs:", 1)[1]
        self.assertIn("contents: write", job)
        self.assertIn("pull-requests: write", job)

    def test_sign_release_attaches_intoto_not_ci_push(self) -> None:
        ci_on = _on_block((WORKFLOWS / "ci.yml").read_text(encoding="utf-8"))
        self.assertNotIn("push:", ci_on)
        text = (WORKFLOWS / "sign-release.yml").read_text(encoding="utf-8")
        on_block = _on_block(text)
        self.assertIn("workflow_call:", on_block)
        self.assertIn("workflow_dispatch:", on_block)
        self.assertNotIn("types: [published]", on_block)
        self.assertNotIn("pull_request:", on_block)
        self.assertNotIn("slsa-github-generator", text)
        top = text.split("\njobs:", 1)[0]
        self.assertIn("contents: read", top)
        self.assertNotIn("contents: write", top)
        job = text.split("\njobs:", 1)[1]
        self.assertIn("contents: write", job)
        self.assertIn("id-token: write", job)
        self.assertIn("attestations: write", job)
        self.assertIn("actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8", text)
        self.assertIn("workpen-cli-x86_64-unknown-linux-gnu.tar.gz", text)
        for triple in (
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "aarch64-apple-darwin",
            "x86_64-apple-darwin",
        ):
            self.assertIn(triple, text)
            self.assertIn(f"workpen-cli-{triple}.tar.gz", text)
        self.assertIn("ubuntu-24.04-arm", text)
        self.assertIn("os: macos-15-intel", text)
        self.assertIn("os: macos-15", text)
        self.assertIn("cargo build --release --locked -p workpen-cli", text)
        self.assertNotIn("--no-default-features", text)
        self.assertNotIn("cosign", text)
        binstall = (ROOT / "crates" / "workpen-cli" / "Cargo.toml").read_text(
            encoding="utf-8"
        )
        self.assertIn("workpen-cli-{ target }.tar.gz", binstall)
        self.assertIn('bin-dir = "workpen{ binary-ext }"', binstall)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("cargo binstall workpen-cli", readme)
        self.assertIn("cargo install workpen-cli --locked", readme)
        self.assertIn("scripts/attach-release-provenance.sh", text)
        self.assertNotIn('TAG="${TAG}"', text)
        self.assertIn('toolchain: "1.95"', text)
        self.assertIn("path: publisher", text)
        self.assertIn("path: crate", text)
        self.assertIn("ref: ${{ github.sha }}", text)
        self.assertIn("publisher/scripts/attach-release-provenance.sh", text)
        self.assertIn("working-directory: crate", text)
        script = (ROOT / "scripts" / "attach-release-provenance.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('ARTIFACTS=$(cd "$ARTIFACTS" && pwd)', script)
        self.assertIn(".intoto.jsonl", script)
        self.assertIn("gh attestation download", script)
        self.assertNotIn("cosign", script)

    def test_scorecard_is_main_schedule_no_compile(self) -> None:
        text = (WORKFLOWS / "scorecard.yml").read_text(encoding="utf-8")
        on_block = _on_block(text)
        self.assertIn("push:", on_block)
        self.assertIn("branches: [main]", on_block)
        self.assertIn("schedule:", on_block)
        self.assertIn("workflow_dispatch:", on_block)
        self.assertNotIn("pull_request:", on_block)
        self.assertIn("ossf/scorecard-action@", text)
        self.assertIn("publish_results: true", text)
        self.assertNotRegex(text, r"cargo (test|nextest|clippy)")

    def test_ci_enables_gc_and_nono_features(self) -> None:
        ci = (WORKFLOWS / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("--features gc,nono", ci)
        self.assertNotIn("--features gc --", ci)
        makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
        self.assertIn("--features gc,nono", makefile)


if __name__ == "__main__":
    unittest.main()
