#!/usr/bin/env python3
"""mxc-sdk and wslc feature-graph guards.

`make check` and the non-Windows CI test job both run this script.
The cargo tree check is the host graph. Windows skips it: that host
graph includes mxc-sdk, and CI does not run the tree check there.
The metadata checks use `--filter-platform` and run on every OS.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

# Same platforms as the "wslc feature stays off" CI step.
STAYS_OFF = (
    ("x86_64-pc-windows-msvc", True),
    ("aarch64-pc-windows-msvc", True),
    ("x86_64-unknown-linux-gnu", False),
)

# The "links when requested" CI step checks x86_64 Windows and Linux only.
LINKS_WHEN_REQUESTED = (
    ("x86_64-pc-windows-msvc", True),
    ("x86_64-unknown-linux-gnu", False),
)


def run_cargo(args: list[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            ["cargo", *args],
            cwd=ROOT,
            text=True,
            encoding="utf-8",
            stdout=subprocess.PIPE,
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except FileNotFoundError:
        sys.exit("cargo is required for the feature-graph checks")


def require_stdout(completed: subprocess.CompletedProcess[str]) -> str:
    if completed.returncode != 0:
        sys.exit(completed.returncode)
    return completed.stdout


def resolve(platform: str, features: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    raw = require_stdout(
        run_cargo(
            [
                "metadata",
                "--locked",
                "--format-version",
                "1",
                "--filter-platform",
                platform,
                "--features",
                features,
            ]
        )
    )
    data = json.loads(raw)
    names = {pkg["id"]: pkg["name"] for pkg in data["packages"]}
    nodes = data["resolve"]["nodes"]
    sdk = [node for node in nodes if names[node["id"]] == "mxc-sdk"]
    workpen = [node for node in nodes if names[node["id"]] == "workpen"]
    return sdk, workpen


def tree_omits_mxc_sdk() -> None:
    completed = run_cargo(
        [
            "tree",
            "-p",
            "workpen",
            "--locked",
            "--features",
            "mxc",
            "-i",
            "mxc-sdk",
            "--prefix",
            "none",
        ]
    )
    found = completed.stdout
    print(found, end="" if found.endswith("\n") else "\n")
    if completed.returncode != 0:
        sys.exit(completed.returncode)
    if "mxc-sdk" in found:
        print("mxc-sdk compiled into the Unix feature graph")
        sys.exit(1)


def wslc_stays_off() -> None:
    for platform, expect_sdk in STAYS_OFF:
        sdk, workpen = resolve(platform, "gc,nono,mxc,docker")
        if len(workpen) != 1:
            sys.exit(f"{platform}: expected one workpen node")
        enabled = workpen[0]["features"]
        if "mxc" not in enabled or "wslc" in enabled:
            sys.exit(f"{platform}: workpen features {enabled}")
        if expect_sdk:
            if len(sdk) != 1:
                sys.exit(f"{platform}: expected mxc-sdk in the graph, got {len(sdk)}")
            sdk_features = sdk[0]["features"]
            if "wslc" in sdk_features or "link-wslcsdk" in sdk_features:
                sys.exit(f"{platform}: mxc-sdk features {sdk_features}")
            print(f"OK: {platform} mxc-sdk features={sdk_features}", flush=True)
        else:
            if sdk:
                sys.exit(f"{platform}: mxc-sdk compiled into the Unix feature graph")
            print(f"OK: {platform} mxc-sdk absent", flush=True)


def wslc_links_when_requested() -> None:
    for platform, expect_sdk in LINKS_WHEN_REQUESTED:
        sdk, _workpen = resolve(platform, "gc,nono,mxc,docker,wslc")
        if expect_sdk:
            if len(sdk) != 1:
                sys.exit(f"{platform}: expected mxc-sdk")
            features = sdk[0]["features"]
            if "wslc" not in features or "link-wslcsdk" not in features:
                sys.exit(f"{platform}: mxc-sdk features {features}")
            print(f"OK: {platform} mxc-sdk features={features}", flush=True)
        elif sdk:
            sys.exit(f"{platform}: mxc-sdk compiled into the Unix feature graph")
        else:
            print(f"OK: {platform} mxc-sdk absent", flush=True)


def main() -> None:
    if sys.platform == "win32":
        print("SKIP: cargo tree mxc-sdk check on Windows", flush=True)
    else:
        tree_omits_mxc_sdk()
    wslc_stays_off()
    wslc_links_when_requested()


if __name__ == "__main__":
    main()
