"""
The release workflow publishes only when every part succeeded.

The gate step's script and the expression that feeds it run here as written in
.github/workflows/release.yaml, against the results GitHub gives a job: success, failure,
cancelled (a job past its timeout) and skipped (a job whose own dependency failed).
"""

import json
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parents[2] / ".github/workflows/release.yaml"
JOBS: dict[str, Any] = yaml.safe_load(WORKFLOW.read_text())["jobs"]
RELEASE = JOBS["release"]
GATE = RELEASE["steps"][0]


def expression(text: str, mode: str, upload_ios: bool) -> Any:
    """A `${{ }}` expression of `&&`, `||`, `==` and string literals, evaluated as GitHub does."""
    inner = re.fullmatch(r"\$\{\{(.*)\}\}", text.strip(), re.DOTALL)
    assert inner, text
    python = (
        inner.group(1)
        .replace("needs.guard.outputs.mode", repr(mode))
        .replace("inputs.upload_ios", repr(upload_ios))
        .replace("&&", " and ")
        .replace("||", " or ")
    )
    return eval(python, {"__builtins__": {}})


def gate_passes(results: dict[str, str], mode: str = "publish", upload_ios: bool = False) -> bool:
    """Whether the gate lets a release through; a job not named in `results` succeeded."""
    needs = {
        job: {"result": results.get(job, "success"), "outputs": {}} for job in RELEASE["needs"]
    }
    env = {
        "NEEDS": json.dumps(needs),
        "MAY_SKIP": expression(GATE["env"]["MAY_SKIP"], mode, upload_ios),
        "PATH": "/usr/bin:/bin",
    }
    run = subprocess.run(["bash", "-e", "-c", GATE["run"]], env=env, capture_output=True)
    return run.returncode == 0


def test_the_release_waits_for_every_job_of_the_workflow() -> None:
    assert set(RELEASE["needs"]) == set(JOBS) - {"release"}


@pytest.mark.parametrize(
    ("job", "result"),
    [
        ("ios", "skipped"),
        ("ios-compile", "failure"),
        ("binaries", "cancelled"),
        ("e2e", "skipped"),
        ("ios-distribute", "skipped"),
        ("android-distribute", "skipped"),
    ],
)
def test_a_part_that_did_not_succeed_stops_a_release(job: str, result: str) -> None:
    assert gate_passes({})
    assert not gate_passes({job: result})


def test_a_dry_run_skips_only_the_deliveries_it_was_not_asked_for() -> None:
    deliveries = {"ios-distribute": "skipped", "android-distribute": "skipped"}
    assert gate_passes(deliveries, mode="dry_run")
    assert not gate_passes(deliveries, mode="dry_run", upload_ios=True)
    assert gate_passes({"android-distribute": "skipped"}, mode="dry_run", upload_ios=True)
    assert not gate_passes(deliveries | {"android": "skipped"}, mode="dry_run")


def test_nothing_is_published_before_the_gate_and_the_chart_goes_last() -> None:
    publishing = [
        step.get("name") or step.get("uses")
        for step in RELEASE["steps"]
        if "'publish'" in str(step.get("if", ""))
    ]
    assert publishing[-1] == "Chart"
    assert publishing.index("GitHub Release") < publishing.index("Image latest tag")
    for name, job in JOBS.items():
        if name == "release":
            continue
        text = yaml.safe_dump(job)
        assert "helm push" not in text and "imagetools" not in text, name
        assert "tags:" not in text, f"{name} tags an image"


def test_testers_get_a_build_only_after_the_end_to_end_proof() -> None:
    for delivery in ("ios-distribute", "android-distribute"):
        assert "e2e" in JOBS[delivery]["needs"]


def test_the_release_assets_carry_no_debug_symbols() -> None:
    assets = next(step for step in RELEASE["steps"] if step.get("name") == "Assets and checksums")
    assert "dSYM" not in assets["run"]


def test_the_tarball_and_the_image_carry_the_licence_and_the_notices() -> None:
    package = next(step for step in JOBS["binaries"]["steps"] if step.get("name") == "Package")
    packed = next(line for line in package["run"].splitlines() if line.startswith("cp "))
    assert "LICENSE" in packed.split() and "crates/cli/THIRD-PARTY-NOTICES.txt" in packed.split()
    prod = (WORKFLOW.parents[2] / "docker/Dockerfile").read_text().split("AS prod")[1]
    assert "COPY LICENSE ./" in prod and "/build/THIRD-PARTY-NOTICES.txt ./" in prod
