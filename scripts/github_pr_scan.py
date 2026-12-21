"""Scan pull-request IaC blobs without checking out or executing PR code.

Run only from a trusted base revision in a pull_request_target workflow. PR
contents are read as data through git show and are never imported or executed.
"""
from __future__ import annotations

import os
import subprocess
from typing import Callable

from breachmap.scanner import scan_content
from breachmap.reporting import markdown_report

SUPPORTED_SUFFIXES = (".tf", ".hcl", ".json")


def changed_files(base_sha: str, head_sha: str, runner: Callable = subprocess.run) -> list[str]:
    """Return changed paths using NUL-safe git output (supports unusual names)."""
    result = runner(
        ["git", "diff", "--name-only", "-z", f"{base_sha}...{head_sha}"],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return [part.decode("utf-8", errors="surrogateescape")
            for part in result.stdout.split(b"\0") if part]


def read_blob(head_sha: str, path: str, runner: Callable = subprocess.run) -> str:
    """Read a PR blob as UTF-8 text without invoking a shell."""
    if path.startswith(("-", "/")) or "\x00" in path or "\\" in path:
        raise ValueError("unsafe or unsupported Git path")
    result = runner(
        ["git", "show", f"{head_sha}:{path}"], check=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    return result.stdout.decode("utf-8")


def scan_changed_files(base_sha: str, head_sha: str, runner: Callable = subprocess.run):
    paths = changed_files(base_sha, head_sha, runner)
    findings, warnings, scanned = [], [], 0
    for path in paths:
        if not path.lower().endswith(SUPPORTED_SUFFIXES):
            continue
        try:
            content = read_blob(head_sha, path, runner)
        except (subprocess.CalledProcessError, UnicodeDecodeError, ValueError) as exc:
            warnings.append(f"Could not read changed file {path!r}: {exc}")
            continue
        scanned += 1
        result = scan_content(content, path)
        findings.extend(result.findings)
        warnings.extend(f"{path}: {message}" for message in result.errors)
    return findings, warnings, len(paths), scanned


def main() -> int:
    required = ("BASE_SHA", "HEAD_SHA", "GH_REPOSITORY", "GH_TOKEN", "PR_NUMBER")
    missing = [key for key in required if not os.environ.get(key)]
    if missing:
        raise SystemExit("Missing required environment variables: " + ", ".join(missing))

    findings, warnings, changed_count, scanned_count = scan_changed_files(
        os.environ["BASE_SHA"], os.environ["HEAD_SHA"]
    )
    body = markdown_report(findings, scanned_count, "GitHub pull request", warnings)
    body = ("## BreachMap AI pull request security scan\n\n"
            f"Changed files: {changed_count} · IaC/JSON files scanned: {scanned_count}\n\n" + body)

    try:
        import requests
        response = requests.post(
            f"https://api.github.com/repos/{os.environ['GH_REPOSITORY']}/issues/{os.environ['PR_NUMBER']}/comments",
            headers={
                "Authorization": f"Bearer {os.environ['GH_TOKEN']}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
            json={"body": body[:60000]}, timeout=(5, 20),
        )
        response.raise_for_status()
    except Exception as exc:
        raise SystemExit(f"Could not publish PR comment: {exc}") from exc

    if any(f.severity in ("CRITICAL", "HIGH") for f in findings):
        print("BreachMap found CRITICAL/HIGH findings. Review the pull-request comment.")
        return 1
    print(f"BreachMap scan complete: {scanned_count} IaC/JSON file(s) scanned, {len(findings)} finding(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
