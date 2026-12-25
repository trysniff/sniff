#!/usr/bin/env python3
"""GitHub Action wrapper around `sniff --since`.

Resolves the baseline commit, runs `sniff --since <rev> --format json`, renders a
concise Markdown digest for newly introduced or grown findings, and posts/updates a
PR comment or digest issue ONLY when findings exist (staying silent when clean).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DIGEST_MARKER = "<!-- sniff-digest -->"


def _git(repo: Path, args: list[str], check: bool = True) -> str:
    res = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if check and res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.strip()}")
    return res.stdout.strip()


def resolve_since_rev(
    repo: Path,
    explicit_since: str,
    event_name: str,
    event_payload: dict[str, Any],
    lookback_days: int = 7,
    lookback_commits: int = 15,
) -> tuple[str | None, str]:
    """Return `(base_sha, human_label)` or `(None, reason)` if no baseline exists."""
    head_sha = _git(repo, ["rev-parse", "HEAD"])
    if explicit_since.strip():
        resolved = _git(repo, ["rev-parse", "--verify", explicit_since.strip()])
        return resolved, explicit_since.strip()

    if event_name in ("pull_request", "pull_request_target"):
        pr = event_payload.get("pull_request") or {}
        base = pr.get("base") or {}
        base_sha = base.get("sha") or ""
        base_ref = base.get("ref") or ""
        for cand in [base_sha, f"origin/{base_ref}" if base_ref else ""]:
            if not cand:
                continue
            verified = _git(repo, ["rev-parse", "--verify", "--quiet", cand], check=False)
            if verified:
                return verified, base_ref or verified[:7]

    # Scheduled / workflow_dispatch / push: pick the last commit older than lookback_days.
    if lookback_days > 0:
        timed = _git(
            repo,
            ["rev-list", "-n", "1", f"--before={lookback_days} days ago", "HEAD"],
            check=False,
        )
        if timed and timed != head_sha:
            return timed, f"{lookback_days}d ago ({timed[:7]})"

    # Fallback: HEAD~N (clamped to the earliest available commit in shallow clones).
    first_parent = _git(repo, ["rev-list", "--first-parent", f"-n{lookback_commits + 1}", "HEAD"], check=False).splitlines()
    if len(first_parent) >= 2:
        fallback = first_parent[-1]
        return fallback, f"HEAD~{len(first_parent) - 1} ({fallback[:7]})"

    return None, "single-commit checkout (set fetch-depth: 0 or sufficient depth)"


def count_commits_between(repo: Path, base_sha: str, head_sha: str) -> int:
    out = _git(repo, ["rev-list", "--count", f"{base_sha}..{head_sha}"], check=False)
    try:
        return int(out)
    except ValueError:
        return 0


def _escape_cell(text: str, limit: int = 120) -> str:
    cleaned = " ".join(text.split()).replace("|", "\\|")
    if len(cleaned) > limit:
        return cleaned[: limit - 1] + "…"
    return cleaned


def _file_link(repo_slug: str, head_sha: str, file_path: str, line: int) -> str:
    label = f"`{file_path}:{line}`"
    if repo_slug and head_sha:
        quoted = urllib.parse.quote(file_path, safe="/")
        return f"[{label}](https://github.com/{repo_slug}/blob/{head_sha}/{quoted}#L{line})"
    return label


def render_digest_markdown(
    report: dict[str, Any],
    *,
    since_sha: str,
    since_label: str,
    head_sha: str,
    commit_count: int,
    repo_slug: str = "",
) -> str:
    """Render a compact, scannable Markdown digest for PR comments and weekly issues."""
    findings: list[dict[str, Any]] = report.get("findings") or []
    stats: dict[str, Any] = report.get("stats") or {}
    short_since = since_sha[:7]
    short_head = head_sha[:7]

    if not findings:
        return (
            f"{DIGEST_MARKER}\n"
            f"### Sniff Digest — Clean\n\n"
            f"No new or grown findings across `{short_since}..{short_head}` ({commit_count} commit(s)).\n"
        )

    new_cnt = sum(1 for f in findings if str(f.get("proof_fact", "")).startswith("[New since "))
    grew_cnt = sum(1 for f in findings if str(f.get("proof_fact", "")).startswith("[Grew "))
    mode_desc = (
        "Offline (`$0` deterministic)"
        if stats.get("offline")
        else f"Oracle-verified (`{stats.get('oracle_queries_sent', 0)}` queries, ~`${stats.get('estimated_cost_usd', 0.0):.4f}`)"
    )

    lines = [
        DIGEST_MARKER,
        f"## Sniff Digest — {len(findings)} new/grown finding(s) since `{since_label}`",
        "",
        (
            f"**Range:** `{short_since}..{short_head}` ({commit_count} commit(s)) · "
            f"**Breakdown:** {new_cnt} new, {grew_cnt} grown · "
            f"**Mode:** {mode_desc}"
        ),
        "",
        "| Tier | Kind | Location | Summary |",
        "| --- | --- | --- | --- |",
    ]

    for f in findings:
        tier = str(f.get("tier", "medium")).upper()
        kind = f.get("kind", "")
        loc = _file_link(repo_slug, head_sha, str(f.get("file", "")), int(f.get("line", 1)))
        summary = _escape_cell(str(f.get("proof_fact", "")), 130)
        lines.append(f"| **{tier}** | `{kind}` | {loc} | {summary} |")

    lines.append("")
    for f in findings:
        fid = f.get("id", "SNF")
        tier = str(f.get("tier", "medium")).upper()
        kind = f.get("kind", "")
        file_path = str(f.get("file", ""))
        line = int(f.get("line", 1))
        func = str(f.get("function", ""))
        lines.append(f"<details><summary><strong>{fid} [{tier}]</strong> <code>{kind}</code> — <code>{file_path}:{line}</code> (<code>{func}</code>)</summary>")
        lines.append("")
        lines.append(f"- **Observation:** {f.get('proof_fact', '')}")
        if f.get("secondary_file"):
            sec_link = _file_link(
                repo_slug,
                head_sha,
                str(f["secondary_file"]),
                int(f.get("secondary_line") or 1),
            )
            lines.append(f"- **Related / Canonical:** {sec_link} (`{f.get('secondary_function') or ''}`)")
        if f.get("detail"):
            lines.append(f"- **Why it matters:** {f['detail']}")
        if f.get("actionable_fix"):
            lines.append(f"- **Suggested fix:** {f['actionable_fix']}")
        lines.append("")
        lines.append("</details>")

    return "\n".join(lines) + "\n"


class GitHubApiClient:
    def __init__(self, token: str, api_base: str = "https://api.github.com"):
        self.token = token
        self.api_base = api_base.rstrip("/")

    def request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        url = f"{self.api_base}{path}"
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", f"Bearer {self.token}")
        req.add_header("Accept", "application/vnd.github+json")
        req.add_header("X-GitHub-Api-Version", "2022-11-28")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else None


def deliver_report(
    *,
    api: GitHubApiClient | None,
    repo_slug: str,
    event_name: str,
    event_payload: dict[str, Any],
    report_mode: str,
    issue_title_prefix: str,
    findings_count: int,
    markdown: str,
    since_label: str,
) -> str:
    """Post or update PR comment / digest issue only when findings exist (silent when clean)."""
    mode = report_mode.strip().lower()
    if mode == "auto":
        if event_name in ("pull_request", "pull_request_target"):
            mode = "pr-comment"
        elif event_name in ("schedule", "workflow_dispatch", "push"):
            mode = "issue"
        else:
            mode = "summary-only"

    if mode == "summary-only" or api is None or not repo_slug:
        return "summary-only"

    if mode == "pr-comment":
        pr_number = (event_payload.get("pull_request") or {}).get("number")
        if not pr_number:
            return "no-pr-number"
        comments = api.request("GET", f"/repos/{repo_slug}/issues/{pr_number}/comments?per_page=100") or []
        existing = next(
            (c for c in comments if DIGEST_MARKER in (c.get("body") or "")),
            None,
        )
        if findings_count == 0:
            if existing is not None:
                api.request(
                    "PATCH",
                    f"/repos/{repo_slug}/issues/comments/{existing['id']}",
                    {"body": markdown},
                )
                return "pr-comment-resolved"
            return "silent"
        if existing is not None:
            api.request(
                "PATCH",
                f"/repos/{repo_slug}/issues/comments/{existing['id']}",
                {"body": markdown},
            )
            return "pr-comment-updated"
        api.request(
            "POST",
            f"/repos/{repo_slug}/issues/{pr_number}/comments",
            {"body": markdown},
        )
        return "pr-comment-created"

    if mode == "issue":
        if findings_count == 0:
            return "silent"
        issues = api.request("GET", f"/repos/{repo_slug}/issues?state=open&per_page=50") or []
        existing_issue = next(
            (
                iss
                for iss in issues
                if "pull_request" not in iss
                and (
                    str(iss.get("title") or "").startswith(issue_title_prefix)
                    or DIGEST_MARKER in (iss.get("body") or "")
                )
            ),
            None,
        )
        title = f"{issue_title_prefix}: {findings_count} new/grown finding(s) since {since_label}"
        if existing_issue is not None:
            api.request(
                "PATCH",
                f"/repos/{repo_slug}/issues/{existing_issue['number']}",
                {"title": title, "body": markdown},
            )
            return "issue-updated"
        api.request(
            "POST",
            f"/repos/{repo_slug}/issues",
            {"title": title, "body": markdown},
        )
        return "issue-created"

    return "summary-only"


def _write_output(key: str, value: str) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if out_path:
        with open(out_path, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def _write_summary(markdown: str) -> None:
    sum_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if sum_path:
        with open(sum_path, "a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")


def main() -> int:
    workspace = Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
    target_rel = os.environ.get("SNIFF_ACTION_PATH", ".").strip() or "."
    target_path = (workspace / target_rel).resolve()
    binary = os.environ.get("SNIFF_ACTION_BINARY", "sniff").strip()
    explicit_since = os.environ.get("SNIFF_ACTION_SINCE", "")
    lookback_days = int(os.environ.get("SNIFF_ACTION_LOOKBACK_DAYS", "7") or "7")
    lookback_commits = int(os.environ.get("SNIFF_ACTION_LOOKBACK_COMMITS", "15") or "15")
    check_mode = os.environ.get("SNIFF_ACTION_CHECK", "slop").strip() or "slop"
    offline_in = os.environ.get("SNIFF_ACTION_OFFLINE", "false").strip().lower() == "true"
    api_key = os.environ.get("SNIFF_API_KEY", "").strip()
    max_queries = os.environ.get("SNIFF_ACTION_MAX_QUERIES", "24").strip() or "24"
    budget_usd = os.environ.get("SNIFF_ACTION_BUDGET_USD", "0.10").strip()
    report_mode = os.environ.get("SNIFF_ACTION_REPORT_MODE", "auto").strip() or "auto"
    issue_prefix = os.environ.get("SNIFF_ACTION_ISSUE_PREFIX", "[sniff] Slop digest").strip()
    fail_on_findings = os.environ.get("SNIFF_ACTION_FAIL_ON_FINDINGS", "false").strip().lower() == "true"
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "")
    github_token = os.environ.get("GITHUB_TOKEN", "").strip()
    api_base = os.environ.get("GITHUB_API_URL", "https://api.github.com")

    event_payload: dict[str, Any] = {}
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if event_path and Path(event_path).is_file():
        event_payload = json.loads(Path(event_path).read_text(encoding="utf-8"))

    head_sha = _git(workspace, ["rev-parse", "HEAD"])
    since_sha, since_label = resolve_since_rev(
        workspace,
        explicit_since,
        event_name,
        event_payload,
        lookback_days=lookback_days,
        lookback_commits=lookback_commits,
    )
    if not since_sha or since_sha == head_sha:
        msg = f"Sniff sweep skipped: {since_label} (no baseline commit difference).\n"
        print(msg, file=sys.stderr)
        _write_summary(f"### Sniff Digest — Skipped\n\n{msg}")
        _write_output("findings_count", "0")
        _write_output("since_rev", since_sha or "")
        _write_output("report_path", "")
        _write_output("status", "skipped")
        return 0

    commit_count = count_commits_between(workspace, since_sha, head_sha)
    use_offline = offline_in or not api_key
    if not offline_in and not api_key:
        print(
            "Sniff notice: no api_key provided; falling back to --offline deterministic mode.",
            file=sys.stderr,
        )

    runner_temp = Path(os.environ.get("RUNNER_TEMP", str(workspace)))
    report_path = runner_temp / "sniff-digest-report.json"

    cmd = [
        binary,
        str(target_path),
        "--skip-dotenv",
        "--check",
        check_mode,
        "--since",
        since_sha,
        "--max-queries",
        max_queries,
        "--format",
        "json",
        "--output",
        str(report_path),
    ]
    if use_offline:
        cmd.append("--offline")
    elif budget_usd:
        cmd.extend(["--budget-usd", budget_usd])

    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if proc.stderr:
        print(proc.stderr, file=sys.stderr)
    if proc.returncode not in (0, 1) or not report_path.is_file():
        print(f"Sniff failed with exit code {proc.returncode}", file=sys.stderr)
        return proc.returncode or 2

    report = json.loads(report_path.read_text(encoding="utf-8"))
    findings = report.get("findings") or []
    findings_count = len(findings)

    markdown = render_digest_markdown(
        report,
        since_sha=since_sha,
        since_label=since_label,
        head_sha=head_sha,
        commit_count=commit_count,
        repo_slug=repo_slug,
    )
    _write_summary(markdown)

    api = GitHubApiClient(github_token, api_base) if github_token else None
    delivery = deliver_report(
        api=api,
        repo_slug=repo_slug,
        event_name=event_name,
        event_payload=event_payload,
        report_mode=report_mode,
        issue_title_prefix=issue_prefix,
        findings_count=findings_count,
        markdown=markdown,
        since_label=since_label,
    )
    print(
        f"Sniff sweep complete: findings={findings_count} since={since_sha[:7]} delivery={delivery}",
        file=sys.stderr,
    )

    _write_output("findings_count", str(findings_count))
    _write_output("since_rev", since_sha)
    _write_output("report_path", str(report_path))
    _write_output("status", "findings" if findings_count > 0 else "clean")

    if findings_count > 0 and fail_on_findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
