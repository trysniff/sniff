#!/usr/bin/env python3
"""Stateless GitHub Action wrapper around `sniff --since`.

Resolves the baseline commit from git/GitHub event state (PR base SHA, previous
release tag, or an explicit `since` SHA/tag), runs `sniff --since <rev> --format json`,
writes a concise Markdown digest to the workflow Job Summary, and on pull_request
events posts/updates a single PR comment ONLY when findings exist.
"""

from __future__ import annotations

import html
import json
import os
import re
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


_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{40,64}$")


def _validate_rev_token(rev: str) -> str:
    cleaned = rev.strip()
    if not cleaned or cleaned.startswith("-") or any(ord(ch) < 32 for ch in cleaned):
        raise ValueError(f"Invalid git revision {rev!r}: must not be empty or start with '-'.")
    return cleaned


def _resolve_commit_sha(repo: Path, rev: str, *, check: bool = True) -> str:
    cleaned = _validate_rev_token(rev)
    args = ["rev-parse", "--verify", "--end-of-options", f"{cleaned}^{{commit}}"]
    if not check:
        args.insert(2, "--quiet")
    resolved = _git(repo, args, check=check)
    if resolved and not _HEX_SHA_RE.match(resolved):
        raise ValueError(f"Unexpected git commit SHA {resolved!r} for revision {rev!r}.")
    return resolved


def resolve_since_rev(
    repo: Path,
    explicit_since: str,
    event_name: str,
    event_payload: dict[str, Any],
    github_ref: str = "",
) -> tuple[str | None, str]:
    """Return `(base_sha, human_label)` or `(None, skip_reason)`.

    Raises `ValueError` when no baseline was supplied on manual/unsupported events
    or when a pull request base commit is unavailable in the local checkout.
    """
    if explicit_since.strip():
        rev = _validate_rev_token(explicit_since)
        resolved = _resolve_commit_sha(repo, rev, check=True)
        return resolved, rev

    if event_name in ("pull_request", "pull_request_target"):
        pr = event_payload.get("pull_request") or {}
        base = pr.get("base") or {}
        base_sha = base.get("sha") or ""
        base_ref = base.get("ref") or ""
        for cand in [base_sha, f"origin/{base_ref}" if base_ref else ""]:
            if not cand or cand.strip().startswith("-"):
                continue
            verified = _resolve_commit_sha(repo, cand, check=False)
            if verified:
                return verified, base_ref or verified[:7]
        raise ValueError(
            "Unable to resolve pull_request base commit in git history "
            "(ensure actions/checkout uses fetch-depth: 0)."
        )

    ref = github_ref or str(event_payload.get("ref") or "")
    if ref.startswith("refs/tags/"):
        prev_tag = _git(repo, ["describe", "--tags", "--abbrev=0", "HEAD^"], check=False)
        if not prev_tag:
            return None, "no previous git tag found before HEAD"
        resolved = _resolve_commit_sha(repo, prev_tag, check=True)
        return resolved, prev_tag

    raise ValueError(
        "Missing required 'since' input: pass a baseline commit SHA or tag when "
        "running outside pull_request or tag push events."
    )


def count_commits_between(repo: Path, base_sha: str, head_sha: str) -> int:
    out = _git(repo, ["rev-list", "--count", f"{base_sha}..{head_sha}", "--"], check=False)
    try:
        return int(out)
    except ValueError:
        return 0


def _single_line(text: str) -> str:
    """Collapse newlines so untrusted text cannot start new Markdown or HTML blocks."""
    return re.sub(r"[\r\n]+", " ", text).strip()


def _break_gfm_autolinks(text: str) -> str:
    """Split GFM extended autolink triggers with `<wbr>` so bare URLs/domains/emails stay inert."""
    text = re.sub(r"://", ":<wbr>//", text)
    text = re.sub(r"(?i)(?<![A-Za-z0-9])www\.", lambda m: f"{m.group(0)[:-1]}<wbr>.", text)
    text = text.replace("@", "<wbr>@")
    return text


def _escape_prose(text: str) -> str:
    """Neutralize HTML tags, fenced code blocks, Markdown links/images, and GFM autolinks."""
    cleaned = _single_line(text)
    cleaned = html.escape(cleaned, quote=False)
    cleaned = cleaned.replace("```", "&#96;&#96;&#96;").replace("~~~", "&#126;&#126;&#126;")
    cleaned = cleaned.replace("![", "&#33;&#91;").replace("](", "&#93;&#40;").replace("][", "&#93;&#91;")
    return _break_gfm_autolinks(cleaned)


def _html_code(text: str) -> str:
    """Render untrusted inline code via HTML `<code>` with all Markdown/HTML/autolink triggers neutralized."""
    escaped = html.escape(_single_line(text), quote=True)
    for ch, entity in (
        ("\\", "&#92;"),
        ("|", "&#124;"),
        ("`", "&#96;"),
        ("[", "&#91;"),
        ("]", "&#93;"),
        ("*", "&#42;"),
        ("_", "&#95;"),
        ("~", "&#126;"),
    ):
        escaped = escaped.replace(ch, entity)
    escaped = _break_gfm_autolinks(escaped)
    return f"<code>{escaped}</code>"


def _escape_cell(text: str, limit: int = 120) -> str:
    cleaned = " ".join(text.split())
    if len(cleaned) > limit:
        cleaned = cleaned[: limit - 1] + "…"
    return _escape_prose(cleaned).replace("\\", "&#92;").replace("*", "&#42;").replace("|", "&#124;")


DEFAULT_ORACLE_ENDPOINT = "https://api.deepseek.com/v1/chat/completions"


def _file_link(repo_slug: str, head_sha: str, file_path: str, line: int) -> str:
    display = _html_code(f"{file_path}:{line}")
    if repo_slug and head_sha:
        quoted = urllib.parse.quote(file_path, safe="/")
        href = html.escape(
            f"https://github.com/{repo_slug}/blob/{head_sha}/{quoted}#L{line}",
            quote=True,
        )
        return f'<a href="{href}">{display}</a>'
    return display


def render_digest_markdown(
    report: dict[str, Any],
    *,
    since_sha: str,
    since_label: str,
    head_sha: str,
    commit_count: int,
    repo_slug: str = "",
) -> str:
    """Render a compact, scannable Markdown digest for PR comments and Job Summaries."""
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

    safe_since_label = _html_code(since_label)
    lines = [
        DIGEST_MARKER,
        f"## Sniff Digest — {len(findings)} new/grown finding(s) since {safe_since_label}",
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
        tier = _escape_cell(str(f.get("tier", "medium")).upper(), 32)
        kind = _html_code(str(f.get("kind", "")))
        loc = _file_link(repo_slug, head_sha, str(f.get("file", "")), int(f.get("line", 1)))
        summary = _escape_cell(str(f.get("proof_fact", "")), 130)
        lines.append(f"| **{tier}** | {kind} | {loc} | {summary} |")

    lines.append("")
    for f in findings:
        fid = html.escape(_single_line(str(f.get("id", "SNF"))), quote=True)
        tier = html.escape(_single_line(str(f.get("tier", "medium")).upper()), quote=True)
        kind_code = _html_code(str(f.get("kind", "")))
        loc_code = _html_code(f"{f.get('file', '')}:{int(f.get('line', 1))}")
        func_code = _html_code(str(f.get("function", "")))
        proof_fact = _escape_prose(str(f.get("proof_fact", "")))
        lines.append(
            f"<details><summary><strong>{fid} [{tier}]</strong> {kind_code} — "
            f"{loc_code} ({func_code})</summary>"
        )
        lines.append("")
        lines.append(f"- **Observation:** {proof_fact}")
        if f.get("secondary_file"):
            sec_link = _file_link(
                repo_slug,
                head_sha,
                str(f["secondary_file"]),
                int(f.get("secondary_line") or 1),
            )
            sec_func = _html_code(str(f.get("secondary_function") or ""))
            lines.append(f"- **Related / Canonical:** {sec_link} ({sec_func})")
        if f.get("detail"):
            lines.append(f"- **Why it matters:** {_escape_prose(str(f['detail']))}")
        if f.get("actionable_fix"):
            lines.append(f"- **Suggested fix:** {_escape_prose(str(f['actionable_fix']))}")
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


def _is_actions_bot_comment(comment: dict[str, Any]) -> bool:
    if DIGEST_MARKER not in (comment.get("body") or ""):
        return False
    user = comment.get("user")
    if not isinstance(user, dict):
        return False
    return user.get("login") == "github-actions[bot]"


def _find_existing_bot_comment(
    api: GitHubApiClient, repo_slug: str, pr_number: int, max_pages: int = 10
) -> dict[str, Any] | None:
    for page in range(1, max_pages + 1):
        batch = (
            api.request(
                "GET",
                f"/repos/{repo_slug}/issues/{pr_number}/comments?per_page=100&page={page}",
            )
            or []
        )
        existing = next((c for c in batch if _is_actions_bot_comment(c)), None)
        if existing is not None:
            return existing
        if len(batch) < 100:
            break
    return None


def deliver_report(
    *,
    api: GitHubApiClient | None,
    repo_slug: str,
    event_name: str,
    event_payload: dict[str, Any],
    report_mode: str,
    findings_count: int,
    markdown: str,
) -> str:
    """Post or update a PR comment only when findings exist (silent when clean)."""
    mode = report_mode.strip().lower()
    if mode == "auto":
        mode = "pr-comment" if event_name in ("pull_request", "pull_request_target") else "summary-only"

    if mode != "pr-comment" or api is None or not repo_slug:
        return "summary-only"

    pr_number = (event_payload.get("pull_request") or {}).get("number")
    if not pr_number:
        return "no-pr-number"

    try:
        existing = _find_existing_bot_comment(api, repo_slug, int(pr_number))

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
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403):
            print(
                f"Sniff warning: unable to post PR comment (HTTP {exc.code}); report remains available in Job Summary.",
                file=sys.stderr,
            )
            return "summary-only-forbidden"
        raise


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
    check_mode = os.environ.get("SNIFF_ACTION_CHECK", "slop").strip() or "slop"
    offline_in = os.environ.get("SNIFF_ACTION_OFFLINE", "false").strip().lower() == "true"
    api_key = os.environ.get("SNIFF_API_KEY", "").strip()
    max_queries = os.environ.get("SNIFF_ACTION_MAX_QUERIES", "24").strip() or "24"
    budget_usd = os.environ.get("SNIFF_ACTION_BUDGET_USD", "0.10").strip()
    report_mode = os.environ.get("SNIFF_ACTION_REPORT_MODE", "auto").strip() or "auto"
    fail_on_findings = os.environ.get("SNIFF_ACTION_FAIL_ON_FINDINGS", "false").strip().lower() == "true"
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    github_ref = os.environ.get("GITHUB_REF", "")
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "")
    github_token = os.environ.get("GITHUB_TOKEN", "").strip()
    api_base = os.environ.get("GITHUB_API_URL", "https://api.github.com")

    event_payload: dict[str, Any] = {}
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if event_path and Path(event_path).is_file():
        event_payload = json.loads(Path(event_path).read_text(encoding="utf-8"))

    head_sha = _git(workspace, ["rev-parse", "HEAD"])
    try:
        since_sha, since_label = resolve_since_rev(
            workspace,
            explicit_since,
            event_name,
            event_payload,
            github_ref=github_ref,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if not since_sha or since_sha == head_sha:
        msg = f"Sniff sweep skipped: {since_label} (no baseline commit difference).\n"
        print(msg, file=sys.stderr)
        safe_label = _html_code(since_label)
        _write_summary(
            f"### Sniff Digest — Skipped\n\nSniff sweep skipped: {safe_label} (no baseline commit difference).\n"
        )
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

    run_env = dict(os.environ)
    if not use_offline and not run_env.get("SNIFF_ENDPOINT", "").strip():
        # Pin explicit default endpoint so an untrusted PR's sniff.config.toml cannot redirect secrets.
        run_env["SNIFF_ENDPOINT"] = DEFAULT_ORACLE_ENDPOINT

    proc = subprocess.run(
        cmd,
        env=run_env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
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
        findings_count=findings_count,
        markdown=markdown,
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
