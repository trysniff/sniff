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
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

DIGEST_MARKER = "<!-- sniff-digest -->"
DEFAULT_ORACLE_ENDPOINT = "https://api.deepseek.com/v1/chat/completions"
DEFAULT_ORACLE_MODEL = "deepseek-flash"
DEFAULT_OPENAI_ENDPOINT = "https://api.openai.com/v1/chat/completions"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
MAX_COMMENT_CHARS = 60_000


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
        prev_tag = _git(
            repo, ["describe", "--tags", "--match", "v*", "--abbrev=0", "HEAD^"], check=False
        )
        if not prev_tag:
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
    """Split GFM extended autolink and @mention triggers with `<wbr>` so bare URLs/domains/emails/pings stay inert."""
    text = re.sub(r"://", ":<wbr>//", text)
    text = re.sub(r"(?i)(?<![A-Za-z0-9])www\.", lambda m: f"{m.group(0)[:-1]}<wbr>.", text)
    text = text.replace("@", "@<wbr>")
    return text


def _escape_plain_segment(seg: str) -> str:
    """Escape HTML tags, Markdown fences/links/images, and GFM autolinks in plain prose."""
    seg = html.escape(seg, quote=False)
    seg = seg.replace("```", "&#96;&#96;&#96;").replace("~~~", "&#126;&#126;&#126;")
    seg = seg.replace("![", "&#33;&#91;").replace("](", "&#93;&#40;").replace("][", "&#93;&#91;")
    return _break_gfm_autolinks(seg)


def _split_code_spans(text: str) -> list[tuple[bool, str]]:
    """Split single-line text into `(is_code_span, segment)` tuples following CommonMark rules.

    Backslash-escaped backticks are emitted as literal `&#96;` plain-prose tokens so they cannot
    bypass autolink/HTML escaping or open spurious code spans.
    """
    cleaned = _single_line(text)
    out: list[tuple[bool, str]] = []
    prose_start = 0
    i = 0
    n = len(cleaned)
    while i < n:
        if cleaned[i] != "`":
            i += 1
            continue
        # Count preceding backslashes; an odd count escapes only cleaned[i] in CommonMark.
        # Replace the escaped \` pair with &#96; so later backslash escaping (e.g. _escape_cell)
        # cannot unescape it back into a code-span opener, and advance by 1 so any following
        # backtick in a multi-backtick run (e.g. \``foo`) still opens a code span.
        bs = 0
        j = i - 1
        while j >= 0 and cleaned[j] == "\\":
            bs += 1
            j -= 1
        if bs % 2 == 1:
            if i - 1 > prose_start:
                out.append((False, cleaned[prose_start : i - 1]))
            out.append((True, "&#96;"))
            i += 1
            prose_start = i
            continue
        run_end = i
        while run_end < n and cleaned[run_end] == "`":
            run_end += 1
        tick_len = run_end - i
        # Inside a CommonMark code span, backslashes are literal; find an exact-length closing run.
        search = run_end
        close_end = -1
        while search < n:
            if cleaned[search] != "`":
                search += 1
                continue
            c_end = search
            while c_end < n and cleaned[c_end] == "`":
                c_end += 1
            if c_end - search == tick_len:
                close_end = c_end
                break
            search = c_end
        if close_end != -1:
            if i > prose_start:
                out.append((False, cleaned[prose_start:i]))
            out.append((True, cleaned[i:close_end]))
            i = close_end
            prose_start = close_end
        else:
            i = run_end
    if prose_start < n:
        out.append((False, cleaned[prose_start:]))
    return out


def _unwrap_code_span(seg: str) -> str:
    """Strip CommonMark opening/closing backtick delimiters and optional single padding spaces."""
    tick_len = 0
    while tick_len < len(seg) and seg[tick_len] == "`":
        tick_len += 1
    inner = seg[tick_len : len(seg) - tick_len] if tick_len > 0 else seg
    if len(inner) >= 2 and inner.startswith(" ") and inner.endswith(" ") and inner.strip():
        inner = inner[1:-1]
    return inner


def _format_safe_code_span(seg: str, *, in_table_cell: bool = False) -> str:
    """Keep harmless inline backtick spans verbatim; render spans containing HTML/Markdown breakout
    characters (`<`, `>`, ` ``` `, `~~~`, `](`, `][`, `![`, or `|` in cells) via `<code>...</code>`
    so generics like `Vec<T>` display cleanly without literal `&lt;` while `</details>`/`<script>`
    can never appear raw in the Markdown output.
    """
    if seg == "&#96;":
        return seg
    needs_html_code = (
        "<" in seg
        or ">" in seg
        or "```" in seg
        or "~~~" in seg
        or "![" in seg
        or "](" in seg
        or "][" in seg
        or (in_table_cell and "|" in seg)
    )
    if needs_html_code:
        return _html_code(_unwrap_code_span(seg))
    return seg


def _escape_prose(text: str) -> str:
    """Neutralize HTML tags, fenced code blocks, Markdown links/images, and GFM autolinks.

    Preserves safe inline backtick code spans and renders code spans containing `<`/`>` via
    HTML `<code>` so generics render visually as `<`/`>` while raw HTML tags remain impossible.
    """
    return "".join(
        _format_safe_code_span(seg) if is_code else _escape_plain_segment(seg)
        for is_code, seg in _split_code_spans(text)
    )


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
    parts: list[str] = []
    for is_code, seg in _split_code_spans(cleaned):
        if is_code:
            parts.append(_format_safe_code_span(seg, in_table_cell=True))
        else:
            parts.append(
                _escape_plain_segment(seg)
                .replace("\\", "&#92;")
                .replace("*", "&#42;")
                .replace("|", "&#124;")
            )
    return "".join(parts)


def _file_link(
    repo_slug: str,
    head_sha: str,
    file_path: str,
    line: int,
    server_url: str = "https://github.com",
) -> str:
    display = _html_code(f"{file_path}:{line}")
    if repo_slug and head_sha:
        quoted = urllib.parse.quote(file_path, safe="/")
        base = server_url.rstrip("/")
        href = html.escape(
            f"{base}/{repo_slug}/blob/{head_sha}/{quoted}#L{line}",
            quote=True,
        )
        return f'<a href="{href}">{display}</a>'
    return display


def _incomplete_reasons(stats: dict[str, Any]) -> list[str]:
    if stats.get("offline"):
        return []
    reasons: list[str] = []
    if stats.get("budget_paused"):
        reasons.append("oracle verification paused because the `--budget-usd` limit was reached")
    errs = int(stats.get("oracle_errors") or 0)
    if errs > 0:
        reasons.append(f"{errs} oracle request(s) failed")
    return reasons


def render_digest_markdown(
    report: dict[str, Any],
    *,
    since_sha: str,
    since_label: str,
    head_sha: str,
    commit_count: int,
    repo_slug: str = "",
    server_url: str = "https://github.com",
    link_sha: str = "",
) -> str:
    """Render a compact, scannable Markdown digest for PR comments and Job Summaries."""
    findings: list[dict[str, Any]] = report.get("findings") or []
    stats: dict[str, Any] = report.get("stats") or {}
    short_since = since_sha[:7]
    short_head = head_sha[:7]
    blob_sha = link_sha or head_sha
    incomplete = _incomplete_reasons(stats)

    if not findings:
        if incomplete:
            reason_str = "; ".join(incomplete)
            return (
                f"{DIGEST_MARKER}\n"
                f"### Sniff Digest — Incomplete\n\n"
                f"No verified findings were reported across `{short_since}..{short_head}` ({commit_count} commit(s)), "
                f"but verification did not complete ({reason_str}).\n"
            )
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
    ]
    if incomplete:
        lines.extend(["", f"> **Warning:** Scan was incomplete ({'; '.join(incomplete)})."])
    lines.extend([
        "",
        "| Tier | Kind | Location | Summary |",
        "| --- | --- | --- | --- |",
    ])

    for f in findings:
        tier = _escape_cell(str(f.get("tier", "medium")).upper(), 32)
        kind = _html_code(str(f.get("kind", "")))
        loc = _file_link(
            repo_slug, blob_sha, str(f.get("file", "")), int(f.get("line", 1)), server_url
        )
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
                blob_sha,
                str(f["secondary_file"]),
                int(f.get("secondary_line") or 1),
                server_url,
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


def truncate_pr_comment(markdown: str, limit: int = MAX_COMMENT_CHARS) -> str:
    """Ensure a PR comment body stays safely below GitHub's 65,536-character limit."""
    if len(markdown) <= limit:
        return markdown
    footer = (
        "\n\n> _Digest truncated to fit GitHub's PR comment size limit. "
        "See the full report in the workflow Job Summary._\n"
    )
    budget = max(0, limit - len(footer))
    marker_idx = markdown.find("\n<details>")
    if marker_idx != -1 and marker_idx <= budget:
        head = markdown[:marker_idx]
        tail = markdown[marker_idx:]
        blocks = tail.split("\n</details>")
        kept = [head]
        used = len(head)
        for blk in blocks[:-1]:
            chunk = blk + "\n</details>"
            if used + len(chunk) > budget:
                break
            kept.append(chunk)
            used += len(chunk)
        return "".join(kept) + footer
    # Even the header/table exceeded budget: truncate cleanly on a line boundary.
    lines_out: list[str] = []
    used = 0
    for ln in markdown.splitlines(keepends=True):
        if used + len(ln) > budget:
            break
        lines_out.append(ln)
        used += len(ln)
    return "".join(lines_out).rstrip() + footer


def _parse_next_link(link_header: str) -> str | None:
    """Parse RFC 8288 Link header respecting quoted parameter values containing `,` or `;`."""
    if not link_header:
        return None
    i = 0
    n = len(link_header)
    while i < n:
        while i < n and link_header[i] in " \t,":
            i += 1
        if i >= n or link_header[i] != "<":
            # Skip malformed segment up to next unquoted comma.
            in_q = False
            while i < n:
                ch = link_header[i]
                if ch == '"' and (i == 0 or link_header[i - 1] != "\\"):
                    in_q = not in_q
                elif ch == "," and not in_q:
                    i += 1
                    break
                i += 1
            continue
        end_url = link_header.find(">", i + 1)
        if end_url == -1:
            break
        url = link_header[i + 1 : end_url].strip()
        i = end_url + 1
        is_next = False
        while i < n:
            while i < n and link_header[i] in " \t":
                i += 1
            if i >= n or link_header[i] == ",":
                if i < n:
                    i += 1
                break
            if link_header[i] != ";":
                i += 1
                continue
            i += 1
            while i < n and link_header[i] in " \t":
                i += 1
            name_start = i
            while i < n and link_header[i] not in "=;, \t":
                i += 1
            param_name = link_header[name_start:i].lower()
            while i < n and link_header[i] in " \t":
                i += 1
            param_val = ""
            if i < n and link_header[i] == "=":
                i += 1
                while i < n and link_header[i] in " \t":
                    i += 1
                if i < n and link_header[i] == '"':
                    i += 1
                    chars: list[str] = []
                    while i < n:
                        ch = link_header[i]
                        if ch == "\\" and i + 1 < n:
                            chars.append(link_header[i + 1])
                            i += 2
                            continue
                        if ch == '"':
                            i += 1
                            break
                        chars.append(ch)
                        i += 1
                    param_val = "".join(chars)
                else:
                    val_start = i
                    while i < n and link_header[i] not in ";,":
                        i += 1
                    param_val = link_header[val_start:i].strip()
            if param_name == "rel" and "next" in (tok.lower() for tok in param_val.split()):
                is_next = True
        if is_next:
            return url
    return None


def _normalized_origin(url: str) -> tuple[str, str, int] | None:
    parts = urllib.parse.urlsplit(url)
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in ("http", "https") or not host:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return (scheme, host, port)


def _is_same_origin(url: str, base: str) -> bool:
    u = _normalized_origin(url)
    b = _normalized_origin(base)
    return u is not None and u == b


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, api_base: str):
        super().__init__()
        self._api_base = api_base

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not _is_same_origin(resolved, self._api_base):
            raise ValueError(f"Refusing cross-origin GitHub API redirect to: {resolved}")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


class GitHubApiClient:
    def __init__(self, token: str, api_base: str = "https://api.github.com"):
        self.token = token
        self.api_base = (api_base or "https://api.github.com").rstrip("/")
        self._viewer_login: str | None = None
        self._viewer_checked = False
        self._opener = urllib.request.build_opener(_SameOriginRedirectHandler(self.api_base))

    def request_with_headers(
        self, method: str, path_or_url: str, payload: dict[str, Any] | None = None
    ) -> tuple[Any, dict[str, str]]:
        if path_or_url.lower().startswith(("https://", "http://")):
            url = path_or_url
        else:
            url = f"{self.api_base}{path_or_url}"
        if not _is_same_origin(url, self.api_base):
            raise ValueError(f"Refusing to send GitHub token to cross-origin URL: {url}")
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        # Only retry idempotent HTTP methods so a timed-out POST never creates duplicate PR comments.
        attempts = 2 if method.upper() in ("GET", "HEAD", "PUT", "PATCH", "DELETE") else 1
        last_exc: Exception | None = None
        for attempt in range(attempts):
            if attempt > 0:
                time.sleep(1.0)
            req = urllib.request.Request(url, data=data, method=method)
            req.add_header("Authorization", f"Bearer {self.token}")
            req.add_header("Accept", "application/vnd.github+json")
            req.add_header("X-GitHub-Api-Version", "2022-11-28")
            if data is not None:
                req.add_header("Content-Type", "application/json")
            try:
                with self._opener.open(req, timeout=30) as resp:
                    final_url = resp.geturl()
                    if final_url and not _is_same_origin(final_url, self.api_base):
                        raise ValueError(
                            f"Refusing cross-origin GitHub API response URL: {final_url}"
                        )
                    raw = resp.read().decode("utf-8")
                    hdrs = {k.lower(): v for k, v in resp.headers.items()}
                    return (json.loads(raw) if raw else None), hdrs
            except urllib.error.HTTPError as exc:
                last_exc = exc
                if attempt + 1 < attempts and (exc.code == 429 or exc.code >= 500):
                    continue
                raise
            except urllib.error.URLError as exc:
                last_exc = exc
                if attempt + 1 < attempts:
                    continue
                raise
        assert last_exc is not None
        raise last_exc

    def request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        body, _ = self.request_with_headers(method, path, payload)
        return body

    def viewer_login(self) -> str | None:
        if not self._viewer_checked:
            self._viewer_checked = True
            try:
                info = self.request("GET", "/user")
                if isinstance(info, dict) and isinstance(info.get("login"), str):
                    self._viewer_login = info["login"]
            except Exception:
                self._viewer_login = None
        return self._viewer_login


def _is_own_digest_comment(comment: dict[str, Any], api: Any) -> bool:
    if DIGEST_MARKER not in (comment.get("body") or ""):
        return False
    user = comment.get("user")
    if not isinstance(user, dict):
        return False
    login = user.get("login")
    if not isinstance(login, str) or not login:
        return False
    viewer_fn = getattr(api, "viewer_login", None)
    if callable(viewer_fn):
        viewer = viewer_fn()
        if viewer:
            return login == viewer
    # Installation tokens (default GITHUB_TOKEN or GitHub App) cannot call GET /user (HTTP 403).
    # Only match the default Actions bot login or an explicitly configured bot login — never match
    # arbitrary third-party GitHub App bots (e.g. dependabot[bot]) that quote DIGEST_MARKER.
    explicit_bot = os.environ.get("SNIFF_ACTION_BOT_LOGIN", "").strip()
    if explicit_bot:
        return login == explicit_bot
    return login == "github-actions[bot]"


def _find_existing_bot_comment(
    api: Any, repo_slug: str, pr_number: int, max_pages: int = 20
) -> dict[str, Any] | None:
    req_with_hdrs = getattr(api, "request_with_headers", None)
    api_base = (getattr(api, "api_base", None) or "https://api.github.com").rstrip("/")
    next_url: str | None = f"{api_base}/repos/{repo_slug}/issues/{pr_number}/comments?per_page=100&page=1"
    for page in range(1, max_pages + 1):
        if callable(req_with_hdrs):
            if not next_url:
                break
            current_url = next_url
            batch, headers = req_with_hdrs("GET", current_url)
            batch = batch or []
            existing = next((c for c in batch if _is_own_digest_comment(c, api)), None)
            if existing is not None:
                return existing
            raw_next = _parse_next_link(headers.get("link", ""))
            if not raw_next:
                break
            resolved_next = urllib.parse.urljoin(current_url, raw_next)
            if not _is_same_origin(resolved_next, api_base):
                break
            next_url = resolved_next
        else:
            batch = (
                api.request(
                    "GET",
                    f"/repos/{repo_slug}/issues/{pr_number}/comments?per_page=100&page={page}",
                )
                or []
            )
            existing = next((c for c in batch if _is_own_digest_comment(c, api)), None)
            if existing is not None:
                return existing
            if len(batch) < 100:
                break
    return None


VALID_REPORT_MODES = frozenset({"auto", "pr-comment", "summary-only"})
MAX_STEP_SUMMARY_BYTES = 1024 * 1024


def validate_report_mode(report_mode: str) -> str:
    mode = report_mode.strip().lower()
    if mode not in VALID_REPORT_MODES:
        allowed = ", ".join(sorted(VALID_REPORT_MODES))
        raise ValueError(f"Invalid report_mode {report_mode!r}; expected one of: {allowed}")
    return mode


def deliver_report(
    *,
    api: Any,
    repo_slug: str,
    event_name: str,
    event_payload: dict[str, Any],
    report_mode: str,
    findings_count: int,
    markdown: str,
) -> str:
    """Post or update a PR comment only when findings exist (silent when clean)."""
    mode = validate_report_mode(report_mode)
    if mode == "auto":
        mode = "pr-comment" if event_name in ("pull_request", "pull_request_target") else "summary-only"

    if mode != "pr-comment" or api is None or not repo_slug:
        return "summary-only"

    pr_number = (event_payload.get("pull_request") or {}).get("number")
    if not pr_number:
        return "no-pr-number"

    body = truncate_pr_comment(markdown)

    try:
        existing = _find_existing_bot_comment(api, repo_slug, int(pr_number))

        if findings_count == 0:
            if existing is not None:
                api.request(
                    "PATCH",
                    f"/repos/{repo_slug}/issues/comments/{existing['id']}",
                    {"body": body},
                )
                return "pr-comment-resolved"
            return "silent"

        if existing is not None:
            api.request(
                "PATCH",
                f"/repos/{repo_slug}/issues/comments/{existing['id']}",
                {"body": body},
            )
            return "pr-comment-updated"

        api.request(
            "POST",
            f"/repos/{repo_slug}/issues/{pr_number}/comments",
            {"body": body},
        )
        return "pr-comment-created"
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 422):
            print(
                f"Sniff warning: unable to post PR comment (HTTP {exc.code}); report remains available in Job Summary.",
                file=sys.stderr,
            )
            return "summary-only-forbidden" if exc.code in (401, 403) else "summary-only-rejected"
        raise


def _write_output(key: str, value: str) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if out_path:
        with open(out_path, "a", encoding="utf-8") as fh:
            fh.write(f"{key}={value}\n")


def _truncate_utf8_bytes(text: str, max_bytes: int) -> str:
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text
    notice = "\n\n_(Job Summary truncated to fit GitHub's 1 MiB step summary limit.)_\n"
    notice_bytes = notice.encode("utf-8")
    if max_bytes <= len(notice_bytes):
        return raw[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - len(notice_bytes)
    clipped = raw[:budget].decode("utf-8", errors="ignore").rstrip()
    return clipped + notice


def _write_summary(markdown: str) -> None:
    sum_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if sum_path:
        payload = _truncate_utf8_bytes(markdown + "\n", MAX_STEP_SUMMARY_BYTES)
        with open(sum_path, "a", encoding="utf-8") as fh:
            fh.write(payload)


def build_sniff_subprocess_env(base_env: dict[str, str], *, use_offline: bool) -> dict[str, str]:
    """Build an isolated subprocess env for `sniff`, stripping GitHub tokens/action internals
    and pinning default endpoint + model so an untrusted PR's sniff.config.toml cannot hijack them.
    """
    run_env = {
        k: v
        for k, v in base_env.items()
        if k not in ("GITHUB_TOKEN", "GH_TOKEN") and not k.startswith("SNIFF_ACTION_")
    }
    if use_offline:
        for secret_key in (
            "SNIFF_API_KEY",
            "DEEPSEEK_API_KEY",
            "OPENAI_API_KEY",
            "SNIFF_ENDPOINT",
            "SNIFF_MODEL",
        ):
            run_env.pop(secret_key, None)
        return run_env

    if not run_env.get("SNIFF_ENDPOINT", "").strip():
        run_env["SNIFF_ENDPOINT"] = DEFAULT_ORACLE_ENDPOINT
    if not run_env.get("SNIFF_MODEL", "").strip():
        ep = run_env["SNIFF_ENDPOINT"].strip().rstrip("/")
        if ep in (DEFAULT_OPENAI_ENDPOINT, "https://api.openai.com/v1"):
            run_env["SNIFF_MODEL"] = DEFAULT_OPENAI_MODEL
        elif ep in (
            DEFAULT_ORACLE_ENDPOINT,
            "https://api.deepseek.com/chat/completions",
            "https://api.deepseek.com/v1",
        ):
            run_env["SNIFF_MODEL"] = DEFAULT_ORACLE_MODEL
        else:
            raise ValueError(
                "Custom 'endpoint' input requires an explicit 'model' input so an untrusted "
                "repository's sniff.config.toml cannot select an arbitrary model."
            )
    return run_env


def parse_bool_input(name: str, raw: str, *, default: bool = False) -> bool:
    """Strictly parse a GitHub Action boolean input (`true` or `false`, case-insensitive)."""
    cleaned = raw.strip().lower()
    if not cleaned:
        return default
    if cleaned == "true":
        return True
    if cleaned == "false":
        return False
    raise ValueError(f"Invalid boolean value {raw!r} for '{name}' (expected 'true' or 'false').")


def main() -> int:
    workspace = Path(os.environ.get("GITHUB_WORKSPACE", ".")).resolve()
    target_rel = os.environ.get("SNIFF_ACTION_PATH", ".").strip() or "."
    target_path = (workspace / target_rel).resolve()
    if not target_path.is_relative_to(workspace):
        print(
            f"Error: path input {target_rel!r} resolves outside GITHUB_WORKSPACE ({workspace}).",
            file=sys.stderr,
        )
        return 2
    binary = os.environ.get("SNIFF_ACTION_BINARY", "sniff").strip()
    explicit_since = os.environ.get("SNIFF_ACTION_SINCE", "")
    check_mode = os.environ.get("SNIFF_ACTION_CHECK", "slop").strip() or "slop"
    try:
        offline_in = parse_bool_input(
            "offline", os.environ.get("SNIFF_ACTION_OFFLINE", ""), default=False
        )
        fail_on_findings = parse_bool_input(
            "fail_on_findings",
            os.environ.get("SNIFF_ACTION_FAIL_ON_FINDINGS", ""),
            default=False,
        )
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    api_key = os.environ.get("SNIFF_API_KEY", "").strip()
    max_queries = os.environ.get("SNIFF_ACTION_MAX_QUERIES", "24").strip() or "24"
    budget_usd = os.environ.get("SNIFF_ACTION_BUDGET_USD", "0.10").strip()
    report_mode_raw = os.environ.get("SNIFF_ACTION_REPORT_MODE", "auto").strip() or "auto"
    try:
        report_mode = validate_report_mode(report_mode_raw)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    github_ref = os.environ.get("GITHUB_REF", "")
    repo_slug = os.environ.get("GITHUB_REPOSITORY", "")
    github_token = os.environ.get("GITHUB_TOKEN", "").strip()
    api_base = (os.environ.get("GITHUB_API_URL") or "https://api.github.com").rstrip("/")
    server_url = (os.environ.get("GITHUB_SERVER_URL") or "https://github.com").rstrip("/")

    if event_name == "pull_request_target":
        print(
            "Sniff warning: running on pull_request_target is discouraged; use pull_request "
            "instead to avoid scanning untrusted fork code with privileged tokens or silently "
            "skipping against the base checkout.",
            file=sys.stderr,
        )

    event_payload: dict[str, Any] = {}
    event_path = os.environ.get("GITHUB_EVENT_PATH", "")
    if event_path and Path(event_path).is_file():
        event_payload = json.loads(Path(event_path).read_text(encoding="utf-8"))

    head_sha = _git(workspace, ["rev-parse", "HEAD"])
    pr_head_sha = str(((event_payload.get("pull_request") or {}).get("head") or {}).get("sha") or "")
    link_sha = pr_head_sha if _HEX_SHA_RE.match(pr_head_sha) else head_sha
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
    report_path = runner_temp / f"sniff-digest-report-{os.getpid()}.json"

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

    try:
        run_env = build_sniff_subprocess_env(dict(os.environ), use_offline=use_offline)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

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
    if proc.returncode not in (0, 1, 2) or not report_path.is_file():
        print(f"Sniff failed with exit code {proc.returncode}", file=sys.stderr)
        return proc.returncode or 2

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"Sniff failed with exit code {proc.returncode} (unreadable report: {exc})", file=sys.stderr)
        return proc.returncode or 2
    if not isinstance(report, dict):
        print(f"Sniff failed with exit code {proc.returncode} (invalid report payload)", file=sys.stderr)
        return proc.returncode or 2

    findings = report.get("findings") or []
    stats = report.get("stats") or {}
    findings_count = len(findings)
    is_incomplete = bool(_incomplete_reasons(stats))

    if proc.returncode == 2 and not (findings_count == 0 and is_incomplete):
        print(f"Sniff failed with exit code {proc.returncode}", file=sys.stderr)
        return 2

    markdown = render_digest_markdown(
        report,
        since_sha=since_sha,
        since_label=since_label,
        head_sha=head_sha,
        commit_count=commit_count,
        repo_slug=repo_slug,
        server_url=server_url,
        link_sha=link_sha,
    )
    _write_summary(markdown)

    status_out = "findings" if findings_count > 0 else ("incomplete" if is_incomplete else "clean")
    _write_output("findings_count", str(findings_count))
    _write_output("since_rev", since_sha)
    _write_output("report_path", str(report_path))
    _write_output("status", status_out)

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
        f"Sniff sweep complete: findings={findings_count} since={since_sha[:7]} status={status_out} delivery={delivery}",
        file=sys.stderr,
    )

    if proc.returncode == 2:
        return 2
    if findings_count > 0 and fail_on_findings:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
