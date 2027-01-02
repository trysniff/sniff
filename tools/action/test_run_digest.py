import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_digest  # noqa: E402


class FakeGitHubApi:
    def __init__(self, existing_comments=None):
        self.existing_comments = existing_comments or []
        self.calls: list[tuple[str, str, dict | None]] = []

    def request(self, method: str, path: str, payload=None):
        self.calls.append((method, path, payload))
        if method == "GET" and "/comments" in path:
            return self.existing_comments
        return {"id": 999}


def _init_temp_git_repo() -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory(prefix="sniff-action-test-")
    root = Path(tmp.name)

    def git(*args):
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    git("init", "--quiet")
    (root / "a.txt").write_text("v1\n", encoding="utf-8")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "add", ".")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--quiet", "-m", "c1")
    git("tag", "v0.1.0")
    (root / "a.txt").write_text("v2\n", encoding="utf-8")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "add", ".")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--quiet", "-m", "c2")
    git("tag", "v0.2.0")
    return tmp


class TestRunDigest(unittest.TestCase):
    def test_resolve_since_explicit_pr_tag_and_missing_error(self):
        tmp = _init_temp_git_repo()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        c1 = run_digest._git(root, ["rev-parse", "HEAD~1"])

        # Explicit revision (tag or SHA)
        sha, label = run_digest.resolve_since_rev(root, "v0.1.0", "workflow_dispatch", {})
        self.assertEqual(sha, c1)
        self.assertEqual(label, "v0.1.0")

        # Pull request base SHA
        sha_pr, label_pr = run_digest.resolve_since_rev(
            root, "", "pull_request", {"pull_request": {"base": {"sha": c1, "ref": "main"}}}
        )
        self.assertEqual(sha_pr, c1)
        self.assertEqual(label_pr, "main")

        # Tag push resolves to the previous git tag
        sha_tag, label_tag = run_digest.resolve_since_rev(
            root, "", "push", {}, github_ref="refs/tags/v0.2.0"
        )
        self.assertEqual(sha_tag, c1)
        self.assertEqual(label_tag, "v0.1.0")

        # Manual workflow_dispatch without `since` must fail explicitly (no magic defaults)
        with self.assertRaises(ValueError):
            run_digest.resolve_since_rev(root, "", "workflow_dispatch", {})

        # Leading `-` revisions must be rejected to prevent git option injection
        with self.assertRaises(ValueError):
            run_digest.resolve_since_rev(root, "--output=pwn", "workflow_dispatch", {})
        with self.assertRaises(ValueError):
            run_digest.resolve_since_rev(root, "-n1", "workflow_dispatch", {})
        with self.assertRaises(ValueError):
            run_digest.resolve_since_rev(
                root, "", "pull_request", {"pull_request": {"base": {"sha": "--all", "ref": ""}}}
            )

    def test_render_digest_markdown_escapes_html_in_summary(self):
        report = {
            "stats": {"offline": True},
            "findings": [
                {
                    "id": "SNF-001",
                    "tier": "high",
                    "kind": "s8-duplicated-knowledge",
                    "file": "src/<evil>/a.ts",
                    "line": 10,
                    "function": "<module><img src=x onerror=alert(1)>",
                    "proof_fact": "[New since 1111111] Duplicated value set",
                }
            ],
        }
        md = run_digest.render_digest_markdown(
            report,
            since_sha="11111112222222",
            since_label="v0.1.0",
            head_sha="aaaaaaa9999999",
            commit_count=1,
            repo_slug="org/repo",
        )
        self.assertIn("&lt;module&gt;&lt;img src=x onerror=alert(1)&gt;", md)
        self.assertIn("src/&lt;evil&gt;/a.ts:10", md)
        self.assertNotIn("<img src=x onerror=alert(1)>", md)

        # Injection inside proof_fact / detail / actionable_fix / secondary_function / file_path / since_label
        # must not break out of <details>, tables, code spans, or inject live Markdown links/images.
        breakout = {
            "stats": {"offline": False},
            "findings": [
                {
                    "id": "SNF-002",
                    "tier": "high",
                    "kind": "s8|bad",
                    "file": "src/a`\\](https://evil.example)[`x|y\n\nz.ts",
                    "line": 5,
                    "function": "f\n\n## Spoofed",
                    "secondary_file": "src/b.ts",
                    "secondary_line": 9,
                    "secondary_function": "f` [Click](https://evil.example) </details><script>x</script>",
                    "proof_fact": "literal `\\|</details><img src=x>` [Phish](https://evil.example) ![px](https://evil.example/p.png)",
                    "detail": "See:\n```\n</details><b>spoof</b>",
                    "actionable_fix": "fix ~~~\n[Auto-fix](https://evil.example)",
                }
            ],
        }
        bmd = run_digest.render_digest_markdown(
            breakout,
            since_sha="11111112222222",
            since_label="v1` [Click](https://evil.example) `",
            head_sha="aaaaaaa9999999",
            commit_count=1,
            repo_slug="org/repo",
        )
        # Exactly one closing </details> tag for the single finding block
        self.assertEqual(bmd.count("</details>"), 1)
        self.assertNotIn("<script>", bmd)
        self.assertNotIn("<img src=x>", bmd)
        self.assertNotIn("](https://evil.example", bmd)
        self.assertNotIn("![px](", bmd)
        self.assertNotIn("```", bmd)
        self.assertNotIn("~~~", bmd)
        self.assertIn("&lt;/details&gt;", bmd)
        # Table row must remain a single line with exactly 5 pipe delimiters
        table_rows = [ln for ln in bmd.splitlines() if ln.startswith("| **HIGH**")]
        self.assertEqual(len(table_rows), 1)
        self.assertEqual(table_rows[0].count("|"), 5)
        # <summary> line must remain single-line (no blank-line HTML block breakout)
        summary_lines = [ln for ln in bmd.splitlines() if ln.startswith("<details><summary>")]
        self.assertEqual(len(summary_lines), 1)
        self.assertIn("</summary>", summary_lines[0])
        # Trailing backslash and GFM autolinks / __init__.py underscores must be neutralized
        autolink_report = {
            "stats": {"offline": False},
            "findings": [
                {
                    "id": "SNF-003",
                    "tier": "high*spoof*\\",
                    "kind": "s8*~\\",
                    "file": "www.evil.example/__init__.py",
                    "line": 7,
                    "function": "https://evil.example/fn",
                    "secondary_file": "src/a.py",
                    "secondary_line": 2,
                    "secondary_function": "foo\\",
                    "proof_fact": "Visit https://evil.example or _www.evil.example_ or [ref][1] or a@evil.example",
                }
            ],
        }
        amd = run_digest.render_digest_markdown(
            autolink_report,
            since_sha="11111112222222",
            since_label="v1\\",
            head_sha="aaaaaaa9999999",
            commit_count=1,
            repo_slug="org/repo",
        )
        self.assertNotIn("\\</code>", amd)
        self.assertNotIn("\\**", amd)
        self.assertIn("HIGH&#42;SPOOF&#42;&#92;", amd)
        self.assertIn("<code>s8&#42;&#126;&#92;</code>", amd)
        self.assertIn("&#95;&#95;init&#95;&#95;.py", amd)
        self.assertIn(
            '<a href="https://github.com/org/repo/blob/aaaaaaa9999999/www.evil.example/__init__.py#L7">'
            "<code>www<wbr>.evil.example/&#95;&#95;init&#95;&#95;.py:7</code></a>",
            amd,
        )
        self.assertIn("_www<wbr>.evil.example_", amd)
        self.assertIn("[ref&#93;&#91;1]", amd)
        self.assertIn("https:<wbr>//evil.example", amd)
        self.assertIn("a@<wbr>evil.example", amd)

    def test_main_skipped_summary_escapes_since_label(self):
        tmp = _init_temp_git_repo()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        head_sha = run_digest._git(root, ["rev-parse", "HEAD"])
        event_file = root / "event.json"
        event_file.write_text(
            f'{{"pull_request": {{"base": {{"sha": "{head_sha}", "ref": "feat/<script>_www.evil.example_"}}}}}}',
            encoding="utf-8",
        )
        summary_file = root / "step_summary.md"
        output_file = root / "github_output.txt"
        env = {
            "GITHUB_WORKSPACE": str(root),
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_EVENT_PATH": str(event_file),
            "GITHUB_STEP_SUMMARY": str(summary_file),
            "GITHUB_OUTPUT": str(output_file),
            "SNIFF_ACTION_SINCE": "",
        }
        with mock.patch.dict(os.environ, env, clear=False):
            rc = run_digest.main()
        self.assertEqual(rc, 0)
        summary = summary_file.read_text(encoding="utf-8")
        self.assertNotIn("<script>", summary)
        self.assertIn("&lt;script&gt;", summary)
        self.assertIn("www<wbr>.evil.example", summary)
        self.assertIn("status=skipped", output_file.read_text(encoding="utf-8"))

    def test_render_digest_markdown_for_findings_and_clean(self):
        clean_md = run_digest.render_digest_markdown(
            {"findings": [], "stats": {"offline": False}},
            since_sha="11111112222222",
            since_label="v0.1.0",
            head_sha="aaaaaaa9999999",
            commit_count=5,
            repo_slug="org/repo",
        )
        self.assertIn(run_digest.DIGEST_MARKER, clean_md)
        self.assertIn("Clean", clean_md)

        report = {
            "stats": {"offline": False, "oracle_queries_sent": 2, "estimated_cost_usd": 0.0009},
            "findings": [
                {
                    "id": "SNF-001",
                    "tier": "high",
                    "kind": "s9-scattered-helper",
                    "file": "src/service/request.ts",
                    "line": 42,
                    "function": "isPlainObject",
                    "secondary_file": "src/lib/guards.ts",
                    "secondary_line": 10,
                    "secondary_function": "isPlainObject",
                    "proof_fact": "[Grew 4 -> 5 files since 1111111: +src/service/request.ts] Scattered helper `isPlainObject`",
                    "detail": "Byte-identical guard duplicated across 5 files.",
                    "actionable_fix": "Import `isPlainObject` from `src/lib/guards.ts`.",
                }
            ],
        }
        md = run_digest.render_digest_markdown(
            report,
            since_sha="11111112222222",
            since_label="v0.1.0",
            head_sha="aaaaaaa9999999",
            commit_count=12,
            repo_slug="org/repo",
        )
        self.assertIn("1 new/grown finding(s)", md)
        self.assertIn("0 new, 1 grown", md)
        self.assertIn("https://github.com/org/repo/blob/aaaaaaa9999999/src/service/request.ts#L42", md)
        self.assertIn("Import `isPlainObject` from `src/lib/guards.ts`.", md)

    def test_deliver_stays_silent_when_clean_and_ignores_non_bot_comments(self):
        # Clean PR with no prior comment -> completely silent (no POST/PATCH)
        api_clean = FakeGitHubApi()
        res = run_digest.deliver_report(
            api=api_clean,
            repo_slug="org/repo",
            event_name="pull_request",
            event_payload={"pull_request": {"number": 7}},
            report_mode="auto",
            findings_count=0,
            markdown="clean",
        )
        self.assertEqual(res, "silent")
        self.assertEqual([m for m, _, _ in api_clean.calls], ["GET"])

        # PR with prior bot comment now clean -> updates bot comment in place
        api_resolve = FakeGitHubApi(
            existing_comments=[
                {
                    "id": 55,
                    "user": {"login": "github-actions[bot]", "type": "Bot"},
                    "body": f"{run_digest.DIGEST_MARKER}\nold",
                }
            ]
        )
        res = run_digest.deliver_report(
            api=api_resolve,
            repo_slug="org/repo",
            event_name="pull_request",
            event_payload={"pull_request": {"number": 7}},
            report_mode="auto",
            findings_count=0,
            markdown=f"{run_digest.DIGEST_MARKER}\nresolved",
        )
        self.assertEqual(res, "pr-comment-resolved")
        self.assertEqual(api_resolve.calls[-1][0], "PATCH")

        # PR where a human quoted the marker -> does NOT try to PATCH human comment, creates new bot comment
        api_spoof = FakeGitHubApi(
            existing_comments=[
                {
                    "id": 77,
                    "user": {"login": "someone", "type": "User"},
                    "body": f"{run_digest.DIGEST_MARKER}\nquoted",
                }
            ]
        )
        res = run_digest.deliver_report(
            api=api_spoof,
            repo_slug="org/repo",
            event_name="pull_request",
            event_payload={"pull_request": {"number": 7}},
            report_mode="auto",
            findings_count=2,
            markdown=f"{run_digest.DIGEST_MARKER}\nfindings",
        )
        self.assertEqual(res, "pr-comment-created")
        self.assertEqual(api_spoof.calls[-1][0], "POST")

        # Manual workflow_dispatch -> summary-only (zero GitHub API calls!)
        api_manual = FakeGitHubApi()
        res = run_digest.deliver_report(
            api=api_manual,
            repo_slug="org/repo",
            event_name="workflow_dispatch",
            event_payload={},
            report_mode="auto",
            findings_count=3,
            markdown=f"{run_digest.DIGEST_MARKER}\nfindings",
        )
        self.assertEqual(res, "summary-only")
        self.assertEqual(api_manual.calls, [])

        # Another GitHub App bot quoting the marker (even with performed_via_github_app) must NOT be patched.
        api_other_bot = FakeGitHubApi(
            existing_comments=[
                {
                    "id": 88,
                    "user": {"login": "dependabot[bot]", "type": "Bot"},
                    "performed_via_github_app": {"id": 29110, "slug": "dependabot"},
                    "body": f"{run_digest.DIGEST_MARKER}\nquoted",
                }
            ]
        )
        res = run_digest.deliver_report(
            api=api_other_bot,
            repo_slug="org/repo",
            event_name="pull_request",
            event_payload={"pull_request": {"number": 7}},
            report_mode="auto",
            findings_count=1,
            markdown=f"{run_digest.DIGEST_MARKER}\nfindings",
        )
        self.assertEqual(res, "pr-comment-created")
        self.assertEqual(api_other_bot.calls[-1][0], "POST")

        # Fork PR HTTP 403 must degrade gracefully to summary-only-forbidden instead of crashing.
        class ForbiddenApi:
            def request(self, method: str, path: str, payload=None):
                raise urllib.error.HTTPError(
                    url=f"https://api.github.com{path}",
                    code=403,
                    msg="Forbidden",
                    hdrs=None,
                    fp=None,
                )

        res = run_digest.deliver_report(
            api=ForbiddenApi(),
            repo_slug="org/repo",
            event_name="pull_request",
            event_payload={"pull_request": {"number": 7}},
            report_mode="auto",
            findings_count=1,
            markdown=f"{run_digest.DIGEST_MARKER}\nfindings",
        )
        self.assertEqual(res, "summary-only-forbidden")

        # Pagination: finds existing bot comment on page 2 when page 1 has 100 comments.
        class PagedApi:
            def __init__(self):
                self.calls = []

            def request(self, method: str, path: str, payload=None):
                self.calls.append((method, path, payload))
                if method == "GET" and path.endswith("&page=1"):
                    return [
                        {"id": i, "user": {"login": "user", "type": "User"}, "body": "hi"}
                        for i in range(100)
                    ]
                if method == "GET" and path.endswith("&page=2"):
                    return [
                        {
                            "id": 555,
                            "user": {"login": "github-actions[bot]", "type": "Bot"},
                            "body": f"{run_digest.DIGEST_MARKER}\nold",
                        }
                    ]
                return {"id": 555}

        paged = PagedApi()
        res = run_digest.deliver_report(
            api=paged,
            repo_slug="org/repo",
            event_name="pull_request",
            event_payload={"pull_request": {"number": 7}},
            report_mode="auto",
            findings_count=1,
            markdown=f"{run_digest.DIGEST_MARKER}\nupdated",
        )
        self.assertEqual(res, "pr-comment-updated")
        self.assertEqual(paged.calls[-1][0], "PATCH")
        self.assertIn("/comments/555", paged.calls[-1][1])

    def test_subprocess_env_isolation_incomplete_status_ghes_truncation_and_backticks(self):
        # 1. Subprocess env strips GITHUB_TOKEN/GH_TOKEN/SNIFF_ACTION_* and pins model + endpoint online.
        base = {
            "PATH": "/usr/bin",
            "GITHUB_TOKEN": "ghs_secret",
            "GH_TOKEN": "ghp_secret",
            "SNIFF_ACTION_PATH": ".",
            "SNIFF_API_KEY": "sk-test",
            "OPENAI_API_KEY": "sk-openai",
        }
        online_env = run_digest.build_sniff_subprocess_env(base, use_offline=False)
        self.assertNotIn("GITHUB_TOKEN", online_env)
        self.assertNotIn("GH_TOKEN", online_env)
        self.assertNotIn("SNIFF_ACTION_PATH", online_env)
        self.assertEqual(online_env["SNIFF_ENDPOINT"], run_digest.DEFAULT_ORACLE_ENDPOINT)
        self.assertEqual(online_env["SNIFF_MODEL"], run_digest.DEFAULT_ORACLE_MODEL)

        offline_env = run_digest.build_sniff_subprocess_env(base, use_offline=True)
        self.assertNotIn("GITHUB_TOKEN", offline_env)
        self.assertNotIn("SNIFF_API_KEY", offline_env)
        self.assertNotIn("OPENAI_API_KEY", offline_env)

        # 2. Never report Clean when budget_paused or oracle_errors > 0.
        incomplete_md = run_digest.render_digest_markdown(
            {"findings": [], "stats": {"offline": False, "budget_paused": True, "oracle_errors": 2}},
            since_sha="11111112222222",
            since_label="v0.1.0",
            head_sha="aaaaaaa9999999",
            commit_count=2,
            repo_slug="org/repo",
        )
        self.assertIn("Incomplete", incomplete_md)
        self.assertNotIn("Clean", incomplete_md)
        self.assertIn("budget-usd", incomplete_md)
        self.assertIn("2 oracle request(s) failed", incomplete_md)

        # 3. GHES server_url, PR head link_sha, and clean `@pkg` inside inline backtick code spans.
        ghes_md = run_digest.render_digest_markdown(
            {
                "stats": {"offline": False, "oracle_queries_sent": 1, "estimated_cost_usd": 0.0005},
                "findings": [
                    {
                        "id": "SNF-010",
                        "tier": "high",
                        "kind": "s9-scattered-helper",
                        "file": "src/a.ts",
                        "line": 12,
                        "function": "foo",
                        "proof_fact": "Run `@trysniff/sniff` or ping user@evil.example",
                    }
                ],
            },
            since_sha="11111112222222",
            since_label="v0.1.0",
            head_sha="bbbbbbb8888888",
            commit_count=1,
            repo_slug="org/repo",
            server_url="https://ghes.example.com",
            link_sha="ccccccc7777777",
        )
        self.assertIn("https://ghes.example.com/org/repo/blob/ccccccc7777777/src/a.ts#L12", ghes_md)
        self.assertIn("`@trysniff/sniff`", ghes_md)
        self.assertNotIn("`@<wbr>trysniff/sniff`", ghes_md)
        self.assertIn("user@<wbr>evil.example", ghes_md)

        # 4. PR comment truncation stays safely under 60,000 chars.
        big_findings = [
            {
                "id": f"SNF-{i:03d}",
                "tier": "high",
                "kind": "s3-semantic-clone",
                "file": f"src/file_{i}.ts",
                "line": i + 1,
                "function": f"fn_{i}",
                "proof_fact": "x" * 120,
                "detail": "y" * 600,
                "actionable_fix": "z" * 400,
            }
            for i in range(80)
        ]
        big_md = run_digest.render_digest_markdown(
            {"findings": big_findings, "stats": {"offline": True}},
            since_sha="11111112222222",
            since_label="v0.1.0",
            head_sha="aaaaaaa9999999",
            commit_count=1,
            repo_slug="org/repo",
        )
        self.assertGreater(len(big_md), run_digest.MAX_COMMENT_CHARS)
        truncated = run_digest.truncate_pr_comment(big_md)
        self.assertLessEqual(len(truncated), run_digest.MAX_COMMENT_CHARS)
        self.assertIn("Digest truncated to fit GitHub's PR comment size limit", truncated)

        # 5. Custom PAT viewer login matches only its own digest comment (not third-party bots),
        # and HTTP 422 degrades cleanly to summary-only-rejected.
        class PatApi:
            def __init__(self):
                self.calls = []

            def viewer_login(self):
                return "release-bot"

            def request(self, method: str, path: str, payload=None):
                self.calls.append((method, path, payload))
                if method == "GET":
                    return [
                        {
                            "id": 76,
                            "user": {"login": "dependabot[bot]", "type": "Bot"},
                            "performed_via_github_app": {"id": 29110, "slug": "dependabot"},
                            "body": f"{run_digest.DIGEST_MARKER}\nquoted",
                        },
                        {
                            "id": 77,
                            "user": {"login": "release-bot", "type": "User"},
                            "body": f"{run_digest.DIGEST_MARKER}\nold",
                        },
                    ]
                return {"id": 77}

        pat_api = PatApi()
        res_pat = run_digest.deliver_report(
            api=pat_api,
            repo_slug="org/repo",
            event_name="pull_request",
            event_payload={"pull_request": {"number": 9}},
            report_mode="auto",
            findings_count=1,
            markdown=f"{run_digest.DIGEST_MARKER}\nnew",
        )
        self.assertEqual(res_pat, "pr-comment-updated")
        self.assertIn("/comments/77", pat_api.calls[-1][1])

        class Rejected422Api:
            def request(self, method: str, path: str, payload=None):
                if method == "GET":
                    return []
                raise urllib.error.HTTPError(
                    url=f"https://api.github.com{path}",
                    code=422,
                    msg="Unprocessable Entity",
                    hdrs=None,
                    fp=None,
                )

        res_422 = run_digest.deliver_report(
            api=Rejected422Api(),
            repo_slug="org/repo",
            event_name="pull_request",
            event_payload={"pull_request": {"number": 9}},
            report_mode="auto",
            findings_count=1,
            markdown=f"{run_digest.DIGEST_MARKER}\nnew",
        )
        self.assertEqual(res_422, "summary-only-rejected")

        # 6. Path traversal outside GITHUB_WORKSPACE is rejected.
        tmp = _init_temp_git_repo()
        self.addCleanup(tmp.cleanup)
        with mock.patch.dict(
            os.environ,
            {"GITHUB_WORKSPACE": tmp.name, "SNIFF_ACTION_PATH": "../outside"},
            clear=False,
        ):
            self.assertEqual(run_digest.main(), 2)

        # 7. Backslash-escaped backticks (single and multi-backtick runs) cannot bypass GFM
        # autolink neutralization in either _escape_prose or _escape_cell.
        escaped_bypass = run_digest._escape_prose(r"\`https://evil.example` and \`user@evil.example` and @octocat @org/team")
        self.assertIn("https:<wbr>//evil.example", escaped_bypass)
        self.assertIn("user@<wbr>evil.example", escaped_bypass)
        self.assertIn("@<wbr>octocat", escaped_bypass)
        self.assertIn("@<wbr>org/team", escaped_bypass)
        escaped_multi = run_digest._escape_prose(r"\``foo`https://evil.example`")
        self.assertEqual(escaped_multi, "&#96;`foo`https:<wbr>//evil.example`")
        escaped_cell = run_digest._escape_cell(r"\`foo`https://evil.example`")
        self.assertEqual(escaped_cell, "&#96;foo`https://evil.example`")
        escaped_real = run_digest._escape_prose(r"\\`https://safe.example` and `@trysniff/sniff`")
        self.assertIn("`https://safe.example`", escaped_real)
        self.assertIn("`@trysniff/sniff`", escaped_real)

        # 8. RFC 8288 Link pagination (quoted, unquoted, uppercase, quoted params with commas/semicolons,
        # GHES relative) + default-port same-origin guard + retry.
        self.assertEqual(
            run_digest._parse_next_link('<https://api.github.com/r?page=2>; rel=next, <https://api.github.com/r?page=5>; rel=last'),
            "https://api.github.com/r?page=2",
        )
        self.assertEqual(
            run_digest._parse_next_link('</api/v3/repos/o/r/issues/1/comments?page=2>; REL="next prefetch"'),
            "/api/v3/repos/o/r/issues/1/comments?page=2",
        )
        self.assertEqual(
            run_digest._parse_next_link("<?per_page=100&page=2>; rel=NEXT"),
            "?per_page=100&page=2",
        )
        self.assertEqual(
            run_digest._parse_next_link(
                '<https://api.github.com/r?page=1>; title="x; rel=next y", '
                '<https://api.github.com/r?page=2>; title="a, b"; rel="next"'
            ),
            "https://api.github.com/r?page=2",
        )
        self.assertTrue(
            run_digest._is_same_origin("https://api.github.com:443/repos/o/r", "https://api.github.com")
        )

        class GhesLinkApi:
            api_base = "https://ghes.example.com/api/v3"

            def __init__(self):
                self.urls = []

            def request_with_headers(self, method: str, url: str, payload=None):
                self.urls.append(url)
                if url.endswith("page=1"):
                    return [], {"link": "</api/v3/repos/o/r/issues/3/comments?per_page=100&page=2>; rel=next"}
                if url.endswith("page=2"):
                    return [], {"link": "<https://evil.example.com/steal>; rel=\"next\""}
                return [], {}

        ghes_api = GhesLinkApi()
        self.assertIsNone(run_digest._find_existing_bot_comment(ghes_api, "o/r", 3))
        self.assertEqual(
            ghes_api.urls,
            [
                "https://ghes.example.com/api/v3/repos/o/r/issues/3/comments?per_page=100&page=1",
                "https://ghes.example.com/api/v3/repos/o/r/issues/3/comments?per_page=100&page=2",
            ],
        )

        client = run_digest.GitHubApiClient("tok", api_base="https://api.github.com")
        with self.assertRaisesRegex(ValueError, "cross-origin"):
            client.request_with_headers("GET", "https://evil.example.com/repos/o/r")

        class FakeResp:
            headers = {"Link": ""}

            def geturl(self):
                return "https://api.github.com/repos/o/r"

            def read(self):
                return b'{"ok": true}'

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        attempts = {"n": 0}

        def fake_open(req, timeout=30):
            attempts["n"] += 1
            if attempts["n"] == 1:
                raise urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", hdrs=None, fp=None)
            return FakeResp()

        with mock.patch.object(client._opener, "open", side_effect=fake_open), mock.patch("time.sleep"):
            body, _ = client.request_with_headers("GET", "/repos/o/r")
            self.assertEqual(body, {"ok": True})
            self.assertEqual(attempts["n"], 2)

        # Non-idempotent POST requests must NEVER be retried (prevents duplicate PR comments).
        post_attempts = {"n": 0}

        def fake_post_timeout(req, timeout=30):
            post_attempts["n"] += 1
            raise urllib.error.URLError("timed out")

        with mock.patch.object(client._opener, "open", side_effect=fake_post_timeout), mock.patch("time.sleep"):
            with self.assertRaises(urllib.error.URLError):
                client.request_with_headers("POST", "/repos/o/r/issues/1/comments", {"body": "hi"})
            self.assertEqual(post_attempts["n"], 1)

        # Cross-origin redirects must be rejected before forwarding the GitHub token.
        redirect_handler = run_digest._SameOriginRedirectHandler("https://api.github.com")
        api_req = urllib.request.Request("https://api.github.com/repos/o/r")
        with self.assertRaisesRegex(ValueError, "cross-origin"):
            redirect_handler.redirect_request(
                api_req, None, 302, "Found", {}, "https://evil.example.com/steal"
            )

        # Code-span `<` and `>` render cleanly via HTML `<code>` (preventing literal `&lt;` inside
        # backticks AND preventing raw `</details>`/`<script>` injection), while plain prose HTML is escaped.
        rust_prose = run_digest._escape_prose(
            "Repeated block (`.collect::<std::collections::BTreeSet<_>>()`), <script>x</script>, `unclosed <tag>"
        )
        self.assertIn(
            "<code>.collect::&lt;std::collections::BTreeSet&lt;&#95;&gt;&gt;()</code>",
            rust_prose,
        )
        self.assertNotIn("`.collect::&lt;", rust_prose)
        self.assertIn("&lt;script&gt;x&lt;/script&gt;", rust_prose)
        self.assertIn("&lt;tag&gt;", rust_prose)
        rust_cell = run_digest._escape_cell("Call `a | b` with `Vec<T>` and <img src=x>")
        self.assertIn("<code>a &#124; b</code>", rust_cell)
        self.assertIn("<code>Vec&lt;T&gt;</code>", rust_cell)
        self.assertIn("&lt;img src=x&gt;", rust_cell)

        # Custom endpoint with empty model must fail closed so untrusted sniff.config.toml cannot hijack model.
        with self.assertRaisesRegex(ValueError, "explicit 'model' input"):
            run_digest.build_sniff_subprocess_env(
                {"SNIFF_API_KEY": "sk-test", "SNIFF_ENDPOINT": "https://openrouter.ai/api/v1"},
                use_offline=False,
            )
        custom_ok = run_digest.build_sniff_subprocess_env(
            {
                "SNIFF_API_KEY": "sk-test",
                "SNIFF_ENDPOINT": "https://openrouter.ai/api/v1",
                "SNIFF_MODEL": "deepseek/deepseek-chat",
            },
            use_offline=False,
        )
        self.assertEqual(custom_ok["SNIFF_MODEL"], "deepseek/deepseek-chat")

        # Invalid report_mode must raise ValueError instead of silently falling back to summary-only.
        with self.assertRaisesRegex(ValueError, "Invalid report_mode"):
            run_digest.validate_report_mode("pr_comment")

        # _truncate_utf8_bytes caps Job Summary writes strictly under the byte limit.
        huge = "é" * 2000
        clipped = run_digest._truncate_utf8_bytes(huge, 512)
        self.assertLessEqual(len(clipped.encode("utf-8")), 512)
        self.assertIn("Job Summary truncated", clipped)

    def test_main_handles_incomplete_online_exit_two_and_emits_incomplete_status(self):
        import json

        tmp = _init_temp_git_repo()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        base_sha = run_digest._git(root, ["rev-parse", "HEAD"])
        (root / "a.ts").write_text("export const x = 2;\n", encoding="utf-8")
        run_digest._git(root, ["add", "a.ts"])
        run_digest._git(
            root,
            ["-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "second"],
        )
        head_sha = run_digest._git(root, ["rev-parse", "HEAD"])

        event_file = root / "event.json"
        event_file.write_text(
            json.dumps(
                {
                    "pull_request": {
                        "number": 12,
                        "base": {"sha": base_sha, "ref": "main"},
                        "head": {"sha": head_sha},
                    }
                }
            ),
            encoding="utf-8",
        )
        summary_file = root / "step_summary.md"
        output_file = root / "github_output.txt"
        runner_temp = root / "tmp"
        runner_temp.mkdir()

        real_subprocess_run = subprocess.run

        def fake_subprocess_run(cmd, **kwargs):
            if cmd and cmd[0] == "git":
                return real_subprocess_run(cmd, **kwargs)
            out_idx = cmd.index("--output") + 1
            Path(cmd[out_idx]).write_text(
                json.dumps(
                    {
                        "findings": [],
                        "stats": {
                            "offline": False,
                            "oracle_errors": 2,
                            "budget_paused": False,
                        },
                    }
                ),
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(cmd, 2, "", "incomplete verification\n")

        patched_comments: list[tuple[str, str, dict | None]] = []

        class FakeIncompleteApi:
            def __init__(self, token, api_base):
                pass

            def request_with_headers(self, method, url, payload=None):
                return (
                    [
                        {
                            "id": 55,
                            "user": {"login": "github-actions[bot]"},
                            "body": f"{run_digest.DIGEST_MARKER}\nold findings",
                        }
                    ],
                    {},
                )

            def request(self, method, path, payload=None):
                patched_comments.append((method, path, payload))
                return {"id": 55}

        env = {
            "GITHUB_WORKSPACE": str(root),
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_EVENT_NAME": "pull_request",
            "GITHUB_EVENT_PATH": str(event_file),
            "GITHUB_REPOSITORY": "org/repo",
            "GITHUB_TOKEN": "ghs_tok",
            "GITHUB_STEP_SUMMARY": str(summary_file),
            "GITHUB_OUTPUT": str(output_file),
            "SNIFF_API_KEY": "sk-test",
            "SNIFF_ACTION_OFFLINE": "false",
            "SNIFF_ACTION_REPORT_MODE": "auto",
        }
        with (
            mock.patch.dict(os.environ, env, clear=False),
            mock.patch("subprocess.run", side_effect=fake_subprocess_run),
            mock.patch.object(run_digest, "GitHubApiClient", FakeIncompleteApi),
        ):
            rc = run_digest.main()

        self.assertEqual(rc, 2)
        summary = summary_file.read_text(encoding="utf-8")
        self.assertIn("### Sniff Digest — Incomplete", summary)
        self.assertIn("2 oracle request(s) failed", summary)
        outputs = output_file.read_text(encoding="utf-8")
        self.assertIn("status=incomplete\n", outputs)
        self.assertIn("findings_count=0\n", outputs)
        self.assertEqual(len(patched_comments), 1)
        self.assertEqual(patched_comments[0][0], "PATCH")
        self.assertIn("/comments/55", patched_comments[0][1])
        self.assertIn("### Sniff Digest — Incomplete", patched_comments[0][2]["body"])

    def test_strict_boolean_inputs_and_alt_deepseek_endpoint(self):
        self.assertTrue(run_digest.parse_bool_input("offline", "true"))
        self.assertFalse(run_digest.parse_bool_input("offline", "FALSE"))
        self.assertFalse(run_digest.parse_bool_input("offline", "", default=False))
        for bad in ("yes", "1", "0", "on"):
            with self.assertRaisesRegex(ValueError, "Invalid boolean value"):
                run_digest.parse_bool_input("offline", bad)

        alt_env = run_digest.build_sniff_subprocess_env(
            {
                "SNIFF_API_KEY": "sk-test",
                "SNIFF_ENDPOINT": "https://api.deepseek.com/chat/completions",
            },
            use_offline=False,
        )
        self.assertEqual(alt_env["SNIFF_MODEL"], run_digest.DEFAULT_ORACLE_MODEL)

        with mock.patch.dict(os.environ, {"SNIFF_ACTION_OFFLINE": "yes"}, clear=False):
            self.assertEqual(run_digest.main(), 2)


if __name__ == "__main__":
    unittest.main()
