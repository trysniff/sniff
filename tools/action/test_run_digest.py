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
        self.assertIn("a<wbr>@evil.example", amd)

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

        # Another bot quoting the marker must NOT be patched; only github-actions[bot] matches.
        api_other_bot = FakeGitHubApi(
            existing_comments=[
                {
                    "id": 88,
                    "user": {"login": "dependabot[bot]", "type": "Bot"},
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


if __name__ == "__main__":
    unittest.main()
