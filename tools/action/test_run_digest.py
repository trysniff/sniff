import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
