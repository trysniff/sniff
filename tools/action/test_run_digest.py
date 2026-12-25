import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_digest  # noqa: E402


class FakeGitHubApi:
    def __init__(self, existing_comments=None, existing_issues=None):
        self.existing_comments = existing_comments or []
        self.existing_issues = existing_issues or []
        self.calls: list[tuple[str, str, dict | None]] = []

    def request(self, method: str, path: str, payload=None):
        self.calls.append((method, path, payload))
        if method == "GET" and "/comments" in path:
            return self.existing_comments
        if method == "GET" and "/issues?" in path:
            return self.existing_issues
        return {"id": 999, "number": 42}


def _init_temp_git_repo() -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory(prefix="sniff-action-test-")
    root = Path(tmp.name)

    def git(*args):
        subprocess.run(["git", "-C", str(root), *args], check=True, capture_output=True)

    git("init", "--quiet")
    (root / "a.txt").write_text("v1\n", encoding="utf-8")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "add", ".")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--quiet", "-m", "c1")
    (root / "a.txt").write_text("v2\n", encoding="utf-8")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "add", ".")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "--quiet", "-m", "c2")
    return tmp


class TestRunDigest(unittest.TestCase):
    def test_resolve_since_explicit_pr_and_fallback(self):
        tmp = _init_temp_git_repo()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        c1 = run_digest._git(root, ["rev-parse", "HEAD~1"])

        # Explicit revision
        sha, label = run_digest.resolve_since_rev(root, "HEAD~1", "schedule", {})
        self.assertEqual(sha, c1)
        self.assertEqual(label, "HEAD~1")

        # Pull request base SHA
        sha_pr, label_pr = run_digest.resolve_since_rev(
            root, "", "pull_request", {"pull_request": {"base": {"sha": c1, "ref": "main"}}}
        )
        self.assertEqual(sha_pr, c1)
        self.assertEqual(label_pr, "main")

        # Scheduled fallback to HEAD~N when history is newer than lookback_days
        sha_fb, label_fb = run_digest.resolve_since_rev(root, "", "schedule", {}, lookback_days=7, lookback_commits=15)
        self.assertEqual(sha_fb, c1)
        self.assertIn("HEAD~1", label_fb)

    def test_render_digest_markdown_for_findings_and_clean(self):
        clean_md = run_digest.render_digest_markdown(
            {"findings": [], "stats": {"offline": False}},
            since_sha="11111112222222",
            since_label="7d ago",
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
            since_label="7d ago",
            head_sha="aaaaaaa9999999",
            commit_count=12,
            repo_slug="org/repo",
        )
        self.assertIn("1 new/grown finding(s)", md)
        self.assertIn("0 new, 1 grown", md)
        self.assertIn("https://github.com/org/repo/blob/aaaaaaa9999999/src/service/request.ts#L42", md)
        self.assertIn("Import `isPlainObject` from `src/lib/guards.ts`.", md)

    def test_deliver_stays_silent_when_clean_and_upserts_when_findings(self):
        # Clean PR with no prior comment -> completely silent (no POST/PATCH)
        api_clean = FakeGitHubApi()
        res = run_digest.deliver_report(
            api=api_clean,
            repo_slug="org/repo",
            event_name="pull_request",
            event_payload={"pull_request": {"number": 7}},
            report_mode="auto",
            issue_title_prefix="[sniff] Slop digest",
            findings_count=0,
            markdown="clean",
            since_label="main",
        )
        self.assertEqual(res, "silent")
        self.assertEqual([m for m, _, _ in api_clean.calls], ["GET"])

        # PR with prior comment now clean -> updates comment in place
        api_resolve = FakeGitHubApi(existing_comments=[{"id": 55, "body": f"{run_digest.DIGEST_MARKER}\nold"}])
        res = run_digest.deliver_report(
            api=api_resolve,
            repo_slug="org/repo",
            event_name="pull_request",
            event_payload={"pull_request": {"number": 7}},
            report_mode="auto",
            issue_title_prefix="[sniff] Slop digest",
            findings_count=0,
            markdown=f"{run_digest.DIGEST_MARKER}\nresolved",
            since_label="main",
        )
        self.assertEqual(res, "pr-comment-resolved")
        self.assertEqual(api_resolve.calls[-1][0], "PATCH")

        # Weekly schedule with 0 findings -> completely silent (zero API calls!)
        api_sched_clean = FakeGitHubApi()
        res = run_digest.deliver_report(
            api=api_sched_clean,
            repo_slug="org/repo",
            event_name="schedule",
            event_payload={},
            report_mode="auto",
            issue_title_prefix="[sniff] Slop digest",
            findings_count=0,
            markdown="clean",
            since_label="7d ago",
        )
        self.assertEqual(res, "silent")
        self.assertEqual(api_sched_clean.calls, [])

        # Weekly schedule with findings & existing open digest issue -> updates existing issue instead of spamming
        api_sched_update = FakeGitHubApi(
            existing_issues=[{"number": 12, "title": "[sniff] Slop digest: 2 new/grown", "body": run_digest.DIGEST_MARKER}]
        )
        res = run_digest.deliver_report(
            api=api_sched_update,
            repo_slug="org/repo",
            event_name="schedule",
            event_payload={},
            report_mode="auto",
            issue_title_prefix="[sniff] Slop digest",
            findings_count=3,
            markdown=f"{run_digest.DIGEST_MARKER}\nbody",
            since_label="7d ago",
        )
        self.assertEqual(res, "issue-updated")
        self.assertEqual(api_sched_update.calls[-1][0], "PATCH")
        self.assertIn("/issues/12", api_sched_update.calls[-1][1])


if __name__ == "__main__":
    unittest.main()
