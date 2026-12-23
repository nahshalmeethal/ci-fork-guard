import json, subprocess, sys, tempfile, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from ci_fork_guard.auditor import scan, audit_diff
from ci_fork_guard.report import render_html
from ci_fork_guard.cli import main

VULN = ROOT / "examples" / "vulnerable"
SAFE = ROOT / "examples" / "safe"
def rules(result): return {f["rule"] for f in result["findings"]}

class TestVulnerable(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.r = scan(VULN)
    def test_privileged_head_checkout_critical(self):
        self.assertIn("CFG001", rules(self.r))
        self.assertTrue(any(f["severity"] == "critical" for f in self.r["findings"]))
    def test_secrets_with_install(self): self.assertIn("CFG003", rules(self.r))
    def test_unpinned_actions(self): self.assertIn("CFG004", rules(self.r))
    def test_artifact_upload(self): self.assertIn("CFG005", rules(self.r))
    def test_write_all(self): self.assertIn("CFG006", rules(self.r))
    def test_curl_pipe_bash(self): self.assertIn("CFG007", rules(self.r))
    def test_persist_credentials(self): self.assertIn("CFG009", rules(self.r))
    def test_script_injection(self): self.assertIn("CFG010", rules(self.r))
    def test_self_hosted(self): self.assertIn("CFG011", rules(self.r))
    def test_cache_poisoning(self): self.assertIn("CFG012", rules(self.r))
    def test_preview_config(self): self.assertIn("CFG013", rules(self.r))
    def test_risk_score_high(self):
        self.assertGreaterEqual(self.r["risk_score"], 70)
        self.assertEqual(self.r["risk_level"], "critical")
    def test_every_finding_has_fix(self):
        self.assertTrue(all(f["fix"] for f in self.r["findings"]))

class TestOidc(unittest.TestCase):
    def test_id_token_write_on_pr_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root / ".github/workflows").mkdir(parents=True)
            (root / ".github/workflows/deploy.yml").write_text(
                "on: pull_request_target\npermissions:\n  id-token: write\n"
                "  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: echo hi\n")
            r = scan(root)
            self.assertIn("CFG015", rules(r))
            self.assertTrue(any(f["severity"] == "critical" for f in r["findings"] if f["rule"] == "CFG015"))
    def test_id_token_write_on_push_only_not_flagged(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root / ".github/workflows").mkdir(parents=True)
            (root / ".github/workflows/deploy.yml").write_text(
                "on: push\npermissions:\n  id-token: write\n  contents: read\n"
                "jobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n")
            self.assertNotIn("CFG015", rules(scan(root)))

class TestChatOps(unittest.TestCase):
    def _scan_workflow(self, text):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root / ".github/workflows").mkdir(parents=True)
            (root / ".github/workflows/chatops.yml").write_text(text)
            return scan(root)
    def test_issue_comment_head_checkout_critical(self):
        r = self._scan_workflow(
            "on: issue_comment\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n"
            "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
            "      - run: npm ci\n")
        self.assertIn("CFG016", rules(r))
        self.assertTrue(any(f["severity"] == "critical" for f in r["findings"] if f["rule"] == "CFG016"))
    def test_review_comment_install_only_high(self):
        r = self._scan_workflow(
            "on: pull_request_review_comment\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: pip install -r requirements.txt\n")
        self.assertIn("CFG016", rules(r))
        self.assertTrue(any(f["severity"] == "high" for f in r["findings"] if f["rule"] == "CFG016"))
    def test_issue_comment_comment_only_not_flagged(self):
        r = self._scan_workflow(
            "on: issue_comment\npermissions:\n  contents: read\n  pull-requests: write\n"
            "jobs:\n  t:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: echo \"thanks for the comment\"\n")
        self.assertNotIn("CFG016", rules(r))

class TestSafe(unittest.TestCase):
    def test_safe_is_clean(self):
        r = scan(SAFE)
        self.assertEqual(r["findings"], [], r["findings"])
        self.assertEqual(r["risk_score"], 0)

class TestDiffAndAllowlist(unittest.TestCase):
    def test_diff_flags_package_json(self):
        f = audit_diff(["package.json", "README.md"], VULN, has_fork_workflow=True)
        self.assertEqual(len(f), 1); self.assertEqual(f[0].severity, "critical")
    def test_diff_flags_pyproject(self):
        f = audit_diff(["pyproject.toml"], SAFE, has_fork_workflow=False)
        self.assertEqual(f[0].rule, "CFG014")
    def test_allowlist_suppresses(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); (root / ".github/workflows").mkdir(parents=True)
            (root / ".github/workflows/x.yml").write_text(
                "on: pull_request\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/checkout@v4\n")
            (root / ".ci-fork-guard.toml").write_text('allow = ["CFG004"]\n')
            r = scan(root)
            self.assertNotIn("CFG004", rules(r))
            self.assertEqual(r["suppressed_by_allowlist"], 1)

class TestCliAndReport(unittest.TestCase):
    def test_cli_exit_1_on_vulnerable(self):
        self.assertEqual(main([str(VULN), "--json"]), 1)
    def test_cli_exit_0_on_safe(self):
        self.assertEqual(main([str(SAFE), "--json"]), 0)
    def test_cli_missing_path(self):
        self.assertEqual(main(["/nonexistent-xyz"]), 2)
    def test_html_dashboard_pipeline(self):
        h = render_html(scan(VULN))
        for needle in ("Command", "Pipeline map", "Fork PR", "Secrets", "Risk score", "CFG001"):
            self.assertIn(needle, h)
    def test_json_serialisable(self):
        json.dumps(scan(VULN))

if __name__ == "__main__":
    unittest.main()
