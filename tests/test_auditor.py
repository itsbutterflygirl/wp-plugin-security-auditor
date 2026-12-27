"""Tests for wp-plugin-security-auditor. Run: python3 -m unittest discover -s tests -v
(also pytest-compatible)."""
import json
import os
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import auditor  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")
VULN = os.path.join(FIXTURES, "vulnerable-plugin")
SAFE = os.path.join(FIXTURES, "safe-plugin")


def scan(path, config=None):
    a = auditor.Auditor(path, config)
    return a, a.scan()


def rules(findings):
    return {f.rule for f in findings}


class VulnerableFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.auditor, cls.findings = scan(VULN)

    def test_all_rule_classes_fire(self):
        self.assertEqual(rules(self.findings),
                         {f"WPSA{ i:03d}" for i in range(1, 15)})

    def test_critical_findings_present(self):
        crit = [f for f in self.findings if f.severity == "critical"]
        self.assertGreaterEqual(len(crit), 5)
        self.assertTrue({"WPSA008", "WPSA011", "WPSA012", "WPSA013"}
                        <= {f.rule for f in crit})

    def test_evidence_has_file_line_snippet_fix(self):
        for f in self.findings:
            self.assertTrue(f.file.endswith(".php"))
            self.assertGreater(f.line, 0)
            self.assertTrue(f.snippet)
            self.assertTrue(f.fix)
            self.assertTrue(f.cwe.startswith("CWE-"))
            self.assertGreater(f.score, 0)

    def test_no_duplicate_findings(self):
        keys = [f.key() for f in self.findings]
        self.assertEqual(len(keys), len(set(keys)))

    def test_sorted_by_severity(self):
        order = [auditor.SEVERITY_ORDER[f.severity] for f in self.findings]
        self.assertEqual(order, sorted(order, reverse=True))


class SafeFixture(unittest.TestCase):
    def test_no_findings(self):
        _, findings = scan(SAFE)
        self.assertEqual(findings, [],
                         f"false positives: {[f.rule for f in findings]}")

    def test_verified_webhook_not_flagged(self):
        _, findings = scan(SAFE)
        self.assertNotIn("WPSA012", rules(findings))
        self.assertNotIn("WPSA001", rules(findings))


class ReportsAndCli(unittest.TestCase):
    def test_json_report(self):
        a, findings = scan(VULN)
        data = json.loads(auditor.report_json(
            findings, a.files_scanned, a.lines_scanned))
        self.assertEqual(data["summary"]["critical"],
                         sum(1 for f in findings
                             if f.severity == "critical"))
        self.assertEqual(len(data["findings"]), len(findings))

    def test_markdown_report(self):
        a, findings = scan(VULN)
        md = auditor.report_markdown(findings, a.files_scanned,
                                     a.lines_scanned)
        self.assertIn("# WordPress Plugin Security Audit", md)
        self.assertIn("WPSA008", md)

    def test_exit_code_fail_on_high(self):
        self.assertEqual(auditor.main([VULN]), 1)
        self.assertEqual(auditor.main([SAFE]), 0)
        self.assertEqual(auditor.main([VULN, "--fail-on", "none"]), 0)

    def test_bad_target_exit_2(self):
        self.assertEqual(auditor.main(["/nonexistent/path"]), 2)


class ZipAndConfig(unittest.TestCase):
    def test_zip_scan(self):
        with tempfile.TemporaryDirectory() as tmp:
            zpath = os.path.join(tmp, "plugin.zip")
            src = os.path.join(VULN, "vulnerable-plugin.php")
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.write(src, "vulnerable-plugin.php")
            root, cleanup = auditor.resolve_target(zpath)
            try:
                _, findings = scan(root)
                self.assertIn("WPSA001", rules(findings))
            finally:
                import shutil
                shutil.rmtree(cleanup, ignore_errors=True)

    def test_ignore_rules_config(self):
        _, findings = scan(VULN, {"ignore_rules": ["WPSA007", "WPSA009"]})
        self.assertNotIn("WPSA007", rules(findings))
        self.assertNotIn("WPSA009", rules(findings))
        self.assertIn("WPSA008", rules(findings))

    def test_ignore_paths_config(self):
        _, findings = scan(VULN, {"ignore_paths": ["vulnerable-plugin.php"]})
        self.assertEqual(findings, [])


class InlineUnits(unittest.TestCase):
    def scan_src(self, php):
        with tempfile.TemporaryDirectory() as tmp:
            with open(os.path.join(tmp, "p.php"), "w") as fh:
                fh.write(php)
            return scan(tmp)[1]

    def test_sanitised_input_not_flagged(self):
        findings = self.scan_src(
            "<?php $x = sanitize_text_field( wp_unslash( $_POST['x'] ) );")
        self.assertEqual(findings, [])

    def test_prepare_not_flagged(self):
        findings = self.scan_src(
            "<?php $wpdb->get_results( $wpdb->prepare("
            "'SELECT * FROM t WHERE id = %d', $id ) );")
        self.assertNotIn("WPSA008", rules(findings))

    def test_escaped_echo_not_flagged(self):
        findings = self.scan_src("<?php echo esc_html( $title );")
        self.assertEqual(findings, [])

    def test_unbalanced_brace_heredoc_no_crash(self):
        # Regression: IndexError on wp-user-frontend/booking (2026-12-27 PM
        # sweep) — heredoc/unbalanced braces ran function end past EOF.
        findings = self.scan_src(
            "<?php\nfunction broken() {\n"
            "    $s = <<<EOT\n    } not a brace\nEOT;\n"
            "    echo $_GET['x'];\n")
        self.assertIsInstance(findings, list)

    def test_inline_ignore_comment(self):
        findings = self.scan_src(
            "<?php $x = $_POST['x']; // wpsa:ignore reviewed")
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
