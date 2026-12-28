import contextlib
import io
import json
import unittest
from pathlib import Path

from mcp_auditor.checks import audit
from mcp_auditor.cli import main
from mcp_auditor.sarif import render_sarif

EXAMPLES = Path(__file__).parent.parent / "examples"


class SarifOutput(unittest.TestCase):
    def setUp(self):
        data = json.loads((EXAMPLES / "vulnerable-config.json").read_text())
        self.report = audit(data, source="examples/vulnerable-config.json")
        self.sarif = render_sarif([self.report])
        self.run = self.sarif["runs"][0]

    def test_envelope_and_driver(self):
        self.assertEqual(self.sarif["version"], "2.1.0")
        driver = self.run["tool"]["driver"]
        self.assertEqual(driver["name"], "mcp-auditor")
        self.assertTrue(driver["version"])

    def test_every_result_has_a_declared_rule(self):
        rule_ids = [r["id"] for r in self.run["tool"]["driver"]["rules"]]
        self.assertEqual(rule_ids, sorted(set(rule_ids)))  # deduped + sorted
        for result in self.run["results"]:
            self.assertIn(result["ruleId"], rule_ids)
        self.assertEqual(len(self.run["results"]), len(self.report.findings))

    def test_severity_maps_to_sarif_level(self):
        by_severity = {r["properties"]["severity"]: r["level"]
                       for r in self.run["results"]}
        self.assertEqual(by_severity["Critical"], "error")
        self.assertEqual(by_severity["High"], "error")
        if "Medium" in by_severity:
            self.assertEqual(by_severity["Medium"], "warning")

    def test_locations_and_fingerprints(self):
        for result in self.run["results"]:
            loc = result["locations"][0]
            self.assertEqual(
                loc["physicalLocation"]["artifactLocation"]["uri"],
                "examples/vulnerable-config.json")
            self.assertTrue(loc["logicalLocations"][0]["name"])
            self.assertEqual(
                len(result["partialFingerprints"]["mcpAuditor/v1"]), 64)

    def test_deterministic(self):
        self.assertEqual(render_sarif([self.report]), self.sarif)

    def test_clean_report_has_no_results_or_rules(self):
        sarif = render_sarif([audit({"mcpServers": {"x": {
            "command": "npx", "args": ["server", "/srv/workspace"]}}})])
        # A scoped local server may still earn Low/Medium notes; a truly
        # empty findings list must render as empty results, not crash.
        empty = render_sarif([])
        self.assertEqual(empty["runs"][0]["results"], [])
        self.assertEqual(empty["runs"][0]["tool"]["driver"]["rules"], [])
        self.assertIsInstance(sarif["runs"][0]["results"], list)

    def test_cli_sarif_flag_and_exit_code(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = main(["--sarif", str(EXAMPLES / "vulnerable-config.json")])
        self.assertEqual(code, 1)  # findings still gate, SARIF or not
        parsed = json.loads(out.getvalue())
        self.assertEqual(parsed["version"], "2.1.0")
        self.assertTrue(parsed["runs"][0]["results"])

    def test_json_and_sarif_are_mutually_exclusive(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                main(["--json", "--sarif", str(EXAMPLES / "safe-config.json")])
        self.assertEqual(ctx.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
