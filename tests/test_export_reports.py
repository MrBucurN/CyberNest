import json
import tempfile
import unittest
from pathlib import Path

from jsonschema.validators import validator_for

from cybernest.finding import Finding
from cybernest.reports.html_report import render_html
from cybernest.reports.json_report import build_report
from cybernest.reports.sarif import build_sarif
from cybernest.reports.sbom import build_sbom
from cybernest.scan_result import ScanResult, ScanStatus


SCHEMA_DIR = Path(__file__).parent / "schemas"


def sample_report(target: Path) -> dict:
    finding = Finding(
        title="CVE-2026-12345", severity="HIGH", tool="pip-audit", category="dependency",
        description="Unsafe <script>alert(1)</script>", affected_component="demo-package",
        installed_version="1.0.0", resolved_version="1.2.0", fixed_version="1.2.0",
        advisory_ids=["CVE-2026-12345"], recommendation="Upgrade to 1.2.0",
        dependency_source="requirements.txt",
    )
    result = ScanResult(
        scanner="pip-audit", status=ScanStatus.SUCCESS, findings=[finding],
        dependencies=[{"name": "demo-package", "version": "1.0.0", "resolved_version": "1.0.0",
                       "direct": True, "source_file": "requirements.txt"}],
        scope={"coverage_status": "complete", "dependency_files": ["requirements.txt"],
               "ecosystems": ["pypi"]},
    )
    return build_report([result], target=target)


class TestExportReports(unittest.TestCase):
    def test_cyclonedx_output_matches_official_schema(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / "requirements.txt").write_text("demo-package==1.0.0\n", encoding="utf-8")
            report = sample_report(target)
            report["dependency_inventory"].append({
                "name": "indirect-package", "version": "2.0.0", "direct": False,
            })
            document = build_sbom(report, format="cyclonedx")
        schema = json.loads((SCHEMA_DIR / "cyclonedx-bom-1.7.schema.json").read_text(encoding="utf-8"))
        validator = validator_for(schema)
        validator.check_schema(schema)
        errors = list(validator(schema).iter_errors(document))
        self.assertEqual([], [error.message for error in errors])
        self.assertEqual(document["specVersion"], "1.7")
        self.assertEqual(len(document["dependencies"][0]["dependsOn"]), 1)
        indirect = next(item for item in document["components"] if item["name"] == "indirect-package")
        self.assertNotIn("scope", indirect)

    def test_spdx_has_valid_version_unknown_license_and_direct_edge(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / "requirements.txt").write_text("demo-package==1.0.0\n", encoding="utf-8")
            document = build_sbom(sample_report(target), format="spdx")
        self.assertEqual(document["spdxVersion"], "SPDX-2.3")
        package = document["packages"][0]
        self.assertEqual(package["licenseDeclared"], "NOASSERTION")
        self.assertTrue(any(item["relationshipType"] == "DEPENDS_ON" for item in document["relationships"]))
        schema = json.loads((SCHEMA_DIR / "spdx-2.3.schema.json").read_text(encoding="utf-8-sig"))
        validator = validator_for(schema)
        validator.check_schema(schema)
        errors = list(validator(schema).iter_errors(document))
        self.assertEqual([], [error.message for error in errors])

    def test_sarif_matches_official_schema_and_has_stable_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / "requirements.txt").write_text("demo-package==1.0.0\n", encoding="utf-8")
            report = sample_report(target)
            document = build_sarif(report)
            changed = dict(report)
            changed["findings"] = [dict(report["findings"][0], severity="LOW")]
            changed_document = build_sarif(changed)
        schema = json.loads((SCHEMA_DIR / "sarif-2.1.0.schema.json").read_text(encoding="utf-8"))
        validator = validator_for(schema)
        validator.check_schema(schema)
        errors = list(validator(schema).iter_errors(document))
        self.assertEqual([], [error.message for error in errors])
        self.assertEqual(document["runs"][0]["results"][0]["partialFingerprints"],
                         changed_document["runs"][0]["results"][0]["partialFingerprints"])

    def test_html_escapes_untrusted_finding_content_and_has_no_remote_assets(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / "requirements.txt").write_text("demo-package==1.0.0\n", encoding="utf-8")
            content = render_html(sample_report(target))
        self.assertNotIn("<script>alert(1)</script>", content)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", content)
        self.assertNotIn("<script", content)
        self.assertNotIn("https://cdn.", content)
        self.assertNotIn(str(target), content)

    def test_html_displays_intelligence_and_accepts_only_http_reference_links(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory)
            (target / "requirements.txt").write_text("demo-package==1.0.0\n", encoding="utf-8")
            report = sample_report(target)
            finding = report["findings"][0]
            finding.update({
                "epss_score": 0.42,
                "epss_percentile": 0.91,
                "kev_listed": True,
                "intelligence_status": "current",
                "affected_ranges": ["<img src=x onerror=alert(1)>"],
                "vulnerability_references": [
                    "javascript:alert(1)", "https://example.test/advisory?x=<script>",
                ],
            })
            content = render_html(report)
        self.assertIn("0.42", content)
        self.assertIn("Known exploited", content)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", content)
        self.assertIn('href="https://example.test/advisory?x=&lt;script&gt;"', content)
        self.assertNotIn('href="javascript:', content)

    def test_invalid_sbom_format_is_rejected(self):
        with self.assertRaises(ValueError):
            build_sbom({}, format="xml")


if __name__ == "__main__":
    unittest.main()
