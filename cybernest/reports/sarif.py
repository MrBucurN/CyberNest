"""SARIF 2.1.0 export for CyberNest findings."""

import json
from pathlib import Path
from urllib.parse import quote

from cybernest.reports.fingerprints import finding_fingerprint


_LEVELS = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note", "NONE": "none", "UNKNOWN": "note"}


def build_sarif(report: dict) -> dict:
    """Return a SARIF 2.1.0 log using only finding locations that exist."""
    target = Path(str(report.get("target") or "."))
    findings = report.get("findings", [])
    if not isinstance(findings, list):
        findings = []
    rules = {}
    results = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        rule_id = _rule_id(finding)
        rules.setdefault(rule_id, {
            "id": rule_id,
            "shortDescription": {"text": _clip(finding.get("title") or rule_id)},
            "fullDescription": {"text": _clip(finding.get("description") or finding.get("title") or rule_id)},
            "defaultConfiguration": {"level": _LEVELS.get(str(finding.get("severity", "UNKNOWN")).upper(), "warning")},
            "properties": {"tags": [str(finding.get("category") or "security")]},
        })
        level = _LEVELS.get(str(finding.get("severity", "UNKNOWN")).upper(), "warning")
        result = {
            "ruleId": rule_id,
            "level": level,
            "message": {"text": _clip(finding.get("description") or finding.get("title") or rule_id)},
            "partialFingerprints": {"cybernest/v1": finding.get("fingerprint") or finding_fingerprint(finding)},
            "properties": {
                "severity": str(finding.get("severity", "UNKNOWN")).upper(),
                "category": str(finding.get("category", "")),
                "tool": str(finding.get("tool", "")),
            },
        }
        cvss = finding.get("cvss_score")
        if isinstance(cvss, (int, float)) and not isinstance(cvss, bool):
            result["properties"]["cvssScore"] = cvss
        ids = finding.get("advisory_ids")
        if isinstance(ids, list) and ids:
            result["properties"]["advisoryIds"] = [str(value) for value in ids]
        locations = _location(finding, target)
        if locations:
            result["locations"] = locations
        url = finding.get("advisory_url")
        if isinstance(url, str) and url.startswith(("https://", "http://")):
            result["relatedLocations"] = [{"id": 1, "message": {"text": "Advisory"},
                                            "properties": {"url": url}}]
        results.append(result)

    return {
        "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CyberNest", "rules": list(rules.values())}},
            "results": results,
            "properties": {
                "scannedAt": report.get("scanned_at", ""),
                "coverageStatus": report.get("scan_scope", {}).get("coverage_status", "unknown"),
            },
        }],
    }


def save_sarif(report: dict, output_path: Path, *, overwrite: bool = False) -> None:
    from cybernest.reports.io import write_text

    write_text(json.dumps(build_sarif(report), ensure_ascii=False, indent=2, allow_nan=False),
               output_path, overwrite=overwrite)


def _rule_id(finding: dict) -> str:
    ids = finding.get("advisory_ids")
    if isinstance(ids, list) and ids:
        return _safe_id(str(ids[0]))
    canonical = finding.get("canonical_id")
    if isinstance(canonical, str) and canonical:
        return _safe_id(canonical)
    tool = _safe_id(str(finding.get("tool") or "scanner"))
    category = _safe_id(str(finding.get("category") or "finding"))
    return f"{tool}/{category}/{finding_fingerprint(finding)[:12]}"


def _safe_id(value: str) -> str:
    safe = "".join(char if char.isalnum() or char in "._/-" else "-" for char in value)
    return safe[:128] or "cybernest/finding"


def _clip(value) -> str:
    return str(value or "")[:4000]


def _location(finding: dict, target: Path) -> list[dict]:
    raw_path = finding.get("file_path") or finding.get("dependency_source")
    if not isinstance(raw_path, str) or not raw_path:
        return []
    candidate = Path(raw_path)
    if candidate.is_absolute():
        try:
            candidate = candidate.resolve().relative_to(target.resolve())
        except (OSError, ValueError):
            return []
    if ".." in candidate.parts:
        return []
    uri = quote(candidate.as_posix(), safe="/.-_")
    region = {}
    line = finding.get("line_number")
    if isinstance(line, int) and not isinstance(line, bool) and line > 0:
        region["startLine"] = line
    physical = {"artifactLocation": {"uri": uri}}
    if region:
        physical["region"] = region
    return [{"physicalLocation": physical}]
