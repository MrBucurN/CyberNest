"""Stable finding identifiers shared by reports and scan comparisons."""

import hashlib
import json
import re

from packaging.utils import canonicalize_name


_ADVISORY_ID = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|PYSEC-\d{4}-\d+|GHSA-[A-Za-z0-9-]+)\b",
    re.IGNORECASE,
)


def finding_fingerprint(finding: dict) -> str:
    """Return a severity-independent identifier for a normalized finding."""
    raw_ids = finding.get("advisory_ids", [])
    if not isinstance(raw_ids, (list, tuple, set)):
        raw_ids = []
    advisory_ids = {
        item.upper()
        for value in (
            *raw_ids,
            finding.get("title", ""),
            finding.get("evidence", ""),
        )
        if isinstance(value, str)
        for item in _ADVISORY_ID.findall(value)
    }

    if finding.get("category") == "dependency":
        identity = {
            "category": "dependency",
            "package": canonicalize_name(str(finding.get("affected_component", ""))),
            "advisories": sorted(advisory_ids),
            "title": "" if advisory_ids else str(finding.get("title", "")),
        }
    elif finding.get("category") == "source_code":
        evidence = str(finding.get("evidence", ""))
        rule_id = evidence.split(maxsplit=1)[0] if evidence else ""
        path = str(finding.get("file_path", "")).replace("\\", "/").casefold()
        identity = {
            "category": "source_code",
            "tool": str(finding.get("tool", "")),
            "rule": rule_id,
            "path": path,
            "title": str(finding.get("title", "")),
        }
    else:
        identity = {
            "category": str(finding.get("category", "")),
            "tool": str(finding.get("tool", "")),
            "title": str(finding.get("title", "")),
        }

    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
