"""CycloneDX and SPDX exports for the dependency inventory CyberNest knows."""

import json
import tomllib
import uuid
from datetime import datetime, timezone
from pathlib import Path

from packaging.utils import canonicalize_name

from cybernest.project_discovery import discover_project


def build_sbom(report: dict, *, format: str = "cyclonedx") -> dict:
    """Build a CycloneDX 1.7 or SPDX 2.3 document from a scan report."""
    normalized = format.casefold()
    if normalized == "cyclonedx":
        return _cyclonedx(report)
    if normalized == "spdx":
        return _spdx(report)
    raise ValueError("SBOM format must be 'cyclonedx' or 'spdx'.")


def save_sbom(report: dict, output_path: Path, *, format: str = "cyclonedx", overwrite: bool = False) -> None:
    from cybernest.reports.io import write_text

    document = build_sbom(report, format=format)
    write_text(
        json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False),
        output_path,
        overwrite=overwrite,
    )


def _project_data(report: dict) -> tuple[str, str, list[dict], list[dict], bool]:
    metadata = report.get("scan_metadata")
    metadata_target = metadata.get("target", "") if isinstance(metadata, dict) else ""
    target_value = report.get("target") or metadata_target
    target = Path(str(target_value)) if target_value else None
    project_name = target.name if target else "unknown-project"
    project_version = ""
    direct: dict[str, dict] = {}
    if target is not None and target.is_dir():
        discovery = discover_project(target)
        try:
            project = tomllib.loads((target / "pyproject.toml").read_text(encoding="utf-8")).get("project", {})
            if isinstance(project, dict):
                project_name = str(project.get("name") or project_name)
                project_version = str(project.get("version") or "")
        except (OSError, UnicodeError, ValueError):
            pass
        for manifest in discovery.manifests:
            for item in manifest.direct_dependencies:
                key = canonicalize_name(str(item.get("name", "")))
                if key:
                    direct.setdefault(key, dict(item))
    inventory = report.get("dependency_inventory", [])
    if not isinstance(inventory, list):
        inventory = []
    packages = {}
    for item in inventory:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or item.get("package") or "")
        key = canonicalize_name(name)
        if key:
            packages[key] = dict(item)
    scan_scope = report.get("scan_scope")
    coverage = scan_scope.get("coverage_status", "unknown") if isinstance(scan_scope, dict) else "unknown"
    complete = coverage == "complete"
    return project_name, project_version, list(direct.values()), list(packages.values()), complete


def _cyclonedx(report: dict) -> dict:
    project_name, project_version, direct, inventory, complete = _project_data(report)
    root_ref = "application:root"
    components = []
    refs = {}
    direct_names = {canonicalize_name(str(item.get("name", ""))) for item in direct}
    direct_names.update(
        canonicalize_name(str(item.get("name") or item.get("package") or ""))
        for item in inventory if item.get("direct") is True
    )
    for item in inventory:
        name = str(item.get("name") or item.get("package") or "")
        version = str(item.get("resolved_version") or item.get("version") or "")
        if not name:
            continue
        key = canonicalize_name(name)
        purl = f"pkg:pypi/{key}" + (f"@{version}" if version else "")
        ref = purl
        refs[key] = ref
        component = {"type": "library", "name": name, "bom-ref": ref, "purl": purl}
        if version:
            component["version"] = version
        if key in direct_names or item.get("direct") is True:
            component["scope"] = "required"
        properties = []
        if item.get("source_file"):
            properties.append({"name": "cybernest:source-file", "value": str(item["source_file"])})
        if item.get("direct") is not None:
            properties.append({"name": "cybernest:direct", "value": str(bool(item["direct"])).lower()})
        if properties:
            component["properties"] = properties
        components.append(component)

    for item in direct:
        key = canonicalize_name(str(item.get("name", "")))
        if key and key not in refs:
            name = str(item.get("name", key))
            ref = f"pkg:pypi/{key}"
            refs[key] = ref
            components.append({
                "type": "library", "name": name, "bom-ref": ref, "purl": ref,
                "scope": "required",
            })
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    document = {
        "bomFormat": "CycloneDX", "specVersion": "1.7", "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1, "metadata": {
            "timestamp": now,
            "tools": {"components": [{"type": "application", "name": "CyberNest"}]},
            "component": {
                "type": "application", "name": project_name, "bom-ref": root_ref,
                **({"version": project_version} if project_version else {}),
            },
            "properties": [{
                "name": "cybernest:scan-coverage",
                "value": "complete" if complete else "incomplete-or-unknown",
            }],
        },
        "components": components,
        "dependencies": [{"ref": root_ref, "dependsOn": sorted(refs[key] for key in direct_names if key in refs)}],
    }
    return document


def _spdx(report: dict) -> dict:
    project_name, project_version, direct, inventory, complete = _project_data(report)
    namespace = f"https://spdx.org/spdxdocs/CyberNest-{uuid.uuid4()}"
    document_id = "SPDXRef-DOCUMENT"
    root_id = "SPDXRef-Project"
    direct_names = {canonicalize_name(str(item.get("name", ""))) for item in direct}
    direct_names.update(
        canonicalize_name(str(item.get("name") or item.get("package") or ""))
        for item in inventory if item.get("direct") is True
    )
    project_package = {
        "name": project_name,
        "SPDXID": root_id,
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": "APPLICATION",
    }
    if project_version:
        project_package["versionInfo"] = project_version
    packages = [project_package]
    ids = {}
    for index, item in enumerate(inventory, start=1):
        name = str(item.get("name") or item.get("package") or "")
        if not name:
            continue
        key = canonicalize_name(name)
        version = str(item.get("resolved_version") or item.get("version") or "")
        spdx_id = f"SPDXRef-Package-{index}"
        ids[key] = spdx_id
        package = {
            "name": name, "SPDXID": spdx_id, "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False, "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION", "copyrightText": "NOASSERTION",
            "externalRefs": [{
                "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                "referenceLocator": f"pkg:pypi/{key}" + (f"@{version}" if version else ""),
            }],
            "primaryPackagePurpose": "LIBRARY",
        }
        if version:
            package["versionInfo"] = version
        if item.get("source_file"):
            package["sourceInfo"] = f"Declared in {item['source_file']}"
        packages.append(package)
    for item in direct:
        key = canonicalize_name(str(item.get("name", "")))
        if key and key not in ids:
            index = len(packages)
            ids[key] = f"SPDXRef-Package-{index}"
            packages.append({
                "name": str(item.get("name", key)), "SPDXID": ids[key],
                "downloadLocation": "NOASSERTION", "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION", "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION", "primaryPackagePurpose": "LIBRARY",
                "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                                  "referenceLocator": f"pkg:pypi/{key}"}],
            })
    relationships = [
        {"spdxElementId": root_id, "relationshipType": "DEPENDS_ON", "relatedSpdxElement": ids[key]}
        for key in sorted(direct_names) if key in ids
    ]
    return {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": document_id,
        "documentDescribes": [root_id],
        "name": project_name + (f"-{project_version}" if project_version else ""),
        "documentNamespace": namespace,
        "creationInfo": {"creators": ["Tool: CyberNest"],
                         "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")},
        "packages": packages,
        "relationships": [{
            "spdxElementId": document_id, "relationshipType": "DESCRIBES",
            "relatedSpdxElement": root_id,
        }, *relationships],
        "annotations": [{"annotationType": "OTHER", "annotator": "Tool: CyberNest",
                         "annotationDate": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                         "comment": f"Dependency coverage: {'complete' if complete else 'incomplete or unknown'}; dependency relationships are recorded only where direct dependencies are known."}],
    }
