"""Self-contained HTML report renderer."""

import html
import json
from pathlib import Path


def render_html(report: dict) -> str:
    """Render a responsive, offline report with escaped scan data."""
    findings = report.get("findings", [])
    if not isinstance(findings, list):
        findings = []
    summary = report.get("severity_summary", {})
    if not isinstance(summary, dict):
        summary = {}
    cards = "\n".join(_finding_card(item) for item in findings if isinstance(item, dict))
    if not cards:
        cards = '<p class="empty">No findings were reported.</p>'
    deps = report.get("dependency_inventory", [])
    dep_rows = "\n".join(
        "<tr><td>" + _e(item.get("name")) + "</td><td>" + _e(item.get("resolved_version") or item.get("version") or "Unknown") + "</td><td>" + _e("Direct" if item.get("direct") else "Transitive/unknown") + "</td></tr>"
        for item in deps if isinstance(item, dict)
    ) if isinstance(deps, list) else ""
    if not dep_rows:
        dep_rows = '<tr><td colspan="3">No dependency inventory available.</td></tr>'
    scan_rows = "\n".join(
        "<tr><td>" + _e(scan.get("scanner")) + "</td><td>" + _e(scan.get("status")) + "</td><td>" + _e(scan.get("message")) + "</td></tr>"
        for scan in report.get("scans", []) if isinstance(scan, dict)
    )
    severity_cards = "".join(
        f'<div class="stat"><span>{_e(name.title())}</span><strong>{int(summary.get(name, 0) or 0)}</strong></div>'
        for name in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
    )
    raw_target = str(report.get("target") or "")
    target_name = Path(raw_target).name if raw_target else "Project scan"
    title = _e(target_name or "Project scan")
    metadata = report.get("scan_metadata", {})
    if isinstance(metadata, dict):
        metadata = dict(metadata)
        if metadata.get("target"):
            metadata["target"] = Path(str(metadata["target"])).name
    meta_text = json.dumps(metadata, ensure_ascii=False, indent=2) if isinstance(metadata, dict) else "{}"
    compare = report.get("verification")
    comparison = ""
    if isinstance(compare, dict):
        comparison = '<section><h2>Comparison</h2><p>Status: <strong>' + _e(compare.get("status")) + '</strong> · Scope: ' + _e(compare.get("scope_status")) + '</p><p>Resolved: ' + str(len(compare.get("resolved", []))) + ' · Remaining: ' + str(len(compare.get("remaining", []))) + ' · New: ' + str(len(compare.get("new", []))) + '</p></section>'
    coverage = report.get("scan_scope", {}).get("coverage_status", "unknown")
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>CyberNest scan report</title><style>
:root{{color-scheme:dark;--bg:#0b1020;--panel:#151d32;--text:#edf1ff;--muted:#a7b1cb;--line:#2a3550;--accent:#8b7cff}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,Segoe UI,sans-serif}}
main{{max-width:1100px;margin:auto;padding:32px 22px}}header,.panel,.stat{{background:var(--panel);border:1px solid var(--line);border-radius:14px}}
header{{padding:24px;margin-bottom:18px}}h1,h2{{margin-top:0}}h1{{font-size:1.7rem;overflow-wrap:anywhere}}h2{{font-size:1.2rem}}p,.muted{{color:var(--muted)}}.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(125px,1fr));gap:10px;margin:16px 0}}
.stat{{padding:14px;display:flex;flex-direction:column;color:var(--muted)}}.stat strong{{font-size:1.5rem;color:var(--text)}}.panel{{padding:20px;margin:16px 0}}.finding{{border-top:1px solid var(--line);padding:14px 0}}.finding:first-of-type{{border:0}}
.badge{{display:inline-block;border-radius:99px;padding:2px 9px;background:#272e46;color:#d9d3ff;font-size:.82rem}}table{{width:100%;border-collapse:collapse;display:block;overflow-x:auto}}th,td{{padding:9px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#0b1020;padding:14px;border-radius:8px;color:var(--muted)}}.empty{{padding:16px 0}}
@media(prefers-color-scheme:light){{:root{{color-scheme:light;--bg:#f4f6fb;--panel:#fff;--text:#1a2030;--muted:#566078;--line:#dce1ed;--accent:#5746db}}pre{{background:#f2f3f8}}}}
@media(max-width:600px){{main{{padding:16px 12px}}header,.panel{{padding:16px}}}}
</style></head><body><main><header><p>CYBERNEST · SECURITY SCAN</p><h1>{title}</h1><p>Coverage: <strong>{_e(coverage)}</strong> · Scanned: {_e(report.get("scanned_at", "Unknown"))}</p><div class="grid">{severity_cards}</div></header>
<section class="panel"><h2>Findings ({len(findings)})</h2>{cards}</section>
{comparison}
<section class="panel"><h2>Dependencies ({len(deps) if isinstance(deps, list) else 0})</h2><table><thead><tr><th>Package</th><th>Version</th><th>Scope</th></tr></thead><tbody>{dep_rows}</tbody></table></section>
<section class="panel"><h2>Scanner results</h2><table><thead><tr><th>Scanner</th><th>Status</th><th>Message</th></tr></thead><tbody>{scan_rows or '<tr><td colspan="3">No scanners ran.</td></tr>'}</tbody></table></section>
<section class="panel"><h2>Scan metadata</h2><pre>{_e(meta_text)}</pre></section></main></body></html>'''


def save_html(report: dict, output_path: Path, *, overwrite: bool = False) -> None:
    from cybernest.reports.io import write_text

    write_text(render_html(report), output_path, overwrite=overwrite)


def _finding_card(finding: dict) -> str:
    title = _e(finding.get("title") or "Finding")
    severity = _e(str(finding.get("severity") or "UNKNOWN").upper())
    details = []
    for label, key in (("Package", "affected_component"), ("Version", "installed_version"),
                       ("Fixed in", "fixed_version"), ("Location", "file_path")):
        if finding.get(key):
            details.append(f"<span><b>{label}:</b> {_e(finding[key])}</span>")
    score = finding.get("cvss_score")
    if isinstance(score, (float, int)) and not isinstance(score, bool):
        details.append(f"<span><b>CVSS:</b> {_e(score)}</span>")
    epss = finding.get("epss_score")
    if isinstance(epss, (float, int)) and not isinstance(epss, bool):
        percentile = finding.get("epss_percentile")
        percentile_text = f" · {_e(percentile)} percentile" if isinstance(percentile, (float, int)) else ""
        details.append(f"<span><b>EPSS:</b> {_e(epss)}{percentile_text}</span>")
    if finding.get("kev_listed") is True:
        details.append("<span><b>CISA KEV:</b> Known exploited</span>")
    elif finding.get("kev_listed") is False:
        details.append("<span><b>CISA KEV:</b> Not listed</span>")
    if finding.get("published_at"):
        details.append(f"<span><b>Published:</b> {_e(finding['published_at'])}</span>")
    if finding.get("modified_at"):
        details.append(f"<span><b>Modified:</b> {_e(finding['modified_at'])}</span>")
    if finding.get("intelligence_status"):
        details.append(f"<span><b>Intelligence:</b> {_e(finding['intelligence_status'])}</span>")
    advisory_ids = finding.get("advisory_ids")
    if isinstance(advisory_ids, list):
        details.extend(
            f"<span><b>Advisory:</b> {_e(item)}</span>"
            for item in advisory_ids if isinstance(item, str) and item
        )
    affected_ranges = finding.get("affected_ranges")
    ranges_text = ""
    if isinstance(affected_ranges, list) and affected_ranges:
        ranges_text = "<p><b>Affected ranges:</b> " + "<br>".join(
            _e(item) for item in affected_ranges if isinstance(item, str)
        ) + "</p>"
    references = finding.get("vulnerability_references")
    reference_html = ""
    if isinstance(references, list):
        safe_references = [
            value for value in references
            if isinstance(value, str) and value.startswith(("https://", "http://"))
        ]
        if safe_references:
            reference_html = "<p><b>References:</b> " + " · ".join(
                f'<a href="{_e(value)}" rel="noopener noreferrer">{_e(value)}</a>'
                for value in safe_references[:10]
            ) + "</p>"
    description = f'<p>{_e(finding.get("description"))}</p>' if finding.get("description") else ""
    recommendation = f'<p><b>Recommendation:</b> {_e(finding.get("recommendation"))}</p>' if finding.get("recommendation") else ""
    return (f'<article class="finding"><span class="badge">{severity}</span><h3>{title}</h3>'
            f'<p class="muted">{" · ".join(details)}</p>{ranges_text}{reference_html}'
            f'{description}{recommendation}</article>')


def _e(value) -> str:
    return html.escape(str(value if value is not None else ""), quote=True)
