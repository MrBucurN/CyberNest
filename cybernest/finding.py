
from dataclasses import dataclass, field


@dataclass
class Finding:
    """One security issue reported by a scanner."""

    title: str
    severity: str
    tool: str
    category: str
    description: str = ""
    affected_component: str = ""
    installed_version: str = ""
    resolved_version: str = ""
    declared_specifier: str = ""
    dependency_source: str = ""
    dependency_direct: bool | None = None
    applicability_status: str = "unknown"
    applicability_reason: str = ""
    fixed_version: str = ""
    advisory_url: str = ""
    evidence: str = ""
    recommendation: str = ""
    file_path: str = ""
    line_number: int | None = None
    additional_descriptions: list[str] = field(default_factory=list)
    additional_fix_versions: list[str] = field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str = ""
    severity_source: str = ""
    severity_source_url: str = ""
    cvss_version: str = ""
    severity_lookup_status: str = ""
    severity_data_origin: str = ""
    severity_cache_age_seconds: float | None = None
    reported_severity: str = ""
    severity_selection_reason: str = ""
    advisory_ids: list[str] = field(default_factory=list)
    advisory_warnings: list[str] = field(default_factory=list)
    published_at: str = ""
    modified_at: str = ""
    affected_ranges: list[str] = field(default_factory=list)
    vulnerability_references: list[str] = field(default_factory=list)
    exploit_reference_urls: list[str] = field(default_factory=list)
    exploit_available: bool | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: str = ""
    kev_listed: bool | None = None
    kev_date_added: str = ""
    kev_due_date: str = ""
    kev_ransomware_use: str = ""
    kev_required_action: str = ""
    intelligence_status: str = ""
    intelligence_source_status: dict[str, str] = field(default_factory=dict)
    intelligence_sources: list[str] = field(default_factory=list)
    intelligence_cache_age_seconds: float | None = None
