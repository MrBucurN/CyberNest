export type ScannerId = 'bandit' | 'pip-audit';
export type Format = 'json' | 'html' | 'sarif' | 'cyclonedx' | 'spdx';
export type Language = 'en' | 'tr' | 'es' | 'de';
export interface Project {
  id: string;
  path: string;
  discovery: { manifests: string[]; warnings: string[]; coverage_complete: boolean };
}
export interface EngineInfo {
  engine_version: string;
  scanners: { id: ScannerId; available: boolean }[];
}
export interface Finding {
  title: string;
  severity: string;
  tool: string;
  category: string;
  description?: string;
  file_path?: string;
  line_number?: number;
  affected_component?: string;
  installed_version?: string;
  resolved_version?: string;
  fixed_version?: string;
  cvss_score?: number | null;
  cvss_version?: string;
  epss_score?: number | null;
  kev_listed?: boolean | null;
  advisory_ids?: string[];
  advisory_url?: string;
  recommendation?: string;
  intelligence_sources?: string[];
  intelligence_cache_age_seconds?: number | null;
  vulnerability_references?: string[];
}
export interface Dependency {
  name: string;
  version?: string;
  direct?: boolean;
  source_file?: string;
}
export interface Report {
  target?: string;
  findings: Finding[];
  dependency_inventory: Dependency[];
  severity_summary: Record<string, number>;
  scan_scope: {
    coverage_status: string;
    scanners?: {
      scanner: string;
      status: string;
      inventory_available: boolean;
      coverage_status: string;
    }[];
  };
  scans: { scanner: string; status: string; message: string }[];
  warnings?: string[];
}
export interface ScanEvent {
  scan_id: string;
  event: { event: string; scanner?: string; status?: string; coverage?: string };
}
export interface ScanFinished {
  scan_id: string;
  data: { status: string; coverage: string; elapsed_seconds?: number; report?: Report };
}
