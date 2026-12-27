// Development-only fixture, enabled exclusively by Vite's visual mode.
import type { ScanEvent, ScanFinished } from '../src/types';

let finished: (event: ScanFinished) => void = () => {};
let event: (event: ScanEvent) => void = () => {};
export const desktop = {
  health: async () => ({
    engine_version: 'visual fixture',
    scanners: [
      { id: 'bandit' as const, available: true },
      { id: 'pip-audit' as const, available: true },
    ],
  }),
  choose: async () => ({
    id: 'fixture',
    path: 'C:/visual/Python project',
    discovery: { manifests: ['requirements.txt'], warnings: [], coverage_complete: true },
  }),
  scan: async () => {
    event({ scan_id: 'visual', event: { event: 'scanner_started', scanner: 'bandit' } });
    setTimeout(
      () =>
        finished({
          scan_id: 'visual',
          data: {
            status: 'completed',
            coverage: 'complete',
            report: {
              target: 'C:/visual/Python project',
              findings: Array.from({ length: 10 }, (_, i) => ({
                title: `Visual fixture finding ${i + 1}`,
                severity: i === 0 ? 'CRITICAL' : ['HIGH', 'MEDIUM', 'LOW'][(i - 1) % 3],
                tool: 'bandit',
                category: 'source_code',
                description: 'A controlled visual test finding.',
                advisory_ids: ['CVE-2025-12345'],
                vulnerability_references: ['https://example.org/advisory'],
              })),
              severity_summary: { CRITICAL: 1, HIGH: 3, MEDIUM: 3, LOW: 3 },
              dependency_inventory: [
                {
                  name: 'fixture-one',
                  version: '1.0',
                  direct: true,
                  source_file: 'requirements.txt',
                },
                {
                  name: 'fixture-two',
                  version: '2.0',
                  direct: true,
                  source_file: 'requirements.txt',
                },
              ],
              scan_scope: {
                coverage_status: 'complete',
                scanners: [
                  {
                    scanner: 'bandit',
                    status: 'success',
                    inventory_available: false,
                    coverage_status: 'complete',
                  },
                  {
                    scanner: 'pip-audit',
                    status: 'success',
                    inventory_available: true,
                    coverage_status: 'complete',
                  },
                ],
              },
              scans: [
                { scanner: 'bandit', status: 'success', message: 'Visual fixture' },
                { scanner: 'pip-audit', status: 'success', message: 'Visual fixture' },
              ],
            },
          },
        }),
      500,
    );
    return 'visual';
  },
  cancel: async () => {},
  export: async () => true,
  openReference: async () => {},
  onEvent: async (fn: typeof event) => {
    event = fn;
    return () => {};
  },
  onFinished: async (fn: typeof finished) => {
    finished = fn;
    return () => {};
  },
  onFailed: async (fn: (message: string) => void) => {
    void fn;
    return () => {};
  },
};
