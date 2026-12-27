import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App';
import { desktop } from '../src/desktop';
import type { ScanEvent, ScanFinished } from '../src/types';
import { translate } from '../src/locale';

vi.mock('../src/desktop', () => ({
  desktop: {
    health: vi.fn(),
    choose: vi.fn(),
    scan: vi.fn(),
    cancel: vi.fn(),
    export: vi.fn(),
    openReference: vi.fn(),
    onEvent: vi.fn(),
    onFinished: vi.fn(),
    onFailed: vi.fn(),
  },
}));

let finish: (event: ScanFinished) => void;
let event: (event: ScanEvent) => void;
let fail: (message: string) => void;
beforeEach(() => {
  localStorage.clear();
  vi.mocked(desktop.health).mockResolvedValue({
    engine_version: 'test',
    scanners: [
      { id: 'bandit', available: true },
      { id: 'pip-audit', available: true },
    ],
  });
  vi.mocked(desktop.choose).mockResolvedValue({
    id: 'p',
    path: 'C:/demo',
    discovery: { manifests: [], warnings: [], coverage_complete: true },
  });
  vi.mocked(desktop.scan).mockResolvedValue('scan');
  vi.mocked(desktop.onEvent).mockImplementation(async (fn) => {
    event = fn;
    return () => {};
  });
  vi.mocked(desktop.onFailed).mockImplementation(async (fn) => {
    fail = fn;
    return () => {};
  });
  vi.mocked(desktop.onFinished).mockImplementation(async (fn) => {
    finish = fn;
    return () => {};
  });
});

describe('desktop workflow', () => {
  it('translates navigation and controls in every supported language', () => {
    for (const lang of ['en', 'tr', 'es', 'de'] as const) {
      expect(translate(lang, 'dashboard')).not.toBe('');
      expect(translate(lang, 'location')).not.toBe('');
      expect(translate(lang, 'choose')).not.toBe('');
    }
  });
  it('shows engine failures and leaves the interface usable', async () => {
    vi.mocked(desktop.health).mockRejectedValueOnce(new Error('Engine unavailable'));
    render(<App />);
    expect(await screen.findByRole('alert')).toHaveTextContent('Engine unavailable');
    fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
    expect(screen.getByLabelText('Theme')).toBeInTheDocument();
  });
  it('shows real scan activity and handles cancellation and failure', async () => {
    render(<App />);
    fireEvent.click(screen.getAllByRole('button', { name: 'New scan' })[0]);
    fireEvent.click(screen.getByRole('button', { name: 'Choose folder' }));
    await screen.findByText('C:/demo');
    fireEvent.click(screen.getByLabelText('pip-audit'));
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await waitFor(() => expect(desktop.scan).toHaveBeenCalledWith('p', ['bandit']));
    act(() => event({ scan_id: 'scan', event: { event: 'scanner_started', scanner: 'bandit' } }));
    expect(screen.getByText(/Scanner started · bandit/)).toBeInTheDocument();
    vi.mocked(desktop.cancel).mockResolvedValueOnce(undefined);
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    await waitFor(() => expect(desktop.cancel).toHaveBeenCalled());
    act(() => fail('Engine stopped'));
    expect(screen.getByRole('alert')).toHaveTextContent('Engine stopped');
  });
  it('shows an honest empty dashboard and switches language', async () => {
    render(<App />);
    await screen.findByText('Engine online');
    expect(screen.getByText('Scans from this session will appear here.')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
    fireEvent.change(screen.getByLabelText('Language'), { target: { value: 'tr' } });
    expect(screen.getByRole('heading', { name: 'Ayarlar', level: 1 })).toBeInTheDocument();
  });
  it('selects a project, scans, filters results and exports', async () => {
    render(<App />);
    fireEvent.click(screen.getAllByRole('button', { name: 'New scan' })[0]);
    expect(screen.getByRole('button', { name: 'Start scan' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Choose folder' }));
    await screen.findByText('C:/demo');
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await waitFor(() => expect(desktop.scan).toHaveBeenCalledWith('p', ['bandit', 'pip-audit']));
    finish({
      scan_id: 'scan',
      data: {
        status: 'completed',
        coverage: 'complete',
        report: {
          findings: [
            { title: 'Test finding', severity: 'HIGH', tool: 'bandit', category: 'source_code' },
          ],
          dependency_inventory: [],
          severity_summary: { HIGH: 1 },
          scan_scope: { coverage_status: 'complete' },
          scans: [],
        },
      },
    });
    await screen.findByRole('button', { name: 'Test finding' });
    fireEvent.change(screen.getByLabelText('Search'), { target: { value: 'absent' } });
    expect(screen.getByText('No findings')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Reports' }));
    vi.mocked(desktop.export).mockResolvedValue(true);
    fireEvent.click(screen.getByRole('button', { name: 'Export SARIF' }));
    await waitFor(() => expect(desktop.export).toHaveBeenCalledWith('sarif'));
  });

  it('binds dashboard metrics to the completed report and retains session history', async () => {
    render(<App />);
    await screen.findByText('Engine online');
    expect(screen.getAllByLabelText('Unknown')).toHaveLength(4);
    fireEvent.click(screen.getAllByRole('button', { name: 'New scan' })[0]);
    fireEvent.click(screen.getByRole('button', { name: 'Choose folder' }));
    await screen.findByText('C:/demo');
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await waitFor(() => expect(desktop.scan).toHaveBeenCalled());
    act(() =>
      finish({
        scan_id: 'scan',
        data: {
          status: 'completed',
          coverage: 'incomplete',
          report: {
            target: 'C:/demo',
            findings: [
              { title: 'Issue', severity: 'HIGH', tool: 'bandit', category: 'source_code' },
            ],
            dependency_inventory: [],
            severity_summary: { HIGH: 1 },
            scan_scope: {
              coverage_status: 'incomplete',
              scanners: [
                {
                  scanner: 'bandit',
                  status: 'success',
                  inventory_available: false,
                  coverage_status: 'complete',
                },
              ],
            },
            scans: [{ scanner: 'bandit', status: 'success', message: '' }],
          },
        },
      }),
    );
    fireEvent.click(screen.getByRole('button', { name: 'Dashboard' }));
    expect(screen.getByRole('heading', { name: 'Total findings' }).parentElement).toHaveTextContent(
      '1',
    );
    expect(screen.getByRole('heading', { name: 'Dependencies' }).parentElement).toHaveTextContent(
      '—',
    );
    expect(
      screen.getByText('Partial coverage', { selector: '.result-status' }),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'View history' }));
    expect(screen.getByRole('heading', { name: 'Scan history' })).toBeInTheDocument();
    expect(screen.getByText('demo')).toBeInTheDocument();
  });

  it('persists theme and language and restores both on a new mount', async () => {
    const app = render(<App />);
    fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
    fireEvent.change(screen.getByLabelText('Theme'), { target: { value: 'light' } });
    fireEvent.change(screen.getByLabelText('Language'), { target: { value: 'de' } });
    expect(document.documentElement).toHaveAttribute('data-theme', 'light');
    expect(document.documentElement).toHaveAttribute('lang', 'de');
    app.unmount();
    render(<App />);
    expect(screen.getByRole('button', { name: 'Einstellungen' })).toBeInTheDocument();
    expect(document.documentElement).toHaveAttribute('data-theme', 'light');
  });

  it('records a cancelled scan without replacing the previous report', async () => {
    render(<App />);
    fireEvent.click(screen.getAllByRole('button', { name: 'New scan' })[0]);
    fireEvent.click(screen.getByRole('button', { name: 'Choose folder' }));
    await screen.findByText('C:/demo');
    fireEvent.click(screen.getByRole('button', { name: 'Start scan' }));
    await waitFor(() => expect(desktop.scan).toHaveBeenCalled());
    act(() => finish({ scan_id: 'scan', data: { status: 'cancelled', coverage: 'incomplete' } }));
    fireEvent.click(screen.getByRole('button', { name: 'Dashboard' }));
    expect(screen.getByText('Cancelled', { selector: '.result-status' })).toBeInTheDocument();
    expect(screen.getAllByLabelText('Unknown')).toHaveLength(4);
  });
});
