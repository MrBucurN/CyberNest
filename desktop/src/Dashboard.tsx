import { useMemo } from 'react';
import type { EngineInfo, Language, Report } from './types';
import { phaseText, type PhaseLabel } from './phase3-locale';
import { translate } from './locale';
import { Card, EmptyState, Icon, StatusDot } from './components';

export interface SessionScan {
  id: string;
  project: string;
  findings: number | null;
  coverage: string;
  status: 'completed' | 'cancelled' | 'failed';
}

const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN', 'NONE'] as const;
const labels: Record<(typeof levels)[number], PhaseLabel | 'unknown'> = {
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
  UNKNOWN: 'unknown',
  NONE: 'none',
};

export function Dashboard({
  lang,
  engine,
  engineFailed,
  report,
  history,
  running,
  onNewScan,
  onHistory,
}: {
  lang: Language;
  engine: EngineInfo | null;
  engineFailed: boolean;
  report: Report | null;
  history: SessionScan[];
  running: boolean;
  onNewScan: () => void;
  onHistory: () => void;
}) {
  const p = (key: PhaseLabel) => phaseText(lang, key);
  const t = (key: 'unknown' | 'scanners' | 'ready' | 'unavailable' | 'coverage' | 'empty') =>
    translate(lang, key);
  const usable = !!report && report.scans.some((scan) => scan.status === 'success');
  const counts = useMemo(
    () => levels.map((level) => ({ level, count: report?.severity_summary[level] || 0 })),
    [report],
  );
  const total = counts.reduce((sum, item) => sum + item.count, 0);
  const hasDependencies = report?.scan_scope.scanners?.some(
    (scan) => scan.scanner === 'pip-audit' && scan.status === 'success' && scan.inventory_available,
  );
  const stats = [
    { label: p('total'), value: usable ? report!.findings.length : null, tone: 'total' },
    {
      label: p('critical'),
      value: usable ? (report!.severity_summary.CRITICAL ?? 0) : null,
      tone: 'critical',
    },
    { label: p('high'), value: usable ? (report!.severity_summary.HIGH ?? 0) : null, tone: 'high' },
    {
      label: translate(lang, 'dependencies'),
      value: hasDependencies ? report!.dependency_inventory.length : null,
      tone: 'dependencies',
    },
  ];
  return (
    <div className="dashboard page-enter">
      <div className="page-heading">
        <h1>{p('overview')}</h1>
        <button className="primary" onClick={onNewScan} disabled={running}>
          <Icon name="plus" />
          {translate(lang, 'newScan')}
        </button>
      </div>
      <div className="stats-grid">
        {stats.map((stat) => (
          <section className={`glass stat-card ${stat.tone}`} key={stat.tone}>
            <h2>{stat.label}</h2>
            <strong aria-label={stat.value === null ? t('unknown') : undefined}>
              {stat.value ?? '—'}
            </strong>
          </section>
        ))}
      </div>
      <div className="dashboard-middle">
        <Card title={p('distribution')} className="distribution-card">
          <div className="chart" aria-label={p('distribution')}>
            {counts
              .filter(
                ({ level, count }) =>
                  count > 0 || ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(level),
              )
              .map(({ level, count }) => {
                const label =
                  labels[level] === 'unknown' ? t('unknown') : p(labels[level] as PhaseLabel);
                return (
                  <div className="chart-row" key={level}>
                    <span>{label}</span>
                    <div
                      className="chart-track"
                      role="img"
                      aria-label={`${label}: ${usable ? count : t('unknown')}`}
                      title={`${label}: ${usable ? count : t('unknown')}`}
                    >
                      <div
                        className={`chart-fill ${level.toLowerCase()}`}
                        style={{ width: `${total ? (count / total) * 100 : 0}%` }}
                      />
                    </div>
                    <span className="chart-count">{usable ? count : '—'}</span>
                  </div>
                );
              })}
          </div>
        </Card>
        <Card title={p('engineTitle')} className="engine-card">
          <div className="engine-list">
            <div>
              <StatusDot state={engine ? 'online' : engineFailed ? 'offline' : 'pending'} />
              {p('pythonEngine')}
            </div>
            {(['bandit', 'pip-audit'] as const).map((id) => {
              const available = engine?.scanners.find((scanner) => scanner.id === id)?.available;
              return (
                <div key={id}>
                  <StatusDot
                    state={
                      available === true ? 'online' : available === false ? 'offline' : 'pending'
                    }
                  />
                  {id === 'bandit' ? 'Bandit' : 'pip-audit'} ·{' '}
                  {available === undefined
                    ? engineFailed
                      ? t('unavailable')
                      : p('loading')
                    : available
                      ? t('ready')
                      : t('unavailable')}
                </div>
              );
            })}
          </div>
        </Card>
      </div>
      <Card title={p('recent')} className="recent-card">
        <ScanHistory lang={lang} history={history.slice(0, 5)} />
        {!history.length && <EmptyState text={p('noHistory')} />}
        {history.length > 0 && (
          <button className="link history-link" onClick={onHistory}>
            {p('viewHistory')}
          </button>
        )}
        {report && report.scan_scope.coverage_status !== 'complete' && (
          <p className="coverage-note">{p('partial')}</p>
        )}
      </Card>
    </div>
  );
}

export function ScanHistory({ lang, history }: { lang: Language; history: SessionScan[] }) {
  const p = (key: PhaseLabel) => phaseText(lang, key);
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>{p('project')}</th>
            <th>{translate(lang, 'findings')}</th>
            <th>{p('status')}</th>
          </tr>
        </thead>
        <tbody>
          {history.map((scan) => (
            <tr key={scan.id}>
              <td>{scan.project}</td>
              <td>{scan.findings ?? translate(lang, 'unknown')}</td>
              <td>
                <span
                  className={`result-status ${scan.status === 'completed' && scan.coverage === 'complete' ? 'complete' : ''}`}
                >
                  {scan.status !== 'completed'
                    ? p(scan.status)
                    : scan.coverage === 'complete'
                      ? p('completed')
                      : p('partial')}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
