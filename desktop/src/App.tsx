import { useEffect, useMemo, useRef, useState } from 'react';
import { Badge, Card, FindingTable, Icon, Notice, StatusDot, type IconName } from './components';
import { Dashboard, ScanHistory, type SessionScan } from './Dashboard';
import { InventoryTable } from './InventoryTable';
import { BackgroundLayer, BackgroundPicker } from './BackgroundPicker';
import { backgroundGlass } from './backgroundThemes';
import { useBackgroundTheme } from './useBackgroundTheme';
import { coverageText, phaseText, severityText, type PhaseLabel } from './phase3-locale';
import { desktop } from './desktop';
import { translate, type Label, type ExtraLabel } from './locale';
import type { EngineInfo, Finding, Format, Language, Project, Report, ScannerId } from './types';

const pages: Label[] = [
  'dashboard',
  'newScan',
  'findings',
  'dependencies',
  'reports',
  'settings',
  'about',
];
const formats: Format[] = ['json', 'html', 'sarif', 'cyclonedx', 'spdx'];
function preference(key: string, fallback: string) {
  try {
    return localStorage.getItem(key) || fallback;
  } catch {
    return fallback;
  }
}
function persist(key: string, value: string) {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* Storage may be unavailable. */
  }
}

export default function App() {
  const background = useBackgroundTheme();
  const [page, setPage] = useState<Label | 'history'>('dashboard');
  const [lang, setLang] = useState<Language>(() => {
    const saved = preference('language', 'en');
    return ['en', 'tr', 'es', 'de'].includes(saved) ? (saved as Language) : 'en';
  });
  const [theme, setTheme] = useState(() =>
    preference('theme', 'dark') === 'light' ? 'light' : 'dark',
  );
  const [engine, setEngine] = useState<EngineInfo | null>(null);
  const [engineError, setEngineError] = useState('');
  const [project, setProject] = useState<Project | null>(null);
  const [scanners, setScanners] = useState<ScannerId[]>(['bandit', 'pip-audit']);
  const [running, setRunning] = useState(false);
  const [activity, setActivity] = useState('');
  const [started, setStarted] = useState(0);
  const [elapsed, setElapsed] = useState(0);
  const [report, setReport] = useState<Report | null>(null);
  const [history, setHistory] = useState<SessionScan[]>([]);
  const [dependencyTab, setDependencyTab] = useState<'inventory' | 'intelligence' | 'sbom'>(
    'inventory',
  );
  const [intelligenceLimit, setIntelligenceLimit] = useState(100);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('ALL');
  const [scannerFilter, setScannerFilter] = useState('ALL');
  const [sort, setSort] = useState<'severity' | 'title'>('severity');
  const [selected, setSelected] = useState<Finding | null>(null);
  const activeProject = useRef('');
  const failureSequence = useRef(0);
  const t = (key: Label | ExtraLabel) => translate(lang, key);
  const p = (key: PhaseLabel) => phaseText(lang, key);
  useEffect(() => {
    document.documentElement.lang = lang;
    document.documentElement.dataset.theme = theme;
  }, [lang, theme]);

  useEffect(() => {
    persist('language', lang);
    persist('theme', theme);
  }, [lang, theme]);
  useEffect(() => {
    let live = true;
    desktop
      .health()
      .then((info) => {
        if (live) {
          setEngine(info);
          setScanners((old) =>
            old.filter((id) => info.scanners.some((s) => s.id === id && s.available)),
          );
        }
      })
      .catch((e: unknown) => {
        if (live) setEngineError(String(e));
      });
    const subscriptions = [
      desktop.onEvent((e) => {
        const names: Record<string, PhaseLabel> = {
          scan_started: 'scanStarted',
          scanner_started: 'scannerStarted',
          scanner_finished: 'scannerFinished',
        };
        setActivity(
          [
            names[e.event.event]
              ? phaseText(currentLanguage(), names[e.event.event])
              : e.event.event,
            e.event.scanner,
          ]
            .filter(Boolean)
            .join(' · '),
        );
      }),
      desktop.onFinished((e) => {
        setRunning(false);
        setActivity('');
        if (e.data.report) {
          setReport(e.data.report);
          const data = e.data.report;
          const failed = !data.scans.some((scan) => scan.status === 'success');
          setHistory((old) =>
            [
              {
                id: e.scan_id,
                project:
                  (data.target || '').split(/[\\/]/).filter(Boolean).at(-1) ||
                  translate(currentLanguage(), 'unknown'),
                findings: failed ? null : data.findings.length,
                coverage: data.scan_scope.coverage_status,
                status: failed ? ('failed' as const) : ('completed' as const),
              },
              ...old,
            ].slice(0, 20),
          );
          setPage('findings');
        } else {
          setHistory((old) =>
            [
              {
                id: e.scan_id,
                project: activeProject.current || translate(currentLanguage(), 'unknown'),
                findings: null,
                coverage: e.data.coverage,
                status:
                  e.data.status === 'cancelled' ? ('cancelled' as const) : ('failed' as const),
              },
              ...old,
            ].slice(0, 20),
          );
          setNotice(
            e.data.status === 'cancelled'
              ? phaseText(currentLanguage(), 'cancelled')
              : e.data.status,
          );
        }
      }),
      desktop.onFailed((message) => {
        setRunning(false);
        setError(message);
        setHistory((old) =>
          [
            {
              id: `failed-${++failureSequence.current}`,
              project: activeProject.current || translate(currentLanguage(), 'unknown'),
              findings: null,
              coverage: 'unknown',
              status: 'failed' as const,
            },
            ...old,
          ].slice(0, 20),
        );
      }),
    ];
    return () => {
      live = false;
      subscriptions.forEach((p) => {
        void p.then((off) => off()).catch(() => {});
      });
    };
  }, []);
  useEffect(() => {
    if (!running) return;
    const timer = window.setInterval(
      () => setElapsed(Math.floor((Date.now() - started) / 1000)),
      1000,
    );
    return () => window.clearInterval(timer);
  }, [running, started]);

  const findings = useMemo(() => {
    const rank: Record<string, number> = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, UNKNOWN: 1 };
    return (report?.findings || [])
      .filter(
        (f) =>
          (severity === 'ALL' || f.severity === severity) &&
          (scannerFilter === 'ALL' || f.tool === scannerFilter) &&
          [f.title, f.tool, f.file_path, f.affected_component, ...(f.advisory_ids || [])]
            .join(' ')
            .toLowerCase()
            .includes(search.toLowerCase()),
      )
      .sort((a, b) =>
        sort === 'title'
          ? a.title.localeCompare(b.title)
          : (rank[b.severity] || 0) - (rank[a.severity] || 0) || a.title.localeCompare(b.title),
      );
  }, [report, severity, scannerFilter, search, sort]);
  const intelligence = useMemo(
    () => report?.findings.filter((finding) => finding.tool === 'pip-audit') || [],
    [report],
  );

  async function action(fn: () => Promise<void>) {
    setError('');
    setNotice('');
    try {
      await fn();
    } catch (e) {
      setError(String(e));
    }
  }
  function choose() {
    void action(async () => {
      const p = await desktop.choose();
      if (p) setProject(p);
    });
  }
  function start() {
    if (!project || running || !scanners.length) return;
    void action(async () => {
      setRunning(true);
      activeProject.current = project.path.split(/[\\/]/).filter(Boolean).at(-1) || project.path;
      setStarted(Date.now());
      setElapsed(0);
      setActivity(p('starting'));
      try {
        await desktop.scan(project.id, scanners);
      } catch (e) {
        setRunning(false);
        throw e;
      }
    });
  }
  function toggleScanner(id: ScannerId) {
    setScanners((old) => (old.includes(id) ? old.filter((s) => s !== id) : [...old, id]));
  }
  return (
    <div
      className={`app ${theme}`}
      data-background={background.active}
      data-glass={backgroundGlass(background.active)}
    >
      <BackgroundLayer active={background.active} previous={background.previous} />
      <aside>
        <div className="brand">CyberNest</div>
        <nav aria-label={t('navigation')}>
          {pages.map((p) => (
            <button
              key={p}
              aria-label={t(p)}
              title={t(p)}
              aria-current={page === p ? 'page' : undefined}
              onClick={() => {
                setPage(p);
                setSelected(null);
              }}
            >
              <span className="nav-dot" aria-hidden="true" />
              <span className="nav-label">{t(p)}</span>
              <span className="compact-icon">
                <Icon name={p as IconName} />
              </span>
            </button>
          ))}
        </nav>
        <div className="sidebar-status">
          <div>
            <StatusDot state={engine ? 'online' : engineError ? 'offline' : 'pending'} />{' '}
            <span>{engine ? p('online') : engineError ? p('offline') : p('loading')}</span>
          </div>
          <small>{p('version')} 2.0</small>
        </div>
      </aside>
      <main>
        {page !== 'dashboard' && (
          <header className="page-heading">
            <div>
              <h1>{page === 'history' ? p('history') : t(page)}</h1>
            </div>
            <span className="status-pill">
              {running ? t('scanning') : engine ? t('ready') : t('unavailable')}
            </span>
          </header>
        )}
        {error && <Notice error>{error}</Notice>}
        {notice && <Notice>{notice}</Notice>}
        {engineError && <Notice error>{engineError}</Notice>}
        {running && (
          <Card title={p('activity')} className="scan-activity">
            <div className="progress-track" role="progressbar" aria-label={t('scanning')}>
              <span />
            </div>
            <p>
              {activity} · {elapsed}s
            </p>
            <button
              onClick={() =>
                void action(async () => {
                  await desktop.cancel();
                  setNotice(t('cancelRequested'));
                })
              }
            >
              {t('cancel')}
            </button>
          </Card>
        )}
        {page === 'dashboard' && (
          <Dashboard
            lang={lang}
            engine={engine}
            engineFailed={!!engineError}
            report={report}
            history={history}
            running={running}
            onNewScan={() => setPage('newScan')}
            onHistory={() => setPage('history')}
          />
        )}
        {page === 'newScan' && (
          <Card title={p('scanSetup')} className="page-enter">
            <div className="field-row">
              <span>{p('folder')}</span>
              <button onClick={choose} disabled={running}>
                <Icon name="folder" />
                {t('choose')}
              </button>
            </div>
            <p className="path">{project?.path || p('selectFirst')}</p>
            {project && (
              <p>
                {p('manifests')} · {project.discovery.manifests.length}
              </p>
            )}
            {project?.discovery.warnings.map((w, i) => (
              <Notice key={i}>{w}</Notice>
            ))}
            <fieldset>
              <legend>{t('scanners')}</legend>
              {(['bandit', 'pip-audit'] as ScannerId[]).map((id) => (
                <label key={id}>
                  <input
                    type="checkbox"
                    checked={scanners.includes(id)}
                    disabled={
                      running || engine?.scanners.find((s) => s.id === id)?.available !== true
                    }
                    onChange={() => toggleScanner(id)}
                  />{' '}
                  {id}
                </label>
              ))}
            </fieldset>
            <button
              className="primary"
              disabled={!project || !scanners.length || running || !engine}
              onClick={start}
            >
              {t('start')}
            </button>
            {!scanners.length && <Notice>{p('chooseScanner')}</Notice>}
          </Card>
        )}
        {page === 'findings' && (
          <Card title={t('findings')}>
            {!report ? (
              <p>{t('empty')}</p>
            ) : (
              <>
                <Notice>
                  {t('coverage')} · {coverageText(lang, report.scan_scope.coverage_status)}
                </Notice>
                {!!report.warnings?.length && (
                  <details className="coverage-warnings">
                    <summary>
                      {p('warnings')} · {report.warnings.length}
                    </summary>
                    {report.warnings.map((warning, index) => (
                      <p key={index}>{warning}</p>
                    ))}
                  </details>
                )}
                <div className="filters">
                  <input
                    aria-label={t('search')}
                    placeholder={t('search')}
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                  />
                  <select
                    aria-label={t('severity')}
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value)}
                  >
                    {['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN'].map((s) => (
                      <option key={s} value={s}>
                        {s === 'ALL' ? t('all') : severityText(lang, s)}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label={t('scanner')}
                    value={scannerFilter}
                    onChange={(e) => setScannerFilter(e.target.value)}
                  >
                    {['ALL', 'bandit', 'pip-audit'].map((s) => (
                      <option key={s} value={s}>
                        {s === 'ALL' ? t('all') : s}
                      </option>
                    ))}
                  </select>
                  <select
                    aria-label={t('sort')}
                    value={sort}
                    onChange={(e) => setSort(e.target.value as 'severity' | 'title')}
                  >
                    <option value="severity">{t('severity')}</option>
                    <option value="title">{t('title')}</option>
                  </select>
                </div>
                {findings.length ? (
                  <FindingTable
                    key={`${severity}-${scannerFilter}-${search}-${sort}`}
                    findings={findings}
                    onSelect={setSelected}
                    t={t}
                    lang={lang}
                  />
                ) : (
                  <p>{t('noFindings')}</p>
                )}
                <p className="result-count">
                  {p('resultCount')} · {findings.length}
                </p>
              </>
            )}
            {selected && (
              <FindingDetails
                finding={selected}
                lang={lang}
                onClose={() => setSelected(null)}
                onReference={(url) => void action(() => desktop.openReference(url))}
              />
            )}
          </Card>
        )}
        {page === 'dependencies' && (
          <Card title={t('dependencies')} className="page-enter">
            <div className="tabs" aria-label={t('dependencies')}>
              {(['inventory', 'intelligence', 'sbom'] as const).map((tab) => (
                <button
                  key={tab}
                  aria-pressed={dependencyTab === tab}
                  onClick={() => setDependencyTab(tab)}
                >
                  {p(tab)}
                </button>
              ))}
            </div>
            {!report ? (
              <p>{t('empty')}</p>
            ) : dependencyTab === 'intelligence' ? (
              <div className="intelligence-list">
                {intelligence.length ? (
                  intelligence.slice(0, intelligenceLimit).map((f, i) => (
                    <div className="glass intel-item" key={i}>
                      <button
                        className="link"
                        onClick={() => {
                          setSelected(f);
                          setPage('findings');
                        }}
                      >
                        {f.advisory_ids?.join(', ') || f.title}
                      </button>
                      <Badge value={f.severity} lang={lang} />
                      <p>
                        CVSS · {f.cvss_score ?? t('unknown')} · EPSS ·{' '}
                        {f.epss_score ?? t('unknown')} · KEV ·{' '}
                        {f.kev_listed == null
                          ? t('unknown')
                          : f.kev_listed
                            ? p('listed')
                            : t('notListed')}
                      </p>
                      <p>
                        {p('source')} · {f.intelligence_sources?.join(', ') || t('unknown')}
                      </p>
                      <p>
                        {p('freshness')} ·{' '}
                        {f.intelligence_cache_age_seconds == null
                          ? t('unknown')
                          : `${Math.round(f.intelligence_cache_age_seconds)}s`}
                      </p>
                    </div>
                  ))
                ) : (
                  <p>{t('noFindings')}</p>
                )}
                {intelligence.length > intelligenceLimit && (
                  <button onClick={() => setIntelligenceLimit((n) => n + 100)}>
                    {t('showMore')} ({intelligenceLimit} / {intelligence.length})
                  </button>
                )}
              </div>
            ) : dependencyTab === 'sbom' ? (
              <div className="field-row">
                <p>{p('sbomNote')}</p>
                {(['cyclonedx', 'spdx'] as const).map((format) => (
                  <button
                    key={format}
                    onClick={() =>
                      void action(async () => {
                        if (await desktop.export(format)) setNotice(`${t('saved')} · ${format}`);
                      })
                    }
                  >
                    {t('export')} {format.toUpperCase()}
                  </button>
                ))}
              </div>
            ) : (
              <>
                <Notice>
                  {t('coverage')} · {coverageText(lang, report.scan_scope.coverage_status)}
                </Notice>
                <InventoryTable
                  inventory={report.dependency_inventory}
                  findings={report.findings}
                  lang={lang}
                  onSelect={(finding) => {
                    setSelected(finding);
                    setPage('findings');
                  }}
                />
                <p>{t('dependencyNote')}</p>
              </>
            )}
          </Card>
        )}
        {page === 'reports' && (
          <Card title={t('reports')} className="page-enter">
            <p>{p('exportNote')}</p>
            {!report ? (
              <p>{t('empty')}</p>
            ) : (
              <div className="filters">
                {formats.map((f) => (
                  <button
                    key={f}
                    onClick={() =>
                      void action(async () => {
                        if (await desktop.export(f)) setNotice(`${t('saved')} · ${f}`);
                      })
                    }
                  >
                    {t('export')} {f.toUpperCase()}
                  </button>
                ))}
              </div>
            )}
          </Card>
        )}
        {page === 'history' && (
          <Card title={p('recent')} className="page-enter">
            {history.length ? (
              <ScanHistory lang={lang} history={history} />
            ) : (
              <p>{p('noHistory')}</p>
            )}
          </Card>
        )}
        {page === 'settings' && (
          <Card title={p('preference')} className="settings-card page-enter">
            <div className="appearance-controls">
              <label className="setting-row">
                {t('language')}{' '}
                <select value={lang} onChange={(e) => setLang(e.target.value as Language)}>
                  {['en', 'tr', 'es', 'de'].map((l) => (
                    <option key={l} value={l}>
                      {l.toUpperCase()}
                    </option>
                  ))}
                </select>
              </label>
              <label className="setting-row">
                {t('theme')}{' '}
                <select value={theme} onChange={(e) => setTheme(e.target.value)}>
                  <option value="dark">{t('dark')}</option>
                  <option value="light">{t('light')}</option>
                </select>
              </label>
              <p>{p('preferencesNote')}</p>
              <span className="status-pill">
                <StatusDot state="online" />
                {p('readyStatus')}
              </span>
            </div>
            <BackgroundPicker
              lang={lang}
              active={background.active}
              pending={background.pending}
              failed={background.failed}
              onSelect={(id) => void background.select(id)}
            />
          </Card>
        )}
        {page === 'about' && (
          <Card title={p('diagnostics')} className="page-enter">
            <p>{p('version')} · CyberNest 2.0</p>
            <p>{p('desktop')} · Tauri, Rust, React, Python</p>
            <p>{p('capabilities')}</p>
            {(['bandit', 'pip-audit'] as const).map((id) => (
              <p key={id}>
                {id} ·{' '}
                {engine?.scanners.find((s) => s.id === id)?.available === true
                  ? t('ready')
                  : t('unavailable')}
              </p>
            ))}
            <p>{t('aboutText')}</p>
            <p>
              {t('engine')} · {engine?.engine_version || t('unavailable')}
            </p>
          </Card>
        )}
      </main>
    </div>
  );
}

function currentLanguage(): Language {
  const saved = preference('language', 'en');
  return ['en', 'tr', 'es', 'de'].includes(saved) ? (saved as Language) : 'en';
}

function FindingDetails({
  finding,
  lang,
  onClose,
  onReference,
}: {
  finding: Finding;
  lang: Language;
  onClose: () => void;
  onReference: (url: string) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const t = (key: Label | ExtraLabel) => translate(lang, key);
  const p = (key: PhaseLabel) => phaseText(lang, key);
  useEffect(() => {
    const element = dialog.current;
    element?.showModal();
    return () => element?.close();
  }, []);
  const references = [
    ...new Set([finding.advisory_url, ...(finding.vulnerability_references || [])]),
  ].filter((url): url is string => !!url && /^https:\/\//i.test(url));
  return (
    <dialog
      ref={dialog}
      className="detail glass"
      aria-labelledby="finding-title"
      onCancel={(event) => {
        event.preventDefault();
        onClose();
      }}
    >
      <button aria-label={p('close')} onClick={onClose}>
        <Icon name="close" />
      </button>
      <h3 id="finding-title">{finding.title}</h3>
      <Badge value={finding.severity} lang={lang} />
      <p>
        {t('location')} · {finding.file_path || finding.affected_component || t('unknown')}
        {finding.line_number ? `:${finding.line_number}` : ''}
      </p>
      {finding.description && <p>{finding.description}</p>}
      <p>
        {p('advisory')} · {finding.advisory_ids?.join(', ') || t('unknown')}
      </p>
      <p>
        CVSS · {finding.cvss_score ?? t('unknown')} {finding.cvss_version}
      </p>
      <p>EPSS · {finding.epss_score ?? t('unknown')}</p>
      <p>
        KEV ·{' '}
        {finding.kev_listed == null
          ? t('unknown')
          : finding.kev_listed
            ? p('listed')
            : t('notListed')}
      </p>
      {finding.recommendation && (
        <p>
          {t('recommendation')} · {finding.recommendation}
        </p>
      )}
      {finding.fixed_version && (
        <p>
          {p('fixedVersion')} · {finding.fixed_version}
        </p>
      )}
      {references.length > 0 && (
        <div className="references">
          <h3>{p('references')}</h3>
          {references.map((url) => (
            <button className="link" key={url} onClick={() => onReference(url)}>
              {url}
            </button>
          ))}
        </div>
      )}
    </dialog>
  );
}
