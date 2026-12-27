import { useState } from 'react';
import type { Finding, Language } from './types';
import type { Label, ExtraLabel } from './locale';
import { severityText } from './phase3-locale';
export function Card({
  title,
  children,
  className = '',
}: {
  title: string;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <section className={`glass card ${className}`}>
      <h2>{title}</h2>
      {children}
    </section>
  );
}

const iconPaths = {
  plus: 'M12 4v16M4 12h16',
  dashboard: 'M3 10.5 12 3l9 7.5M5.5 9v11h5v-6h3v6h5V9',
  newScan: 'M12 4v16M4 12h16',
  findings: 'M6 3h9l4 4v14H6zM14 3v5h5M9 12h7M9 16h7',
  dependencies: 'm12 3 9 5-9 5-9-5zM3 12l9 5 9-5M3 16l9 5 9-5',
  reports: 'M5 3h14v18H5zM8 16v-3M12 16V8M16 16v-5',
  settings:
    'M12 8.5a3.5 3.5 0 1 0 0 7 3.5 3.5 0 0 0 0-7zM9.5 3h5l.6 3 2 1.2 2.9-1 2.5 4.3-2.4 2 .1 2.3 2.3 2-2.5 4.3-3-1-2 1.2-.5 2.7h-5l-.6-2.7-2-1.2-2.9 1-2.5-4.3 2.4-2v-2.3l-2.4-2L4.5 6l3 1.2 1.9-1.3z',
  about: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 11v6M12 7h.01',
  folder: 'M3 6h7l2 2h9v12H3z',
  close: 'M6 6l12 12M18 6 6 18',
} as const;
export type IconName = keyof typeof iconPaths;
export function Icon({ name }: { name: IconName }) {
  return (
    <svg
      className="icon"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={iconPaths[name]} />
    </svg>
  );
}
export function StatusDot({ state }: { state: 'online' | 'offline' | 'pending' }) {
  return <span className={`status-dot ${state}`} aria-hidden="true" />;
}
export function EmptyState({ text }: { text: string }) {
  return <p className="empty-state">{text}</p>;
}
export function Notice({
  children,
  error = false,
}: {
  children: React.ReactNode;
  error?: boolean;
}) {
  return (
    <div role={error ? 'alert' : 'status'} className={error ? 'notice error' : 'notice'}>
      {children}
    </div>
  );
}
export function Badge({ value, lang }: { value: string; lang: Language }) {
  return (
    <span className={`badge ${value.toLowerCase().replace(/[^a-z]/g, '')}`}>
      {severityText(lang, value)}
    </span>
  );
}
export function FindingTable({
  findings,
  onSelect,
  t,
  lang = 'en',
}: {
  findings: Finding[];
  onSelect: (f: Finding) => void;
  t: (key: Label | ExtraLabel) => string;
  lang?: Language;
}) {
  const [limit, setLimit] = useState(100);
  return (
    <>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('severity')}</th>
              <th>{t('issue')}</th>
              <th>{t('scanner')}</th>
              <th>{t('location')}</th>
            </tr>
          </thead>
          <tbody>
            {findings.slice(0, limit).map((f, i) => (
              <tr key={`${f.tool}-${f.title}-${i}`}>
                <td>
                  <Badge value={f.severity} lang={lang} />
                </td>
                <td>
                  <button className="link" onClick={() => onSelect(f)}>
                    {f.title}
                  </button>
                </td>
                <td>{f.tool}</td>
                <td>
                  {f.file_path || f.affected_component || t('unknown')}
                  {f.line_number ? `:${f.line_number}` : ''}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {findings.length > limit && (
        <button onClick={() => setLimit((n) => n + 100)}>
          {t('showMore')} ({limit} / {findings.length})
        </button>
      )}
    </>
  );
}
