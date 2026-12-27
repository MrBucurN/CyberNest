import { useMemo, useState } from 'react';
import type { Dependency, Finding, Language } from './types';
import { translate } from './locale';
import { phaseText } from './phase3-locale';

const normalize = (name: string) => name.toLowerCase().replace(/[-_.]+/g, '-');

export function InventoryTable({
  inventory,
  findings,
  lang,
  onSelect,
}: {
  inventory: Dependency[];
  findings: Finding[];
  lang: Language;
  onSelect: (finding: Finding) => void;
}) {
  const [limit, setLimit] = useState(100);
  const t = (key: Parameters<typeof translate>[1]) => translate(lang, key);
  const indexed = useMemo(() => {
    const map = new Map<string, Finding[]>();
    for (const finding of findings) {
      if (finding.tool !== 'pip-audit' || !finding.affected_component) continue;
      const key = normalize(finding.affected_component);
      const matches = map.get(key);
      if (matches) matches.push(finding);
      else map.set(key, [finding]);
    }
    return map;
  }, [findings]);
  return (
    <>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('package')}</th>
              <th>{t('version')}</th>
              <th>{t('scope')}</th>
              <th>{t('manifest')}</th>
              <th>{t('findings')}</th>
            </tr>
          </thead>
          <tbody>
            {inventory.slice(0, limit).map((dependency, index) => {
              const matches = (indexed.get(normalize(dependency.name)) || []).filter(
                (finding) =>
                  !!dependency.version &&
                  dependency.version === (finding.resolved_version || finding.installed_version) &&
                  (!dependency.source_file ||
                    !finding.file_path ||
                    dependency.source_file === finding.file_path),
              );
              return (
                <tr key={index}>
                  <td>{dependency.name}</td>
                  <td>{dependency.version || t('unknown')}</td>
                  <td>
                    {dependency.direct === true
                      ? t('direct')
                      : dependency.direct === false
                        ? t('transitive')
                        : t('unknown')}
                  </td>
                  <td>{dependency.source_file || t('unknown')}</td>
                  <td>
                    {matches.length ? (
                      <details>
                        <summary>
                          {phaseText(lang, 'reportedFindings')} · {matches.length}
                        </summary>
                        {matches.map((finding, i) => (
                          <div key={i}>
                            <button className="link" onClick={() => onSelect(finding)}>
                              {finding.title}
                            </button>
                            {finding.recommendation && <p>{finding.recommendation}</p>}
                          </div>
                        ))}
                      </details>
                    ) : (
                      phaseText(lang, 'noReportedFindings')
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {!inventory.length && <p>{phaseText(lang, 'unavailableData')}</p>}
      {inventory.length > limit && (
        <button onClick={() => setLimit((n) => n + 100)}>
          {t('showMore')} ({limit} / {inventory.length})
        </button>
      )}
    </>
  );
}
