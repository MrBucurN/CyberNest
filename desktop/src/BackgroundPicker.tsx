import {
  backgroundThemes,
  defaultBackground,
  findBackground,
  type BackgroundId,
} from './backgroundThemes';
import type { Language } from './types';

const labels = {
  en: {
    title: 'Background Themes',
    description: 'Choose the application wallpaper.',
    restore: 'Restore default',
    error: 'The background could not be loaded. Your current background was kept.',
  },
  tr: {
    title: 'Arka Plan Temaları',
    description: 'Uygulamanın arka planını seçin.',
    restore: 'Varsayılana dön',
    error: 'Arka plan yüklenemedi. Mevcut arka plan korundu.',
  },
  es: {
    title: 'Temas de fondo',
    description: 'Elige el fondo de la aplicación.',
    restore: 'Restaurar predeterminado',
    error: 'No se pudo cargar el fondo. Se mantuvo el fondo actual.',
  },
  de: {
    title: 'Hintergrunddesigns',
    description: 'Wähle den Hintergrund der Anwendung.',
    restore: 'Standard wiederherstellen',
    error: 'Der Hintergrund konnte nicht geladen werden. Der bisherige bleibt erhalten.',
  },
} satisfies Record<Language, Record<string, string>>;

export function BackgroundLayer({
  active,
  previous,
}: {
  active: BackgroundId;
  previous: BackgroundId | null;
}) {
  const layers = previous && previous !== active ? [previous, active] : [active];
  return (
    <div className="background-layer" aria-hidden="true">
      {layers.map((id, index) => (
        <div
          key={id}
          className={`wallpaper${index ? ' wallpaper-enter' : ''}`}
          style={{ backgroundImage: `url("${findBackground(id)?.image}")` }}
        />
      ))}
    </div>
  );
}

export function BackgroundPicker({
  lang,
  active,
  pending,
  failed,
  onSelect,
}: {
  lang: Language;
  active: BackgroundId;
  pending: BackgroundId | null;
  failed: boolean;
  onSelect: (id: BackgroundId) => void;
}) {
  const copy = labels[lang];
  return (
    <section className="background-settings" aria-labelledby="background-heading">
      <div className="background-heading">
        <div>
          <h2 id="background-heading">{copy.title}</h2>
          <p id="background-description">{copy.description}</p>
        </div>
        <button
          type="button"
          disabled={active === defaultBackground && pending === null && !failed}
          onClick={() => onSelect(defaultBackground)}
        >
          {copy.restore}
        </button>
      </div>
      <div
        className="background-options"
        role="radiogroup"
        aria-labelledby="background-heading"
        aria-describedby="background-description"
        aria-busy={pending !== null}
      >
        {backgroundThemes.map((theme) => (
          <label className="background-option" key={theme.id}>
            <input
              type="radio"
              name="backgroundTheme"
              value={theme.id}
              checked={active === theme.id}
              onChange={() => onSelect(theme.id)}
              onClick={() => {
                if (active === theme.id && pending !== null) onSelect(theme.id);
              }}
            />
            <img src={theme.preview} alt="" width="360" height="256" />
            <span className="background-option-name">{theme.name[lang]}</span>
            <span className="background-indicator" aria-hidden="true" />
          </label>
        ))}
      </div>
      {failed && (
        <p className="background-error" role="status">
          {copy.error}
        </p>
      )}
    </section>
  );
}
