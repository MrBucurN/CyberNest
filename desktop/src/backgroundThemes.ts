import defaultImage from './assets/cybernest-background.png';
import auroraImage from './assets/aurora.png';
import lavenderImage from './assets/lavender-waves.png';
import violetImage from './assets/violet-flow.png';
import defaultPreview from './assets/cybernest-background-preview.webp';
import auroraPreview from './assets/aurora-preview.webp';
import lavenderPreview from './assets/lavender-waves-preview.webp';
import violetPreview from './assets/violet-flow-preview.webp';
import type { Language } from './types';

type BackgroundDefinition = {
  id: string;
  name: Record<Language, string>;
  image: string;
  preview: string;
  glass?: 'bright';
};

export const backgroundThemes = [
  {
    id: 'default',
    name: { en: 'Default', tr: 'Varsayılan', es: 'Predeterminado', de: 'Standard' },
    image: defaultImage,
    preview: defaultPreview,
  },
  {
    id: 'aurora',
    name: { en: 'Aurora', tr: 'Aurora', es: 'Aurora', de: 'Aurora' },
    image: auroraImage,
    preview: auroraPreview,
    glass: 'bright',
  },
  {
    id: 'lavender-waves',
    name: {
      en: 'Lavender Waves',
      tr: 'Lavanta Dalgaları',
      es: 'Ondas de lavanda',
      de: 'Lavendelwellen',
    },
    image: lavenderImage,
    preview: lavenderPreview,
    glass: 'bright',
  },
  {
    id: 'violet-flow',
    name: { en: 'Violet Flow', tr: 'Mor Akış', es: 'Flujo violeta', de: 'Violetter Fluss' },
    image: violetImage,
    preview: violetPreview,
    glass: 'bright',
  },
] as const satisfies readonly BackgroundDefinition[];

export type BackgroundId = (typeof backgroundThemes)[number]['id'];
export const defaultBackground: BackgroundId = 'default';
export const backgroundStorageKey = 'backgroundTheme';

export function findBackground(id: string) {
  return backgroundThemes.find((theme) => theme.id === id);
}

export function backgroundGlass(id: BackgroundId) {
  const theme: BackgroundDefinition | undefined = findBackground(id);
  return theme?.glass ?? 'default';
}

export function readBackground(): BackgroundId {
  try {
    const saved = localStorage.getItem(backgroundStorageKey);
    return backgroundThemes.find((theme) => theme.id === saved)?.id ?? defaultBackground;
  } catch {
    return defaultBackground;
  }
}

export function saveBackground(id: BackgroundId) {
  try {
    localStorage.setItem(backgroundStorageKey, id);
  } catch {
    // The application remains usable when storage is unavailable.
  }
}
