import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../src/App';
import { backgroundStorageKey, backgroundThemes, readBackground } from '../src/backgroundThemes';

class DecodableImage {
  src = '';
  decode() {
    return Promise.resolve();
  }
}

vi.mock('../src/desktop', () => ({
  desktop: {
    health: async () => ({ engine_version: 'test', scanners: [] }),
    onEvent: async () => () => {},
    onFinished: async () => () => {},
    onFailed: async () => () => {},
  },
}));

beforeEach(() => {
  localStorage.clear();
  vi.stubGlobal('Image', DecodableImage);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function settings() {
  fireEvent.click(screen.getByRole('button', { name: 'Settings' }));
}

describe('background themes', () => {
  it('provides local previews and selects every wallpaper across navigation and restart', async () => {
    const app = render(<App />);
    settings();
    expect(screen.getByRole('radio', { name: 'Default' })).toBeChecked();
    for (const [name, id] of [
      ['Aurora', 'aurora'],
      ['Lavender Waves', 'lavender-waves'],
      ['Violet Flow', 'violet-flow'],
    ] as const) {
      fireEvent.click(screen.getByRole('radio', { name }));
      await waitFor(() => expect(screen.getByRole('radio', { name })).toBeChecked());
      expect(document.querySelector('.app')).toHaveAttribute('data-background', id);
      expect(localStorage.getItem(backgroundStorageKey)).toBe(id);
      expect(document.querySelectorAll('.wallpaper').length).toBeLessThanOrEqual(2);
    }
    fireEvent.click(screen.getByRole('button', { name: 'Dashboard' }));
    expect(document.querySelector('.app')).toHaveAttribute('data-background', 'violet-flow');
    app.unmount();
    render(<App />);
    await waitFor(() =>
      expect(document.querySelector('.app')).toHaveAttribute('data-background', 'violet-flow'),
    );
    settings();
    fireEvent.click(screen.getByRole('button', { name: 'Restore default' }));
    await waitFor(() => expect(screen.getByRole('radio', { name: 'Default' })).toBeChecked());
    expect(localStorage.getItem(backgroundStorageKey)).toBe('default');
  });

  it('keeps background independent of language and light mode', async () => {
    render(<App />);
    settings();
    fireEvent.click(screen.getByRole('radio', { name: 'Aurora' }));
    await waitFor(() => expect(screen.getByRole('radio', { name: 'Aurora' })).toBeChecked());
    fireEvent.change(screen.getByLabelText('Theme'), { target: { value: 'light' } });
    for (const [lang, heading, name] of [
      ['tr', 'Arka Plan Temaları', 'Lavanta Dalgaları'],
      ['es', 'Temas de fondo', 'Ondas de lavanda'],
      ['de', 'Hintergrunddesigns', 'Lavendelwellen'],
      ['en', 'Background Themes', 'Lavender Waves'],
    ] as const) {
      const language = screen.getByRole('combobox', { name: /language|dil|idioma|sprache/i });
      fireEvent.change(language, { target: { value: lang } });
      expect(screen.getByRole('heading', { name: heading })).toBeInTheDocument();
      expect(screen.getByRole('radio', { name })).toBeInTheDocument();
      expect(document.querySelector('.app')).toHaveClass('light');
      expect(document.querySelector('.app')).toHaveAttribute('data-background', 'aurora');
    }
    expect(localStorage.getItem(backgroundStorageKey)).toBe('aurora');
  });

  it('falls back for invalid or inaccessible storage', () => {
    localStorage.setItem(backgroundStorageKey, 'unknown');
    expect(readBackground()).toBe('default');
    const getItem = vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => {
      throw new Error('Storage unavailable');
    });
    expect(readBackground()).toBe('default');
    getItem.mockRestore();
    render(<App />);
    settings();
    expect(screen.getByRole('radio', { name: 'Default' })).toBeChecked();
  });

  it('keeps the current wallpaper and reports a decode failure', async () => {
    vi.stubGlobal(
      'Image',
      class extends DecodableImage {
        decode() {
          return Promise.reject(new Error('Invalid image'));
        }
      },
    );
    render(<App />);
    settings();
    fireEvent.click(screen.getByRole('radio', { name: 'Aurora' }));
    expect(await screen.findByRole('status')).toHaveTextContent('could not be loaded');
    expect(screen.getByRole('radio', { name: 'Default' })).toBeChecked();
    expect(localStorage.getItem(backgroundStorageKey)).toBeNull();
  });

  it('can restore default after a saved wallpaper fails to load', async () => {
    localStorage.setItem(backgroundStorageKey, 'aurora');
    vi.stubGlobal(
      'Image',
      class extends DecodableImage {
        decode() {
          return Promise.reject(new Error('Image unavailable'));
        }
      },
    );
    render(<App />);
    settings();
    expect(await screen.findByRole('status')).toHaveTextContent('could not be loaded');
    expect(screen.getByRole('radio', { name: 'Default' })).toBeChecked();
    fireEvent.click(screen.getByRole('button', { name: 'Restore default' }));
    expect(localStorage.getItem(backgroundStorageKey)).toBe('default');
    expect(screen.queryByRole('status')).not.toBeInTheDocument();
  });

  it('ignores an older decode when the user selects a newer wallpaper', async () => {
    let finishFirst = () => {};
    let count = 0;
    vi.stubGlobal(
      'Image',
      class extends DecodableImage {
        decode() {
          return ++count === 1
            ? new Promise<void>((resolve) => {
                finishFirst = resolve;
              })
            : Promise.resolve();
        }
      },
    );
    render(<App />);
    settings();
    fireEvent.click(screen.getByRole('radio', { name: 'Aurora' }));
    fireEvent.click(screen.getByRole('radio', { name: 'Violet Flow' }));
    await waitFor(() => expect(screen.getByRole('radio', { name: 'Violet Flow' })).toBeChecked());
    finishFirst();
    await waitFor(() => expect(localStorage.getItem(backgroundStorageKey)).toBe('violet-flow'));
    expect(document.querySelector('.app')).toHaveAttribute('data-background', 'violet-flow');
  });

  it('has unique stable IDs and local assets for each choice', () => {
    expect(new Set(backgroundThemes.map((theme) => theme.id)).size).toBe(4);
    for (const theme of backgroundThemes) {
      expect(theme.image).toBeTruthy();
      expect(theme.preview).toBeTruthy();
      expect(Object.keys(theme.name).sort()).toEqual(['de', 'en', 'es', 'tr']);
    }
  });
});
