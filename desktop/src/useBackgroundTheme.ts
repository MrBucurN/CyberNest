import { useCallback, useEffect, useRef, useState } from 'react';
import {
  defaultBackground,
  findBackground,
  readBackground,
  saveBackground,
  type BackgroundId,
} from './backgroundThemes';

function decodeImage(url: string): Promise<void> {
  const image = new Image();
  image.src = url;
  return image.decode();
}

export function useBackgroundTheme() {
  const [savedAtStart] = useState(readBackground);
  const [active, setActive] = useState<BackgroundId>(defaultBackground);
  const [previous, setPrevious] = useState<BackgroundId | null>(null);
  const [pending, setPending] = useState<BackgroundId | null>(() =>
    savedAtStart === defaultBackground ? null : savedAtStart,
  );
  const [failed, setFailed] = useState(false);
  const current = useRef<BackgroundId>(defaultBackground);
  const request = useRef(0);

  const select = useCallback(async (id: BackgroundId) => {
    const sequence = ++request.current;
    const theme = findBackground(id);
    if (!theme) return;
    setFailed(false);
    if (id === current.current) {
      setPending(null);
      saveBackground(id);
      return;
    }
    setPending(id);
    try {
      await decodeImage(theme.image);
      if (sequence !== request.current) return;
      setPrevious(current.current);
      current.current = id;
      setActive(id);
      saveBackground(id);
    } catch {
      if (sequence !== request.current) return;
      setFailed(true);
    } finally {
      if (sequence === request.current) setPending(null);
    }
  }, []);

  useEffect(() => {
    let mounted = true;
    const requests = request;
    const sequence = requests.current;
    const saved = savedAtStart;
    const theme = findBackground(saved);
    if (saved !== defaultBackground && theme) {
      void decodeImage(theme.image).then(
        () => {
          if (!mounted || sequence !== requests.current) return;
          current.current = saved;
          setPrevious(defaultBackground);
          setActive(saved);
          setPending(null);
        },
        () => {
          if (mounted && sequence === requests.current) {
            setFailed(true);
            setPending(null);
          }
        },
      );
    }
    return () => {
      mounted = false;
      requests.current++;
    };
  }, [savedAtStart]);

  useEffect(() => {
    if (!previous) return;
    const timer = window.setTimeout(() => setPrevious(null), 450);
    return () => window.clearTimeout(timer);
  }, [active, previous]);

  return { active, previous, pending, failed, select };
}
