/* global document, getComputedStyle, Image, localStorage */
import { test, expect } from '@playwright/test';
import { mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { URL } from 'node:url';

const sizes = [
  [1602, 1130],
  [1024, 768],
  [1280, 720],
  [1366, 768],
  [1440, 900],
  [1920, 1080],
  [2560, 1440],
];

for (const [width, height] of sizes) {
  test(`dashboard layout at ${width} × ${height}`, async ({ page }) => {
    await page.setViewportSize({ width, height });
    await page.goto('/visual.html', { waitUntil: 'domcontentloaded' });
    await expect(page.getByText('Engine online')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Security overview' })).toBeVisible();
    const bounds = await page.evaluate(() => ({
      viewport: document.documentElement.clientWidth,
      content: document.documentElement.scrollWidth,
      cards: [...document.querySelectorAll('.stat-card')].map((el) => {
        const { x, y, width, height } = el.getBoundingClientRect();
        return { x, y, width, height };
      }),
    }));
    expect(bounds.content).toBeLessThanOrEqual(bounds.viewport);
    expect(bounds.cards).toHaveLength(4);
    for (const card of bounds.cards) {
      expect(card.x + card.width).toBeLessThanOrEqual(width);
      expect(card.height).toBeGreaterThan(0);
    }
    await page.getByRole('button', { name: 'Settings' }).click();
    await expect(page.getByLabel('Language')).toBeVisible();
    await expect(page.getByRole('combobox', { name: 'Theme', exact: true })).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      width,
    );
  });
}

test('settings, keyboard, scan and visual references', async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto('/visual.html', { waitUntil: 'domcontentloaded' });
  await expect(page.getByText('Engine online')).toBeVisible();
  await page.getByRole('button', { name: 'New scan' }).last().click();
  await page.getByRole('button', { name: 'Choose folder' }).click();
  await page.getByRole('button', { name: 'Start scan' }).click();
  await expect(
    page.getByRole('button', { name: 'Visual fixture finding 1', exact: true }),
  ).toBeVisible();
  await page.getByRole('button', { name: 'Visual fixture finding 1', exact: true }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.keyboard.press('Escape');
  await expect(page.getByRole('dialog')).toHaveCount(0);
  await page.getByRole('button', { name: 'Dashboard' }).click();
  await page.evaluate(() => document.fonts.ready);
  await page.evaluate(async () => {
    const background = getComputedStyle(document.querySelector('.wallpaper')).backgroundImage;
    const url = background.match(/url\(["']?(.*?)["']?\)/)?.[1];
    if (!url) throw new Error('Background image is missing');
    const image = new Image();
    image.src = url;
    await image.decode();
  });
  await page.waitForTimeout(250);
  const screenshots = join(tmpdir(), 'cybernest-phase032-screenshots');
  await mkdir(screenshots, { recursive: true });
  await page.screenshot({ path: join(screenshots, 'phase032-dashboard.png') });
  await page.getByRole('button', { name: 'Settings' }).focus();
  await page.keyboard.press('Enter');
  await expect(page.getByRole('heading', { name: 'Settings', level: 1 })).toBeVisible();
  await page.evaluate(() => document.activeElement?.blur());
  await page.mouse.move(1430, 890);
  await page.waitForTimeout(250);
  await page.screenshot({ path: join(screenshots, 'phase032-settings.png') });
  await page.getByRole('combobox', { name: 'Theme', exact: true }).selectOption('light');
  await expect(page.locator('.app')).toHaveClass(/light/);
  await expect(page.locator('.page-heading .status-pill')).toHaveCSS('color', 'rgb(244, 242, 255)');
  await page.getByLabel('Language').selectOption('de');
  await expect(page.getByRole('heading', { name: 'Einstellungen' })).toBeVisible();
  await page.reload();
  await expect(page.getByRole('button', { name: 'Einstellungen' })).toBeVisible();
});

for (const scale of [1, 1.25, 1.5, 2]) {
  test(`device scale ${scale}`, async ({ browser }) => {
    const context = await browser.newContext({
      viewport: { width: 1024, height: 768 },
      deviceScaleFactor: scale,
    });
    const page = await context.newPage();
    await page.goto('http://127.0.0.1:1421/visual.html', { waitUntil: 'domcontentloaded' });
    await expect(page.getByText('Engine online')).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      1024,
    );
    await page.setViewportSize({
      width: Math.floor(1024 / scale),
      height: Math.floor(768 / scale),
    });
    await page.getByRole('button', { name: 'Settings' }).click();
    await page.getByLabel('Language').selectOption('de');
    await expect(page.getByRole('heading', { name: 'Einstellungen' })).toBeVisible();
    const note = await page.locator('.appearance-controls > p').boundingBox();
    const status = await page.locator('.appearance-controls > .status-pill').boundingBox();
    expect(note).not.toBeNull();
    expect(status).not.toBeNull();
    if (note && status) expect(status.y).toBeGreaterThanOrEqual(note.y + note.height);
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(
      Math.floor(1024 / scale),
    );
    await context.close();
  });
}

test('background selection persists across pages, modes and languages', async ({ page }) => {
  await page.setViewportSize({ width: 1024, height: 768 });
  await page.goto('/visual.html');
  await page.getByRole('button', { name: 'Settings' }).click();
  for (const [name, id] of [
    ['Aurora', 'aurora'],
    ['Lavender Waves', 'lavender-waves'],
    ['Violet Flow', 'violet-flow'],
  ]) {
    await page.getByText(name, { exact: true }).click();
    await expect(page.locator('.app')).toHaveAttribute('data-background', id);
    await expect(page.getByRole('radio', { name })).toBeChecked();
    await page.getByRole('button', { name: 'Dashboard' }).click();
    await expect(page.locator('.app')).toHaveAttribute('data-background', id);
    await page.getByRole('button', { name: 'Settings' }).click();
  }
  await page.getByRole('combobox', { name: 'Theme', exact: true }).selectOption('light');
  await page.getByLabel('Language').selectOption('tr');
  await expect(page.getByRole('heading', { name: 'Arka Plan Temaları' })).toBeVisible();
  await page.getByLabel('Dil').selectOption('de');
  await expect(page.getByRole('heading', { name: 'Hintergrunddesigns' })).toBeVisible();
  await page.getByLabel('Sprache').selectOption('es');
  await expect(page.getByRole('heading', { name: 'Temas de fondo' })).toBeVisible();
  await page.reload();
  await expect(page.locator('.app')).toHaveAttribute('data-background', 'violet-flow');
  await expect(page.locator('.app')).toHaveClass(/light/);
  await page.getByRole('button', { name: 'Ajustes' }).click();
  await page.getByRole('button', { name: 'Restaurar predeterminado' }).click();
  await expect(page.locator('.app')).toHaveAttribute('data-background', 'default');
});

test('failed image leaves the current background in place', async ({ page }) => {
  await page.route('**/src/assets/violet-flow.png*', (route) =>
    route.request().resourceType() === 'image' ? route.abort() : route.continue(),
  );
  await page.goto('/visual.html');
  await page.getByRole('button', { name: 'Settings' }).click();
  await page.getByText('Violet Flow', { exact: true }).click();
  await expect(page.getByRole('status')).toContainText('could not be loaded');
  await expect(page.locator('.app')).toHaveAttribute('data-background', 'default');
});

test('background selection is keyboard accessible with reduced motion', async ({ page }) => {
  await page.emulateMedia({ reducedMotion: 'reduce' });
  await page.goto('/visual.html');
  await page.getByRole('button', { name: 'Settings' }).click();
  await page.getByRole('radio', { name: 'Default' }).focus();
  await page.keyboard.press('ArrowRight');
  await expect(page.getByRole('radio', { name: 'Aurora' })).toBeChecked();
  await expect(page.locator('.app')).toHaveAttribute('data-background', 'aurora');
  expect(await page.locator('.wallpaper').count()).toBeLessThanOrEqual(2);
});

test('backgrounds use local assets and reject invalid saved IDs', async ({ page }) => {
  const externalRequests = [];
  await page.route('**/*', (route) => {
    const url = new URL(route.request().url());
    if (url.hostname !== '127.0.0.1' && url.protocol !== 'data:') {
      externalRequests.push(url.href);
      return route.abort();
    }
    return route.continue();
  });
  await page.goto('/visual.html');
  await page.evaluate(() => localStorage.setItem('backgroundTheme', 'invalid'));
  await page.reload();
  await expect(page.locator('.app')).toHaveAttribute('data-background', 'default');
  await page.getByRole('button', { name: 'Settings' }).click();
  await page.getByText('Aurora', { exact: true }).click();
  await expect(page.locator('.app')).toHaveAttribute('data-background', 'aurora');
  expect(externalRequests).toEqual([]);
});
