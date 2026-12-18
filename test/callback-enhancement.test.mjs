import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { callbackPage } from '../src/callback-page.mjs';

test('OAuth result uses the nonFeature palette, type roles, and borderless layout', async () => {
  const html = await (await callbackPage('complete', 'github')).text();
  assert.match(html, /--site-bg:\s*#18191b/i);
  assert.match(html, /--site-accent:\s*#eec643/i);
  assert.match(html, /font-family:\s*"Manrope"/);
  assert.match(html, /font-family:\s*"Feature Mono"/);
  assert.doesNotMatch(html, /Google Sans|--md-sys-color|class="panel"/);
  assert.match(html, /\.result\s*\{/);
  assert.match(html, /inline-size:\s*min\(100%, 81rem\)/);
});

test('OAuth result keeps the Telegram recovery link native and independent of JavaScript', async () => {
  const response = await callbackPage('complete', 'github');
  const html = await response.text();
  assert.match(html, /<a id="telegram-link" href="tg:\/\/"/);
  assert.doesNotMatch(html, /<script\b/i);
  assert.match(response.headers.get('content-security-policy'), /script-src 'none'/);
});

test('OAuth result layout has a narrow-screen mode and visible keyboard focus', async () => {
  const html = await (await callbackPage('complete', 'github')).text();
  assert.match(html, /@media \(max-width: 30em\)/);
  assert.match(html, /a#telegram-link:focus-visible/);
  assert.match(html, /prefers-reduced-motion: reduce/);
  assert.match(html, /forced-colors: active/);
});

test('success and error results all preserve their state, provider label, and recovery action', async () => {
  for (const state of ['complete', 'denied', 'expired', 'unavailable', 'handled', 'error']) {
    const html = await (await callbackPage(state, 'wakatime')).text();
    assert.match(html, new RegExp(`data-state="${state}"`));
    assert.match(html, /Heatmap \/ WakaTime/);
    assert.match(html, /Вернуться в Telegram/);
    assert.match(html, /<h1 id="callback-title">/);
  }
});

test('callback build embeds Manrope Cyrillic and removes obsolete Material button dependencies', async () => {
  const build = await readFile(new URL('../scripts/build-callback.mjs', import.meta.url), 'utf8');
  const packageJson = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
  assert.match(build, /manrope-cyrillic-wght-normal\.woff2/);
  assert.match(build, /@fontsource-variable\/manrope/);
  assert.ok(!Object.hasOwn(packageJson.devDependencies, '@material/web'));
  assert.ok(!Object.hasOwn(packageJson.devDependencies, '@fontsource-variable/google-sans'));
});
