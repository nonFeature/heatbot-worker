import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import worker from '../src/index.mjs';

const BASE = 'https://bridge.example.workers.dev';
const OWNER = 'a'.repeat(64);
const FLOW = 'b'.repeat(43);
const STATE_SECRET = 'callback-test-shared-secret';

function signedState(provider) {
  const expiresSeconds = String(Math.floor(Date.now() / 1000) + 600);
  const payload = `${OWNER}.${FLOW}.${expiresSeconds}`;
  const signature = createHmac('sha256', STATE_SECRET)
    .update(`heatbot-oauth-state:v1:${provider}:${payload}`)
    .digest('base64url');
  return `${payload}.${signature}`;
}
const PROVIDERS = { github: 'GitHub', wakatime: 'WakaTime' };
const STATES = {
  complete: { title: /подключ/iu, status: 200 },
  denied: { title: /отмен/iu, status: 200 },
  expired: { title: /устарел/iu, status: 400 },
  unavailable: { title: /недоступ/iu, status: 503 },
  handled: { title: /обработ/iu, status: 409 },
  error: { title: /не удалось/iu, status: 200 },
};
const SUCCESS_TITLE = /успешно\s+подключ|подключ[её]н(?:[аоы])?(?![а-яё])|подключение\s+(?:завершено|выполнено)|authorization\s+complete|you.re\s+all\s+set/iu;

function documentMarkup(html) {
  // Bundled component source is not rendered copy or HTML attributes.
  return html.replace(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi, '')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style\s*>/gi, '');
}

function textContent(html) {
  return html.replace(/<[^>]*>/g, ' ')
    .replace(/&#x([\da-f]+);/gi, (_, value) => String.fromCodePoint(parseInt(value, 16)))
    .replace(/&#(\d+);/g, (_, value) => String.fromCodePoint(Number(value)))
    .replace(/&(?:nbsp|amp|lt|gt|quot|apos);/g, (entity) => ({
      '&nbsp;': ' ', '&amp;': '&', '&lt;': '<', '&gt;': '>', '&quot;': '"', '&apos;': "'",
    })[entity])
    .replace(/\s+/g, ' ').trim();
}

function renderedTitles(html) {
  const markup = documentMarkup(html);
  const title = markup.match(/<title\b[^>]*>([\s\S]*?)<\/title\s*>/i);
  const h1 = markup.match(/<h1\b[^>]*>([\s\S]*?)<\/h1\s*>/i);
  assert.ok(title, 'the document needs a title');
  assert.ok(h1, 'the callback needs a visible primary heading');
  return [textContent(title[1]), textContent(h1[1])];
}

function assertState(html, state, provider) {
  const markup = documentMarkup(html);
  assert.match(markup, /<html\b[^>]*\blang\s*=\s*["']ru(?:-[a-z]+)?["']/i);
  assert.match(markup, new RegExp(`<(?:main|section|body)\\b[^>]*\\bdata-state\\s*=\\s*(["'])${state}\\1`, 'i'));
  const titles = renderedTitles(html);
  assert.ok(titles.some((title) => STATES[state].title.test(title)),
    `${state}: the title or h1 must describe this state, got ${JSON.stringify(titles)}`);
  if (state === 'complete' && PROVIDERS[provider]) {
    assert.ok(titles.some((title) => STATES.complete.title.test(title) && title.includes(PROVIDERS[provider])),
      'the completion title must identify the allowlisted provider');
  }
  if (state !== 'complete') {
    for (const title of titles) assert.doesNotMatch(title, SUCCESS_TITLE, 'an error must not have a success heading');
  }
}

function cspDirectives(response) {
  const csp = response.headers.get('content-security-policy');
  assert.ok(csp, 'a callback must send a CSP');
  return new Map(csp.split(';').map((part) => part.trim().split(/\s+/)).filter(([name]) => name)
    .map(([name, ...sources]) => [name.toLowerCase(), sources]));
}

function assertHeaders(response) {
  assert.match(response.headers.get('content-type') ?? '', /^text\/html\s*;\s*charset=utf-8$/i);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.equal(response.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
  const directives = cspDirectives(response);
  for (const name of ['default-src', 'frame-ancestors', 'base-uri', 'form-action']) {
    assert.deepEqual(directives.get(name), ["'none'"], `${name} must deny everything`);
  }
  const fonts = directives.get('font-src') ?? directives.get('default-src');
  assert.ok(fonts.every((source) => source === "'none'" || source === 'data:'), 'fonts must not require external requests');
}

function attribute(attributes, name) {
  const match = attributes.match(new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i'));
  return match ? (match[1] ?? match[2] ?? match[3]) : undefined;
}

function assertSelfContained(response, html) {
  const directives = cspDirectives(response);
  const scriptSources = directives.get('script-src') ?? directives.get('default-src');
  const elementSources = directives.get('script-src-elem') ?? scriptSources;
  for (const sources of [scriptSources, elementSources]) {
    assert.ok(sources.every((source) => source === "'none'" || /^'sha256-[A-Za-z0-9+/]{43}='$/.test(source)),
      'only hash-authorized bundled scripts are allowed, never unsafe-inline/eval or remote sources');
  }
  const attributeSources = directives.get('script-src-attr');
  if (attributeSources) assert.deepEqual(attributeSources, ["'none'"]);
  for (const [, attributes, source] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)) {
    assert.equal(attribute(attributes, 'src'), undefined, 'scripts must be bundled into the response');
    const hash = `'sha256-${createHash('sha256').update(source).digest('base64')}'`;
    assert.ok(elementSources.includes(hash), 'the CSP must authorize the exact inline bundle bytes');
  }
  const markup = documentMarkup(html);
  assert.doesNotMatch(markup, /<[a-z][^>]*\son[\w:-]+\s*=/i, 'inline event handlers are not allowed');
  for (const [, attributes] of markup.matchAll(/<link\b([^>]*)>/gi)) {
    const rel = attribute(attributes, 'rel') ?? '';
    if (/\b(?:stylesheet|modulepreload)\b/i.test(rel) || attribute(attributes, 'as') === 'font') {
      assert.match(attribute(attributes, 'href') ?? '', /^data:/i, 'CSS, scripts and fonts cannot use a CDN or external file');
    }
  }
  const styles = [...html.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi)].map((match) => match[1]);
  styles.push(...[...markup.matchAll(/\bstyle\s*=\s*(["'])([\s\S]*?)\1/gi)].map((match) => match[2]));
  for (const css of styles) {
    assert.doesNotMatch(css, /@import\b/i, 'CSS must not import external styles or fonts');
    for (const [, doubleQuoted, singleQuoted, bare] of css.matchAll(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)]*))\s*\)/gi)) {
      assert.match((doubleQuoted ?? singleQuoted ?? bare).trim(), /^(?:data:|#)/i, 'CSS assets must be embedded');
    }
  }
}

function assertBrandAndRecovery(html) {
  const markup = documentMarkup(html);
  assert.match(markup, /nonFeature/i);
  assert.match(markup, /<(?:svg|img)\b/i, 'the branded page must retain its logo graphic');
  for (const color of ['#eec643', '#18191b']) {
    assert.ok(html.toLowerCase().includes(color), `missing brand color ${color}`);
  }
  const body = markup.match(/<body\b[^>]*>([\s\S]*?)<\/body\s*>/i)?.[1] ?? markup;
  const copy = textContent(body);
  assert.match(copy, /(?:верн|возврат|перейд)[^.!?]*?(?:Telegram|Телеграм)/iu, 'recovery must explicitly direct the user back to Telegram');
  assert.doesNotMatch(copy, /@[a-z][a-z0-9_]{3,}/i, 'do not invent a Telegram bot username');
  assert.doesNotMatch(markup, /(?:t\.me|telegram\.me)\/[a-z][a-z0-9_]{3,}/i, 'do not invent a bot deep link');
}

function assertPrivate(html, values) {
  for (const value of values) {
    assert.equal(html.includes(value), false, `callback page reflected private marker ${value}`);
    assert.equal(html.includes(encodeURIComponent(value)), false, 'URL encoding must not disguise reflected callback parameters');
  }
}

async function renderPage(state, provider, status) {
  // Import lazily so routing regressions still execute before the new module exists.
  const { callbackPage } = await import('../src/callback-page.mjs');
  assert.equal(typeof callbackPage, 'function');
  return callbackPage(state, provider, status);
}

for (const [provider, label] of Object.entries(PROVIDERS)) {
  for (const [state, { status }] of Object.entries(STATES)) {
    test(`callbackPage renders Russian ${state} for ${label} with a private, branded response`, async () => {
      const response = await renderPage(state, provider, status);
      assert.ok(response instanceof Response);
      assert.equal(response.status, status);
      const html = await response.text();
      assertState(html, state, provider);
      assertHeaders(response);
      assertSelfContained(response, html);
      assertBrandAndRecovery(html);
    });
  }
}

test('callback uses nonFeature dark tokens and an unboxed, responsive result layout', async () => {
  const html = await (await renderPage('complete', 'github')).text();
  const css = [...html.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi)].map((match) => match[1]).join('\n');
  assert.ok(css.includes('--site-bg: #18191b'));
  assert.ok(css.includes('--site-accent: #eec643'));
  assert.ok(css.includes('font-family: "Manrope"'));
  assert.ok(css.includes('font-family: "Feature Mono"'));
  assert.ok(!css.includes('--md-sys-color') && !css.includes('Google Sans') && !css.includes('.panel {'));
  assert.doesNotMatch(documentMarkup(html), /class=["']panel["']/);
});

test('callback uses embedded Manrope and the site’s Feature Mono instead of stock typography', async () => {
  const html = await (await renderPage('complete', 'github')).text();
  const css = [...html.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi)].map((match) => match[1]).join('\n');
  for (const family of ['Manrope', 'Feature Mono']) {
    assert.match(css, new RegExp(`@font-face\\s*\\{[^}]*font-family:\\s*["']${family}["'][^}]*src:\\s*url\\(data:font/`), `${family} must be embedded, not just named as a fallback`);
  }
  assert.match(css, /:root\s*\{[^}]*font-family:\s*["']Manrope["']/);
  assert.ok(css.includes('font-family: "Feature Mono"'));
  assert.doesNotMatch(css, /Google Sans|--md-ref-typeface|--md-sys-color/);
});

test('callback keeps only non-rendered Feature Mono attribution, not the full font license', async () => {
  const html = await (await renderPage('complete', 'github')).text();
  const attribution = 'Feature Mono developed by Anastasia Vrublevskaya at HSE ART AND DESIGN SCHOOL';
  const css = [...html.matchAll(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi)].map((match) => match[1]).join('\n');
  assert.ok([...css.matchAll(/\/\*[\s\S]*?\*\//g)].some(([comment]) => comment.includes(attribution)));
  assert.ok(!documentMarkup(html).includes(attribution), 'font credit must not add visible UI');
  assert.ok(!html.includes('This font is distributed under a Creative Commons license.'));
  assert.ok(!html.includes('Этот шрифт распространяется по лицензии Creative Commons.'));
  assert.ok(!html.includes('https://hsedesignlab.ru/hsefonts'));
});

test('callback icons come directly from Material Icons assets, with unchanged geometry and decorative semantics', async () => {
  const states = { complete: 'check_circle', denied: 'cancel', expired: 'schedule', unavailable: 'warning_amber', handled: 'info', error: 'error_outline' };
  const geometry = (svg) => svg.match(/<(?:path|circle|polyline|line|rect|ellipse)\b[^>]*\/?\s*>/g)?.map((node) => node.replace(/\s+/g, ' ').replace(/\s*\/>/g, '/>'));
  for (const [state, name] of Object.entries(states)) {
    const markup = documentMarkup(await (await renderPage(state, 'github')).text());
    for (const icon of [name, 'send']) {
      const actual = [...markup.matchAll(/<svg\b[^>]*>[\s\S]*?<\/svg>/g)].map(([svg]) => svg).find((svg) => attribute(svg.match(/^<svg([^>]*)>/)[1], 'data-icon') === icon);
      assert.ok(actual, `${state} must use the original Material Icons ${icon} SVG`);
      assert.match(actual, /class="material-icons-outlined"/);
      const official = await readFile(new URL(`../node_modules/@material-design-icons/svg/outlined/${icon}.svg`, import.meta.url), 'utf8');
      assert.deepEqual(geometry(actual), geometry(official), 'library paths must not be redrawn or approximated');
      assert.match(actual, /aria-hidden="true"/);
      if (icon === 'send') assert.doesNotMatch(actual, /\bslot=/);
    }
    assert.doesNotMatch(markup, /lucide/i);
  }
});

test('callbackPage defaults to HTTP 200 without needing a status argument', async () => {
  const response = await renderPage('complete', 'github');
  assert.equal(response.status, 200);
  assertState(await response.text(), 'complete', 'github');
});

for (const state of Object.keys(STATES).filter((value) => value !== 'complete')) {
  test(`HTTP 200 must not turn explicit ${state} into visual success`, async () => {
    const response = await renderPage(state, 'github', 200);
    assert.equal(response.status, 200);
    assertState(await response.text(), state, 'github');
  });
}

for (const provider of ['untrusted-provider-marker-4826', 'constructor', '__proto__', '<img src=x onerror="provider-marker-4826">', null, undefined]) {
  test(`unknown provider ${JSON.stringify(provider)} uses a generic account label`, async () => {
    const response = await renderPage('complete', provider);
    const html = await response.text();
    assertState(html, 'complete');
    assert.ok(renderedTitles(html).some((title) => /аккаунт|уч[её]тн[а-яё]*\s+запис/iu.test(title)),
      'unknown providers must be described as a generic account');
    assertPrivate(html, ['untrusted-provider-marker-4826', 'provider-marker-4826']);
    for (const title of renderedTitles(html)) assert.doesNotMatch(title, /GitHub|WakaTime/);
  });
}

function callbackRequest(provider, parameters = {}) {
  const url = new URL(`/oauth/${provider}/callback`, BASE);
  for (const [key, value] of Object.entries({ state: signedState(provider), code: 'private-code-marker-4826', ...parameters })) {
    if (value !== null && value !== undefined) url.searchParams.set(key, value);
  }
  return new Request(url);
}

function sessionFixture(t, body = { status: 'complete' }, status = 200) {
  const calls = [];
  const network = t.mock.method(globalThis, 'fetch', async () => {
    throw new Error('Callback UI tests must never call a real OAuth provider');
  });
  const env = {
    BOT_SHARED_SECRET: STATE_SECRET,
    OAUTH_STARTS_PER_DAY: '6',
    AUTH_SESSIONS: {
      idFromName(name) {
        assert.equal(name, OWNER);
        return name;
      },
      get(id) {
        assert.equal(id, OWNER);
        return {
          async fetch(request) {
            calls.push({ url: new URL(request.url), method: request.method, body: await request.json() });
            return Response.json(body, { status });
          },
        };
      },
    },
  };
  return { env, calls, network };
}

const ROUTE_CASES = [
  { name: 'successful durable result', body: { status: 'complete' }, upstream: 200, state: 'complete', http: 200 },
  { name: 'denied durable result despite HTTP 200', body: { status: 'error', error: 'denied' }, upstream: 200, state: 'denied', http: 200 },
  { name: 'expired durable result despite HTTP 200', body: { status: 'error', error: 'expired' }, upstream: 200, state: 'expired' },
  { name: 'invalid durable state', body: { status: 'invalid_state' }, upstream: 400, state: 'expired' },
  { name: 'expired durable response', body: { status: 'error', error: 'expired' }, upstream: 410, state: 'expired' },
  { name: 'already handled callback', body: { status: 'already_handled' }, upstream: 409, state: 'handled', http: 409 },
  { name: 'provider error despite HTTP 200', body: { status: 'error', error: 'provider' }, upstream: 200, state: 'error', http: 200 },
  { name: 'invalid provider response', body: { status: 'error', error: 'invalid_response' }, upstream: 200, state: 'error' },
  { name: 'unknown error', body: { status: 'error', error: 'private-durable-error-marker-4826' }, upstream: 200, state: 'error' },
  { name: 'unexpected pending result', body: { status: 'pending' }, upstream: 200, state: 'error' },
  { name: 'empty durable result', body: {}, upstream: 200, state: 'error' },
  { name: 'service unavailable', body: { status: 'error', error: 'provider' }, upstream: 503, state: 'unavailable', http: 503 },
  { name: 'HTTP 500 overrides misleading completion payload', body: { status: 'complete' }, upstream: 500, state: 'unavailable', http: 503 },
  { name: 'HTTP 502 overrides misleading denial payload', body: { status: 'error', error: 'denied' }, upstream: 502, state: 'unavailable', http: 503 },
];

for (const [provider, label] of Object.entries(PROVIDERS)) {
  test(`${label} malformed callback state renders expired without querying a session`, async (t) => {
    const { env, calls, network } = sessionFixture(t);
    const response = await worker.fetch(callbackRequest(provider, {
      state: '<script>private-state-marker-4826</script>',
      code: '<img src=x onerror="private-code-marker-4826">',
      error: 'private-oauth-error-marker-4826',
    }), env);
    assert.equal(response.status, 400);
    const html = await response.text();
    assertState(html, 'expired', provider);
    assertPrivate(html, ['private-state-marker-4826', 'private-code-marker-4826', 'private-oauth-error-marker-4826']);
    assert.equal(calls.length, 0);
    assert.equal(network.mock.callCount(), 0);
  });

  test(`${label} missing session binding renders unavailable with HTTP 503`, async (t) => {
    const { network } = sessionFixture(t);
    const state = signedState(provider);
    const response = await worker.fetch(callbackRequest(provider, { state }), { BOT_SHARED_SECRET: STATE_SECRET });
    assert.equal(response.status, 503);
    const html = await response.text();
    assertState(html, 'unavailable', provider);
    assertHeaders(response);
    assertBrandAndRecovery(html);
    assertPrivate(html, [state, OWNER, FLOW, 'private-code-marker-4826']);
    assert.equal(network.mock.callCount(), 0);
  });

  test(`${label} rejected session request renders private unavailable UI with HTTP 503`, async (t) => {
    const { env, network } = sessionFixture(t);
    const state = signedState(provider);
    const session = t.mock.fn(async () => {
      throw new Error('private-durable-exception-marker-4826');
    });
    t.mock.method(env.AUTH_SESSIONS, 'get', () => ({ fetch: session }));
    const response = await worker.fetch(callbackRequest(provider, { state }), env);
    assert.equal(response.status, 503);
    const html = await response.text();
    assertState(html, 'unavailable', provider);
    assertHeaders(response);
    assertSelfContained(response, html);
    assertBrandAndRecovery(html);
    assertPrivate(html, [state, OWNER, FLOW, 'private-code-marker-4826', 'private-durable-exception-marker-4826']);
    assert.equal(session.mock.callCount(), 1, 'never retry a potentially claimed callback');
    assert.equal(network.mock.callCount(), 0);
  });

  for (const scenario of ROUTE_CASES) {
    test(`${label} routing: ${scenario.name} renders ${scenario.state}`, async (t) => {
      const { env, calls, network } = sessionFixture(t, scenario.body, scenario.upstream);
      const state = signedState(provider);
      const code = '<svg onload="private-code-marker-4826">';
      const oauthError = '<script>private-oauth-error-marker-4826</script>';
      const response = await worker.fetch(callbackRequest(provider, {
        state,
        code,
        error: oauthError,
        error_description: 'private-description-marker-4826',
        access_token: 'private-access-token-marker-4826',
      }), env);
      if (scenario.http !== undefined) assert.equal(response.status, scenario.http);
      const html = await response.text();
      assertState(html, scenario.state, provider);
      assertHeaders(response);
      assertBrandAndRecovery(html);
      assertPrivate(html, [state, OWNER, FLOW, 'private-code-marker-4826', 'private-oauth-error-marker-4826',
        'private-description-marker-4826', 'private-access-token-marker-4826', 'private-durable-error-marker-4826']);
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url.pathname, '/callback');
      assert.equal(calls[0].method, 'POST');
      assert.deepEqual(calls[0].body, { owner_key: OWNER, provider, state, code, oauth_error: oauthError });
      assert.equal(network.mock.callCount(), 0);
    });
  }
}
