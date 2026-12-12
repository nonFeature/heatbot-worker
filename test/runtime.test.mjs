import test from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { readFileSync } from 'node:fs';
import { Miniflare, Response as RuntimeResponse, convertV4MiniflareOptions } from 'miniflare';

const BASE = 'https://bridge.example.workers.dev';
const OWNER = 'e'.repeat(64);
const WAKA_ID = '01234567-89ab-cdef-0123-456789abcdef';
const SECRET = 'runtime-test-only-secret';
const WRANGLER = JSON.parse(readFileSync(new URL('../wrangler.json', import.meta.url), 'utf8'));

function createRuntime(outboundService) {
  return new Miniflare(convertV4MiniflareOptions({
    name: 'oauth-runtime-test',
    modules: ['./fixtures/runtime-worker.mjs', '../src/index.mjs', '../src/callback-page.mjs', '../src/generated/callback-assets.mjs'].map((path) => ({
      type: 'ESModule',
      path: fileURLToPath(new URL(path, import.meta.url)),
      contents: readFileSync(new URL(path, import.meta.url), 'utf8'),
    })),
    modulesRoot: fileURLToPath(new URL('../', import.meta.url)),
    compatibilityDate: WRANGLER.compatibility_date,
    compatibilityFlags: WRANGLER.compatibility_flags,
    durableObjects: { AUTH_SESSIONS: { className: 'AuthSession', useSQLite: true } },
    bindings: {
      BOT_SHARED_SECRET: SECRET,
      OAUTH_STARTS_PER_DAY: '6',
      GITHUB_CLIENT_ID: 'runtime-github-id',
      GITHUB_CLIENT_SECRET: 'runtime-github-secret',
      GITHUB_CALLBACK_URL: BASE + '/oauth/github/callback',
      WAKATIME_CLIENT_ID: 'runtime-waka-id',
      WAKATIME_CLIENT_SECRET: 'runtime-waka-secret',
      WAKATIME_CALLBACK_URL: BASE + '/oauth/wakatime/callback',
    },
    outboundService,
  }));
}

function api(mf, operation, body = {}) {
  return mf.dispatchFetch(BASE + '/api/auth/' + operation, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + SECRET, 'content-type': 'application/json' },
    body: JSON.stringify({ owner_key: OWNER, ...body }),
  });
}

function callback(mf, provider, state, query = 'code=one-time-code') {
  return mf.dispatchFetch(BASE + '/oauth/' + provider + '/callback?state=' + encodeURIComponent(state) + '&' + query);
}

test('real workerd SQLite Durable Object completes both providers and cleans up', { timeout: 60_000 }, async () => {
  const calls = [];
  const mf = createRuntime(async (request) => {
    const url = new URL(request.url);
    calls.push(url.href);
    if (url.pathname.endsWith('/access_token') || url.pathname === '/oauth/token') {
      return RuntimeResponse.json({ access_token: 'runtime-transient-token' });
    }
    if (url.pathname === '/user') return RuntimeResponse.json({ login: 'octocat' });
    if (url.pathname === '/api/v1/users/current') return RuntimeResponse.json({ data: { id: WAKA_ID } });
    if (url.pathname.endsWith('/token') || url.pathname === '/oauth/revoke') return new RuntimeResponse(null, { status: 204 });
    throw new Error('Unexpected external URL: ' + url.href);
  });
  try {
    const starts = await Promise.all(Array.from({ length: 5 }, () => api(mf, 'start', { provider: 'github' })));
    assert.ok(starts.every((response) => response.status === 200));
    const bodies = await Promise.all(starts.map((response) => response.json()));
    assert.equal(new Set(bodies.map((body) => body.authorization_url)).size, 1);
    const state = new URL(bodies[0].authorization_url).searchParams.get('state');
    assert.deepEqual(await (await api(mf, 'result')).json(), { status: 'pending' });
    const response = await callback(mf, 'github', state);
    assert.equal(response.status, 200, await response.text());
    const result = await (await api(mf, 'result')).json();
    assert.deepEqual(result, { status: 'complete', provider: 'github', identity: 'octocat', flow_id: state.split('.')[1] });
    const ns = await mf.getDurableObjectNamespace('AUTH_SESSIONS');
    const stub = ns.get(ns.idFromName(OWNER));
    const stored = await (await stub.fetch('https://test/test/session')).json();
    assert.equal(stored.verifier, undefined);
    assert.equal(JSON.stringify(stored).includes('runtime-transient-token'), false);
    await api(mf, 'ack', { flow_id: result.flow_id });
    assert.deepEqual(await (await api(mf, 'result')).json(), { status: 'idle' });

    const waka = await (await api(mf, 'start', { provider: 'wakatime' })).json();
    const wakaState = new URL(waka.authorization_url).searchParams.get('state');
    assert.equal(new URL(waka.authorization_url).searchParams.get('scope'), 'email');
    assert.equal((await callback(mf, 'wakatime', wakaState)).status, 200);
    const wakaResult = await (await api(mf, 'result')).json();
    assert.deepEqual(wakaResult, { status: 'complete', provider: 'wakatime', identity: WAKA_ID, flow_id: wakaState.split('.')[1] });
    assert.equal(calls.length, 6);
    await api(mf, 'ack', { flow_id: wakaResult.flow_id });

    await api(mf, 'start', { provider: 'github' });
    await stub.fetch('https://test/test/expire');
    assert.equal((await (await api(mf, 'result')).json()).error, 'expired');
    await stub.fetch('https://test/test/cleanup');
    assert.deepEqual(await (await api(mf, 'result')).json(), { status: 'idle' });
    assert.equal(await (await stub.fetch('https://test/test/session')).json(), null);
  } finally {
    await mf.dispose();
  }
});
