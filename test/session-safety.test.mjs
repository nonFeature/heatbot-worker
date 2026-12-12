import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { AuthSession } from '../src/index.mjs';

const OWNER = 'b'.repeat(64);
const BASE = 'https://bridge.example.workers.dev';
const CONFIG = {
  BOT_SHARED_SECRET: 'test-only-bot-secret',
  OAUTH_STARTS_PER_DAY: '6',
  GITHUB_CLIENT_ID: 'test-github-id',
  GITHUB_CLIENT_SECRET: 'test-github-secret',
  GITHUB_CALLBACK_URL: BASE + '/oauth/github/callback',
  WAKATIME_CLIENT_ID: 'test-waka-id',
  WAKATIME_CLIENT_SECRET: 'test-waka-secret',
  WAKATIME_CALLBACK_URL: BASE + '/oauth/wakatime/callback',
};

function fixture() {
  const values = new Map();
  const storage = {
    get: async (key) => structuredClone(values.get(key)),
    put: async (key, value, options) => {
      storage.options = options;
      values.set(key, structuredClone(value));
    },
    delete: async (key) => values.delete(key),
    setAlarm: async (at) => { storage.alarmAt = at; },
    deleteAlarm: async () => { storage.alarmAt = undefined; },
  };
  let gate = Promise.resolve();
  const ctx = {
    storage,
    blockConcurrencyWhile: (fn) => {
      const next = gate.then(fn);
      gate = next.catch(() => {});
      return next;
    },
  };
  const env = { ...CONFIG };
  const object = new AuthSession(ctx, env);
  env.AUTH_SESSIONS = {
    idFromName: (name) => name,
    get: () => ({ fetch: (request) => object.fetch(request) }),
  };
  const api = (operation, body = {}) => worker.fetch(new Request(BASE + '/api/auth/' + operation, {
    method: 'POST',
    headers: { authorization: 'Bearer ' + env.BOT_SHARED_SECRET, 'content-type': 'application/json' },
    body: JSON.stringify({ owner_key: OWNER, ...body }),
  }), env);
  const start = async (provider = 'github') => {
    const response = await api('start', { provider });
    assert.equal(response.status, 200);
    const body = await response.json();
    return new URL(body.authorization_url).searchParams.get('state');
  };
  const callback = (state, query = 'error=access_denied', provider = 'github') =>
    worker.fetch(new Request(BASE + '/oauth/' + provider + '/callback?state=' + encodeURIComponent(state) + '&' + query), env);
  return { api, start, callback, storage, values, object, env };
}

test('alarm expires and then physically removes an abandoned session', async (t) => {
  let now = 1_800_000_000_000;
  t.mock.method(Date, 'now', () => now);
  const f = fixture();
  await f.start();
  const session = f.values.get('session');
  assert.equal(f.storage.options?.expirationTtl, undefined);
  now = session.expiresAt;
  await f.object.alarm();
  const expired = f.values.get('session');
  assert.equal(expired.error, 'expired');
  assert.equal(expired.state, undefined);
  assert.equal(expired.verifier, undefined);
  assert.equal(f.storage.alarmAt, now + 60_000);
  now += 60_000;
  await f.object.alarm();
  assert.equal(f.values.has('session'), false);
  // Expired sessions are gone, but their independent quota survives until 24h.
  assert.equal(f.storage.alarmAt, session.createdAt + 24 * 60 * 60_000);
  assert.deepEqual(f.values.get('oauth_start_budget').createdAt, [session.createdAt]);
  assert.equal((await f.api('result')).status, 200);
  assert.deepEqual(await (await f.api('result')).json(), { status: 'idle' });
  now = f.storage.alarmAt;
  await f.object.alarm();
  assert.equal(f.values.has('oauth_start_budget'), false);
  assert.equal(f.storage.alarmAt, undefined);
  await f.start();
});

test('simultaneous starts return one identical authorization URL', async () => {
  const f = fixture();
  const responses = await Promise.all(Array.from({ length: 8 }, () => f.api('start', { provider: 'github' })));
  const bodies = await Promise.all(responses.map((response) => response.json()));
  assert.ok(responses.every((response) => response.status === 200));
  assert.equal(new Set(bodies.map((body) => body.authorization_url)).size, 1);
  assert.equal(f.values.get('session').authorizationUrl, bodies[0].authorization_url);
});

test('callback is claimed once while provider exchange is in progress', async (t) => {
  const f = fixture();
  const state = await f.start();
  let entered;
  let release;
  const started = new Promise((resolve) => { entered = resolve; });
  const paused = new Promise((resolve) => { release = resolve; });
  let tokenCalls = 0;
  t.mock.method(globalThis, 'fetch', async (url) => {
    if (String(url).endsWith('/login/oauth/access_token')) {
      tokenCalls += 1;
      entered();
      if (tokenCalls === 1) await paused;
      return Response.json({ access_token: 'temporary-provider-token' });
    }
    if (String(url).endsWith('/user')) return Response.json({ login: 'octocat' });
    return new Response(null, { status: 204 });
  });
  const first = f.callback(state, 'code=one-time-code');
  await started;
  try {
    const replay = await f.callback(state, 'code=one-time-code');
    assert.equal(replay.status, 409);
    assert.equal(tokenCalls, 1);
    assert.deepEqual(await (await f.api('result')).json(), { status: 'pending' });
  } finally {
    release();
    await first;
  }
  const result = await (await f.api('result')).json();
  assert.equal(result.status, 'complete');
  assert.equal(result.flow_id, state.split('.')[1]);
  assert.equal(result.identity, 'octocat');
  assert.equal(f.values.get('session').verifier, undefined);
});

test('ack requires a flow id and cannot remove a pending or newer flow', async () => {
  const f = fixture();
  const state = await f.start();
  const flowId = state.split('.')[1];
  assert.equal((await f.api('ack')).status, 400);
  await f.api('ack', { flow_id: flowId });
  assert.deepEqual(await (await f.api('result')).json(), { status: 'pending' });
  await f.callback(state);
  const denied = await (await f.api('result')).json();
  assert.deepEqual(denied, { status: 'error', provider: 'github', error: 'denied', flow_id: flowId });
  await f.api('ack', { flow_id: 'x'.repeat(43) });
  assert.deepEqual(await (await f.api('result')).json(), denied);
  await f.api('ack', { flow_id: flowId });
  const nextState = await f.start();
  assert.notEqual(nextState, state);
  await f.api('ack', { flow_id: flowId });
  assert.deepEqual(await (await f.api('result')).json(), { status: 'pending' });
});

test('cancel invalidates in-flight callbacks without touching another provider or new flow', async (t) => {
  const f = fixture();
  const state = await f.start();
  let entered;
  let release;
  const started = new Promise((resolve) => { entered = resolve; });
  const paused = new Promise((resolve) => { release = resolve; });
  let revocations = 0;
  t.mock.method(globalThis, 'fetch', async (url) => {
    if (String(url).endsWith('/login/oauth/access_token')) {
      entered();
      await paused;
      return Response.json({ access_token: 'temporary-provider-token' });
    }
    if (String(url).endsWith('/user')) return Response.json({ login: 'octocat' });
    revocations += 1;
    return new Response(null, { status: 204 });
  });
  const callback = f.callback(state, 'code=one-time-code');
  await started;
  try {
    assert.equal((await f.api('cancel', { provider: 'wakatime' })).status, 200);
    assert.deepEqual(await (await f.api('result')).json(), { status: 'pending' });
    assert.deepEqual(await (await f.api('cancel', { provider: 'github' })).json(), { status: 'cancelled' });
    assert.deepEqual(await (await f.api('result')).json(), { status: 'idle' });
    const nextState = await f.start();
    assert.notEqual(nextState, state);
  } finally {
    release();
    const response = await callback;
    assert.equal(response.status, 409);
  }
  assert.equal(revocations, 1);
  assert.deepEqual(await (await f.api('result')).json(), { status: 'pending' });
});

test('invalid configured callback URLs fail closed before creating state', async () => {
  for (const callbackUrl of [
    'http://bridge.example.workers.dev/oauth/github/callback',
    'https://user:password@bridge.example.workers.dev/oauth/github/callback',
    'https://bridge.example.workers.dev/wrong',
    'https://bridge.example.workers.dev/oauth/github/callback?capture=1',
    'https://bridge.example.workers.dev/oauth/github/callback#fragment',
    ' https://bridge.example.workers.dev/oauth/github/callback',
  ]) {
    const f = fixture();
    f.env.GITHUB_CALLBACK_URL = callbackUrl;
    assert.equal((await f.api('start', { provider: 'github' })).status, 503, callbackUrl);
    assert.equal(f.values.has('session'), false);
  }
});

test('provider requests have timeouts and never follow redirects', async (t) => {
  const f = fixture();
  const state = await f.start();
  const requests = [];
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    requests.push({ url: String(url), init });
    if (String(url).endsWith('/login/oauth/access_token')) return Response.json({ access_token: 'temporary-token' });
    if (String(url).endsWith('/user')) return Response.json({ login: 'octocat' });
    return new Response(null, { status: 204 });
  });
  assert.equal((await f.callback(state, 'code=valid-code')).status, 200);
  assert.equal((await (await f.api('result')).json()).status, 'complete');
  assert.equal(requests.length, 3);
  for (const { init } of requests) {
    assert.equal(init.redirect, 'error');
    assert.ok(init.signal instanceof AbortSignal);
  }
});
