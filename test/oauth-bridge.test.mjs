import test from 'node:test';
import assert from 'node:assert/strict';
import worker, { AuthSession } from '../src/index.mjs';

const OWNER_KEY = 'a'.repeat(64);
const ENV = {
  BOT_SHARED_SECRET: 'bot-secret-for-tests',
  OAUTH_STARTS_PER_DAY: '6',
  GITHUB_CLIENT_ID: 'github-client-id',
  GITHUB_CLIENT_SECRET: 'github-client-secret',
  GITHUB_CALLBACK_URL: 'https://bridge.example.workers.dev/oauth/github/callback',
  WAKATIME_CLIENT_ID: 'wakatime-client-id',
  WAKATIME_CLIENT_SECRET: 'wakatime-client-secret',
  WAKATIME_CALLBACK_URL: 'https://bridge.example.workers.dev/oauth/wakatime/callback',
};

class MemoryStorage {
  values = new Map();
  async get(key) { return this.values.get(key); }
  async put(key, value, options) {
    this.values.set(key, structuredClone(value));
    this.lastPutOptions = options;
  }
  async setAlarm(timestamp) { this.alarmAt = timestamp; }
  async deleteAlarm() { this.alarmAt = undefined; }
  async delete(key) { return this.values.delete(key); }
}

class MemoryNamespace {
  instances = new Map();
  constructor(env) { this.env = env; }
  idFromName(name) { return { name }; }
  get(id) {
    if (!this.instances.has(id.name)) {
      const storage = new MemoryStorage();
      let gate = Promise.resolve();
      const blockConcurrencyWhile = (fn) => {
        const next = gate.then(fn);
        gate = next.catch(() => {});
        return next;
      };
      const object = new AuthSession({ storage, id, blockConcurrencyWhile }, this.env);
      this.instances.set(id.name, { storage, object });
    }
    const { object } = this.instances.get(id.name);
    return { fetch: (request) => object.fetch(request) };
  }
}

function fixture() {
  const env = { ...ENV };
  const AUTH_SESSIONS = new MemoryNamespace(env);
  env.AUTH_SESSIONS = AUTH_SESSIONS;
  return { env, AUTH_SESSIONS };
}

function apiRequest(path, body, secret = ENV.BOT_SHARED_SECRET) {
  return new Request(`https://bridge.example.workers.dev${path}`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${secret}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify(body),
  });
}

async function responseJson(response) {
  return { status: response.status, body: await response.json() };
}

test('GitHub start returns an owner-bound authorization URL with PKCE S256', async () => {
  const { env, AUTH_SESSIONS } = fixture();
  const response = await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'github' }),
    env,
  );
  const { status, body } = await responseJson(response);

  assert.equal(status, 200);
  assert.equal(body.status, 'started');
  const authorizationUrl = new URL(body.authorization_url);
  assert.equal(authorizationUrl.origin, 'https://github.com');
  assert.equal(authorizationUrl.pathname, '/login/oauth/authorize');
  assert.equal(authorizationUrl.searchParams.get('client_id'), ENV.GITHUB_CLIENT_ID);
  assert.equal(authorizationUrl.searchParams.get('redirect_uri'), ENV.GITHUB_CALLBACK_URL);
  assert.equal(authorizationUrl.searchParams.get('scope'), 'read:user');
  assert.equal(authorizationUrl.searchParams.get('code_challenge_method'), 'S256');
  assert.match(authorizationUrl.searchParams.get('code_challenge'), /^[A-Za-z0-9_-]{43}$/);

  const state = authorizationUrl.searchParams.get('state');
  const [stateOwner, nonce] = state.split('.');
  assert.equal(stateOwner, OWNER_KEY);
  assert.match(nonce, /^[A-Za-z0-9_-]{43}$/);
  const session = AUTH_SESSIONS.instances.get(OWNER_KEY).storage.values.get('session');
  assert.equal(session.state, state);
  assert.equal(session.status, 'pending');
  assert.equal(session.provider, 'github');
  assert.equal(AUTH_SESSIONS.instances.get(OWNER_KEY).storage.lastPutOptions?.expirationTtl, undefined);
  assert.equal(AUTH_SESSIONS.instances.get(OWNER_KEY).storage.alarmAt, session.expiresAt);
  assert.equal(session.authorizationUrl, body.authorization_url);
  assert.equal(session.verifier.length, 43);
});

test('repeated provider start is idempotent and a different provider is busy', async () => {
  const { env } = fixture();
  const first = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'github' }), env,
  ));
  const repeated = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'github' }), env,
  ));
  const conflicting = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'wakatime' }), env,
  ));

  assert.equal(first.status, 200);
  assert.equal(repeated.status, 200);
  assert.deepEqual(repeated.body, first.body);
  assert.equal(conflicting.status, 409);
  assert.deepEqual(conflicting.body, { status: 'error', error: 'busy' });
});

test('GitHub callback exchanges code, stores identity only, then ack clears the result', async () => {
  const { env, AUTH_SESSIONS } = fixture();
  const start = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'github' }), env,
  ));
  const state = new URL(start.body.authorization_url).searchParams.get('state');
  const session = AUTH_SESSIONS.instances.get(OWNER_KEY).storage.values.get('session');
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(input);
    calls.push({ url: url.toString(), method: init.method ?? 'GET', headers: new Headers(init.headers), body: init.body });
    if (url.toString() === 'https://github.com/login/oauth/access_token') {
      const body = JSON.parse(init.body);
      assert.equal(body.client_secret, ENV.GITHUB_CLIENT_SECRET);
      assert.equal(body.redirect_uri, ENV.GITHUB_CALLBACK_URL);
      assert.equal(body.code_verifier, session.verifier);
      return Response.json({ access_token: 'github-access-token' });
    }
    if (url.toString() === 'https://api.github.com/user') {
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer github-access-token');
      return Response.json({ login: 'octocat' });
    }
    if (url.toString() === 'https://api.github.com/applications/github-client-id/token') {
      assert.equal(init.method, 'DELETE');
      assert.deepEqual(JSON.parse(init.body), { access_token: 'github-access-token' });
      return new Response(null, { status: 204 });
    }
    throw new Error(`Unexpected provider request: ${url}`);
  };

  try {
    const callback = await worker.fetch(new Request(
      `https://bridge.example.workers.dev/oauth/github/callback?code=one-time-code&state=${encodeURIComponent(state)}`,
    ), env);
    assert.equal(callback.status, 200);
    assert.match(await callback.text(), /connected|complete/i);
    const result = await responseJson(await worker.fetch(
      apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
    ));
    assert.deepEqual(result, {
      status: 200,
      body: { status: 'complete', provider: 'github', identity: 'octocat', flow_id: state.split('.')[1] },
    });
    const stored = JSON.stringify(AUTH_SESSIONS.instances.get(OWNER_KEY).storage.values.get('session'));
    assert.equal(stored.includes('github-access-token'), false);
    assert.equal(stored.includes(ENV.GITHUB_CLIENT_SECRET), false);
    assert.equal(calls.length, 3);

    const replay = await worker.fetch(new Request(
      `https://bridge.example.workers.dev/oauth/github/callback?code=one-time-code&state=${encodeURIComponent(state)}`,
    ), env);
    assert.equal(replay.status, 409);
    assert.equal(calls.length, 3);
    const afterReplay = await responseJson(await worker.fetch(
      apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
    ));
    assert.deepEqual(afterReplay, result);

    const ack = await responseJson(await worker.fetch(
      apiRequest('/api/auth/ack', { owner_key: OWNER_KEY, flow_id: state.split('.')[1] }), env,
    ));
    assert.deepEqual(ack, { status: 200, body: { status: 'acknowledged' } });
    const idle = await responseJson(await worker.fetch(
      apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
    ));
    assert.deepEqual(idle, { status: 200, body: { status: 'idle' } });
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('WakaTime callback uses its exact redirect URI, stores data.id, and attempts revocation', async () => {
  const { env, AUTH_SESSIONS } = fixture();
  const started = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'wakatime' }), env,
  ));
  const authorizationUrl = new URL(started.body.authorization_url);
  assert.equal(authorizationUrl.origin, 'https://wakatime.com');
  assert.equal(authorizationUrl.pathname, '/oauth/authorize');
  assert.equal(authorizationUrl.searchParams.get('redirect_uri'), ENV.WAKATIME_CALLBACK_URL);
  assert.equal(authorizationUrl.searchParams.get('scope'), 'email');
  assert.equal(authorizationUrl.searchParams.get('code_challenge'), null);
  const wakaSession = AUTH_SESSIONS.instances.get(OWNER_KEY).storage.values.get('session');
  assert.equal(wakaSession.verifier, undefined);
  const state = authorizationUrl.searchParams.get('state');
  const calls = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (input, init = {}) => {
    const url = new URL(input);
    calls.push(url.toString());
    if (url.toString() === 'https://wakatime.com/oauth/token') {
      const form = new URLSearchParams(init.body);
      assert.equal(form.get('client_id'), ENV.WAKATIME_CLIENT_ID);
      assert.equal(form.get('client_secret'), ENV.WAKATIME_CLIENT_SECRET);
      assert.equal(form.get('code'), 'waka-code');
      assert.equal(form.get('redirect_uri'), ENV.WAKATIME_CALLBACK_URL);
      assert.equal(form.get('grant_type'), 'authorization_code');
      return Response.json({ access_token: 'wakatime-access-token' });
    }
    if (url.toString() === 'https://wakatime.com/api/v1/users/current') {
      assert.equal(new Headers(init.headers).get('authorization'), 'Bearer wakatime-access-token');
      return Response.json({ data: { id: 'waka-user-id' } });
    }
    if (url.toString() === 'https://wakatime.com/oauth/revoke') {
      assert.deepEqual(JSON.parse(init.body), {
        client_id: ENV.WAKATIME_CLIENT_ID,
        client_secret: ENV.WAKATIME_CLIENT_SECRET,
        token: 'wakatime-access-token',
      });
      return Response.json({ success: true });
    }
    throw new Error(`Unexpected provider request: ${url}`);
  };

  try {
    const callback = await worker.fetch(new Request(
      `https://bridge.example.workers.dev/oauth/wakatime/callback?code=waka-code&state=${encodeURIComponent(state)}`,
    ), env);
    assert.equal(callback.status, 200);
    const result = await responseJson(await worker.fetch(
      apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
    ));
    assert.deepEqual(result.body, { status: 'complete', provider: 'wakatime', identity: 'waka-user-id', flow_id: state.split('.')[1] });
    assert.deepEqual(calls, [
      'https://wakatime.com/oauth/token',
      'https://wakatime.com/api/v1/users/current',
      'https://wakatime.com/oauth/revoke',
    ]);
    const stored = JSON.stringify(AUTH_SESSIONS.instances.get(OWNER_KEY).storage.values.get('session'));
    assert.equal(stored.includes('wakatime-access-token'), false);
    assert.equal(stored.includes(ENV.WAKATIME_CLIENT_SECRET), false);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('callback rejects a different state nonce without consuming the pending session', async () => {
  const { env } = fixture();
  const started = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'github' }), env,
  ));
  const state = new URL(started.body.authorization_url).searchParams.get('state');
  const alteredState = `${state.slice(0, -1)}${state.endsWith('A') ? 'B' : 'A'}`;
  const callback = await worker.fetch(new Request(
    `https://bridge.example.workers.dev/oauth/github/callback?error=access_denied&state=${encodeURIComponent(alteredState)}`,
  ), env);
  assert.equal(callback.status, 400);
  const result = await responseJson(await worker.fetch(
    apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
  ));
  assert.deepEqual(result.body, { status: 'pending' });
});

test('bot endpoints require the shared Bearer secret and validate owner/provider inputs', async () => {
  const { env } = fixture();
  const noAuth = await worker.fetch(new Request('https://bridge.example.workers.dev/api/auth/start', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ owner_key: OWNER_KEY, provider: 'github' }),
  }), env);
  assert.equal(noAuth.status, 401);

  const wrongAuth = await worker.fetch(
    apiRequest('/api/auth/result', { owner_key: OWNER_KEY }, 'wrong-secret'), env,
  );
  assert.equal(wrongAuth.status, 401);

  const badOwner = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: 'A'.repeat(64), provider: 'github' }), env,
  ));
  assert.equal(badOwner.status, 400);
  assert.deepEqual(badOwner.body, { status: 'error', error: 'invalid_request' });

  const badProvider = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'gitlab' }), env,
  ));
  assert.equal(badProvider.status, 400);
  assert.deepEqual(badProvider.body, { status: 'error', error: 'invalid_request' });
});

test('start fails closed when provider client configuration is missing', async () => {
  const { env } = fixture();
  env.GITHUB_CLIENT_SECRET = '';
  const response = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'github' }), env,
  ));
  assert.equal(response.status, 503);
  assert.deepEqual(response.body, { status: 'error', error: 'unavailable' });
});

test('provider denial becomes a durable denied result without reflecting provider details', async () => {
  const { env } = fixture();
  const started = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'github' }), env,
  ));
  const state = new URL(started.body.authorization_url).searchParams.get('state');
  const callback = await worker.fetch(new Request(
    `https://bridge.example.workers.dev/oauth/github/callback?error=access_denied&error_description=private-detail&state=${encodeURIComponent(state)}`,
  ), env);
  assert.equal(callback.status, 200);
  const html = await callback.text();
  assert.equal(html.includes('private-detail'), false);
  assert.match(html, /data-state="denied"/);
  assert.doesNotMatch(html.match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/)?.[1] ?? '', /GitHub подключён|WakaTime подключён|you’re all/i);

  const firstResult = await responseJson(await worker.fetch(
    apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
  ));
  assert.deepEqual(firstResult.body, { status: 'error', error: 'denied', provider: 'github', flow_id: state.split('.')[1] });
  const secondResult = await responseJson(await worker.fetch(
    apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
  ));
  assert.deepEqual(secondResult, firstResult);
  const conflicting = await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'wakatime' }), env,
  );
  assert.equal(conflicting.status, 409);
});

test('callback state is bound to exactly the configured callback route', async () => {
  const { env } = fixture();
  const started = await responseJson(await worker.fetch(
    apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'wakatime' }), env,
  ));
  const state = new URL(started.body.authorization_url).searchParams.get('state');
  const wrongRoute = await worker.fetch(new Request(
    `https://bridge.example.workers.dev/oauth/github/callback?error=access_denied&state=${encodeURIComponent(state)}`,
  ), env);
  assert.equal(wrongRoute.status, 400);
  const result = await responseJson(await worker.fetch(
    apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
  ));
  assert.deepEqual(result.body, { status: 'pending' });
});

test('Durable Object alarm converts an overdue transaction into an expired tombstone', async () => {
  const { env, AUTH_SESSIONS } = fixture();
  await worker.fetch(apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'github' }), env);
  const { storage, object } = AUTH_SESSIONS.instances.get(OWNER_KEY);
  const session = storage.values.get('session');
  session.status = 'complete';
  session.identity = 'octocat';
  session.expiresAt = Date.now() - 1;
  await storage.put('session', session);

  await object.alarm();
  const expired = storage.values.get('session');
  assert.equal(expired.status, 'error');
  assert.equal(expired.error, 'expired');
  assert.equal(expired.identity, undefined);
  assert.equal(storage.lastPutOptions?.expirationTtl, undefined);
  assert.equal(storage.alarmAt, session.expiresAt + 60_000);
});

test('expired session stays available as an expired result until ack', async () => {
  const { env, AUTH_SESSIONS } = fixture();
  await worker.fetch(apiRequest('/api/auth/start', { owner_key: OWNER_KEY, provider: 'github' }), env);
  const session = AUTH_SESSIONS.instances.get(OWNER_KEY).storage.values.get('session');
  session.expiresAt = Date.now() - 1;

  const expired = await responseJson(await worker.fetch(
    apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
  ));
  assert.deepEqual(expired, { status: 200, body: { status: 'error', error: 'expired', provider: 'github', flow_id: session.flowId } });
  const stillExpired = await responseJson(await worker.fetch(
    apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
  ));
  assert.deepEqual(stillExpired, expired);

  await worker.fetch(apiRequest('/api/auth/ack', { owner_key: OWNER_KEY, flow_id: session.flowId }), env);
  const idle = await responseJson(await worker.fetch(
    apiRequest('/api/auth/result', { owner_key: OWNER_KEY }), env,
  ));
  assert.deepEqual(idle, { status: 200, body: { status: 'idle' } });
});
