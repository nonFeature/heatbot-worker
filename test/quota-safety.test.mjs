import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import worker, { AuthSession } from '../src/index.mjs';

const BASE = 'https://bridge.example.workers.dev';
const SECRET = 'oauth-signing-secret-for-tests';
const CONFIG = {
  BOT_SHARED_SECRET: SECRET,
  GITHUB_CLIENT_ID: 'github-client-id',
  GITHUB_CLIENT_SECRET: 'github-client-secret',
  GITHUB_CALLBACK_URL: BASE + '/oauth/github/callback',
  WAKATIME_CLIENT_ID: 'wakatime-client-id',
  WAKATIME_CLIENT_SECRET: 'wakatime-client-secret',
  WAKATIME_CALLBACK_URL: BASE + '/oauth/wakatime/callback',
  OAUTH_STARTS_PER_DAY: '6',
};
const DAY = 24 * 60 * 60 * 1000;

function nonce(byte = 7) {
  return Buffer.alloc(32, byte).toString('base64url');
}

function signState(owner, flowId, expiresSeconds, provider = 'github', secret = SECRET) {
  const payload = `${owner}.${flowId}.${expiresSeconds}`;
  const message = `heatbot-oauth-state:v1:${provider}:${payload}`;
  const signature = createHmac('sha256', secret).update(message).digest('base64url');
  return `${payload}.${signature}`;
}

function ownerFor(index) {
  return index.toString(16).padStart(64, '0');
}

class MemoryStorage {
  constructor(values = new Map()) {
    this.values = values;
    this.putKeys = [];
  }
  async get(key) {
    const value = this.values.get(key);
    return value === undefined ? undefined : structuredClone(value);
  }
  async put(key, value, options) {
    this.lastPutOptions = options;
    this.putKeys.push(key);
    this.values.set(key, structuredClone(value));
  }
  async setAlarm(timestamp) { this.alarmAt = timestamp; }
  async deleteAlarm() { this.alarmAt = undefined; }
  async delete(key) { return this.values.delete(key); }
}

class MemoryNamespace {
  constructor(env) {
    this.env = env;
    this.instances = new Map();
    this.durableValues = new Map();
    this.idLookups = 0;
    this.getCalls = 0;
  }
  idFromName(name) {
    this.idLookups += 1;
    return { name };
  }
  get(id) {
    this.getCalls += 1;
    if (!this.instances.has(id.name)) {
      let values = this.durableValues.get(id.name);
      if (!values) {
        values = new Map();
        this.durableValues.set(id.name, values);
      }
      const storage = new MemoryStorage(values);
      let gate = Promise.resolve();
      const blockConcurrencyWhile = (fn) => {
        const next = gate.then(fn);
        gate = next.catch(() => {});
        return next;
      };
      const ctx = { storage, blockConcurrencyWhile };
      const object = new AuthSession(ctx, this.env);
      this.instances.set(id.name, { storage, object });
    }
    const { object } = this.instances.get(id.name);
    return { fetch: (request) => object.fetch(request) };
  }
  recreate(name) {
    this.instances.delete(name);
  }
}

function fixture() {
  const env = { ...CONFIG };
  const AUTH_SESSIONS = new MemoryNamespace(env);
  env.AUTH_SESSIONS = AUTH_SESSIONS;
  return { env, AUTH_SESSIONS };
}

function apiRequest(operation, body, secret = SECRET) {
  return new Request(`${BASE}/api/auth/${operation}`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${secret}`,
      'content-type': 'application/json',
    },
    body: JSON.stringify(body),
  });
}

async function api(f, operation, body, secret = SECRET) {
  return worker.fetch(apiRequest(operation, body, secret), f.env);
}

async function start(f, owner, provider = 'github') {
  const response = await api(f, 'start', { owner_key: owner, provider });
  return { response, body: await response.json() };
}

function callback(f, state, provider = 'github', params = 'error=access_denied') {
  return worker.fetch(new Request(
    `${BASE}/oauth/${provider}/callback?${params}&state=${encodeURIComponent(state)}`,
  ), f.env);
}

test('different owners may authorize concurrently without sharing their active session', async () => {
  const f = fixture();
  const owners = ['a'.repeat(64), 'b'.repeat(64)];
  const results = await Promise.all(owners.map((owner) => start(f, owner)));
  assert.ok(results.every(({ response }) => response.status === 200));
  const states = results.map(({ body }) => new URL(body.authorization_url).searchParams.get('state'));
  assert.notEqual(states[0], states[1]);
  for (const [index, owner] of owners.entries()) {
    const storage = f.AUTH_SESSIONS.instances.get(owner).storage;
    assert.equal(storage.values.get('session').state, states[index]);
    assert.equal(storage.values.get('oauth_start_budget').createdAt.length, 1);
    assert.equal((await start(f, owner, 'wakatime')).response.status, 409);
  }
});

test('racing different providers for one owner creates only one active OAuth session', async () => {
  const f = fixture();
  const owner = 'c'.repeat(64);
  const results = await Promise.all(['github', 'wakatime'].map((provider) => start(f, owner, provider)));
  assert.deepEqual(results.map(({ response }) => response.status).sort(), [200, 409]);
  const winner = results.find(({ response }) => response.status === 200);
  const storage = f.AUTH_SESSIONS.instances.get(owner).storage;
  assert.equal(storage.values.get('session').authorizationUrl, winner.body.authorization_url);
  assert.equal(storage.values.get('oauth_start_budget').createdAt.length, 1);
});

test('start signs four-part state with the persisted session expiry', async (t) => {
  let now = 1_800_000_000_000;
  t.mock.method(Date, 'now', () => now);
  const f = fixture();
  const owner = 'a'.repeat(64);
  const { response, body } = await start(f, owner);

  assert.equal(response.status, 200);
  const authorizationUrl = new URL(body.authorization_url);
  const state = authorizationUrl.searchParams.get('state');
  const [stateOwner, flowId, expiresSeconds, signature, ...extra] = state.split('.');
  assert.deepEqual(extra, []);
  assert.equal(stateOwner, owner);
  assert.match(flowId, /^[A-Za-z0-9_-]{43}$/);
  assert.match(expiresSeconds, /^\d{10}$/);
  assert.match(signature, /^[A-Za-z0-9_-]{43}$/);
  const session = f.AUTH_SESSIONS.instances.get(owner).storage.values.get('session');
  assert.equal(Number(expiresSeconds) * 1000, session.expiresAt);
  assert.equal(session.state, state);
  assert.equal(session.flowId, flowId);
  assert.equal(session.expiresAt, now - (now % 1000) + 15 * 60_000);
  const expected = createHmac('sha256', SECRET)
    .update(`heatbot-oauth-state:v1:github:${owner}.${flowId}.${expiresSeconds}`)
    .digest('base64url');
  assert.equal(signature, expected);
});

test('100 forged but correctly shaped callbacks cause no namespace lookup or outbound fetch', async (t) => {
  let outboundFetches = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    outboundFetches += 1;
    throw new Error('unexpected outbound fetch');
  });
  const f = fixture();
  const expires = String(Math.floor((Date.now() + 5 * 60_000) / 1000));
  const responses = await Promise.all(Array.from({ length: 100 }, (_, index) => {
    const owner = ownerFor(index + 1);
    const forged = signState(owner, nonce(index + 1), expires, 'github', 'attacker-secret');
    return callback(f, forged);
  }));

  assert.ok(responses.every((response) => response.status === 400));
  assert.equal(f.AUTH_SESSIONS.idLookups, 0);
  assert.equal(f.AUTH_SESSIONS.getCalls, 0);
  assert.equal(outboundFetches, 0);
});

test('callback rejects provider substitution before namespace access and fails closed without binding', async () => {
  const owner = 'c'.repeat(64);
  const state = signState(owner, nonce(9), String(Math.floor((Date.now() + 5 * 60_000) / 1000)));
  const f = fixture();
  assert.equal((await callback(f, state, 'wakatime')).status, 400);
  assert.equal(f.AUTH_SESSIONS.idLookups, 0);

  const noBinding = fixture();
  delete noBinding.env.AUTH_SESSIONS;
  assert.equal((await callback(noBinding, state)).status, 503);
});

test('start fails closed when the shared signing secret is missing', async () => {
  const f = fixture();
  f.env.BOT_SHARED_SECRET = '';
  const response = await api(f, 'start', { owner_key: 'd'.repeat(64), provider: 'github' }, '');
  assert.equal(response.status, 503);
  assert.deepEqual(await response.json(), { status: 'error', error: 'unavailable' });
  assert.equal(f.AUTH_SESSIONS.idLookups, 0);
});

test('cancel and acknowledgement do not reset the shared rolling start quota', async (t) => {
  let now = 1_800_000_000_000;
  t.mock.method(Date, 'now', () => now);
  const f = fixture();
  f.env.OAUTH_STARTS_PER_DAY = '2';
  const owner = 'e'.repeat(64);
  const first = await start(f, owner, 'github');
  assert.equal(first.response.status, 200);
  assert.equal((await api(f, 'cancel', { owner_key: owner, provider: 'github' })).status, 200);

  const second = await start(f, owner, 'wakatime');
  assert.equal(second.response.status, 200);
  const state = new URL(second.body.authorization_url).searchParams.get('state');
  assert.equal((await callback(f, state, 'wakatime')).status, 200);
  const flowId = state.split('.')[1];
  assert.equal((await api(f, 'ack', { owner_key: owner, flow_id: flowId })).status, 200);

  const exhausted = await start(f, owner, 'github');
  assert.equal(exhausted.response.status, 429);
  assert.deepEqual(exhausted.body, { status: 'error', error: 'ratelimit' });
  const storage = f.AUTH_SESSIONS.instances.get(owner).storage;
  assert.deepEqual(storage.values.get('oauth_start_budget').createdAt, [now, now]);
  assert.equal(storage.values.has('session'), false);
  assert.equal(storage.alarmAt, now + DAY);
});

test('rolling quota survives object recreation, expires after 24 hours, and alarm removes its record', async (t) => {
  let now = 1_800_000_000_000;
  t.mock.method(Date, 'now', () => now);
  const f = fixture();
  f.env.OAUTH_STARTS_PER_DAY = '1';
  const owner = 'f'.repeat(64);
  const first = await start(f, owner);
  assert.equal(first.response.status, 200);
  assert.equal((await api(f, 'cancel', { owner_key: owner, provider: 'github' })).status, 200);

  f.AUTH_SESSIONS.recreate(owner);
  assert.equal((await start(f, owner, 'wakatime')).response.status, 429);
  now += DAY;
  const next = await start(f, owner, 'wakatime');
  assert.equal(next.response.status, 200);
  const storage = f.AUTH_SESSIONS.instances.get(owner).storage;
  assert.deepEqual(storage.values.get('oauth_start_budget').createdAt, [now]);
  assert.equal(storage.alarmAt, storage.values.get('session').expiresAt);

  await api(f, 'cancel', { owner_key: owner, provider: 'wakatime' });
  assert.equal(storage.alarmAt, now + DAY);
  now += DAY;
  await f.AUTH_SESSIONS.instances.get(owner).object.alarm();
  assert.equal(storage.values.has('oauth_start_budget'), false);
  assert.equal(storage.alarmAt, undefined);
});

test('concurrent idempotent starts reserve exactly one quota slot', async (t) => {
  let now = 1_800_000_000_000;
  t.mock.method(Date, 'now', () => now);
  const f = fixture();
  f.env.OAUTH_STARTS_PER_DAY = '1';
  const owner = '1'.repeat(64);
  const responses = await Promise.all(Array.from({ length: 12 }, () => start(f, owner)));
  assert.ok(responses.every(({ response }) => response.status === 200));
  assert.equal(new Set(responses.map(({ body }) => body.authorization_url)).size, 1);
  const budget = f.AUTH_SESSIONS.instances.get(owner).storage.values.get('oauth_start_budget');
  assert.deepEqual(budget.createdAt, [now]);
  assert.equal(f.AUTH_SESSIONS.instances.get(owner).storage.putKeys.filter((key) => key === 'oauth_start_budget').length, 1);
});

test('busy and provider-misconfigured starts do not spend quota', async () => {
  const f = fixture();
  f.env.OAUTH_STARTS_PER_DAY = '2';
  const owner = '7'.repeat(64);
  const first = await start(f, owner, 'github');
  assert.equal(first.response.status, 200);
  assert.equal((await start(f, owner, 'wakatime')).response.status, 409);
  assert.equal(f.AUTH_SESSIONS.instances.get(owner).storage.values.get('oauth_start_budget').createdAt.length, 1);

  const another = '8'.repeat(64);
  f.env.WAKATIME_CLIENT_SECRET = '';
  assert.equal((await start(f, another, 'wakatime')).response.status, 503);
  const storage = f.AUTH_SESSIONS.instances.get(another).storage;
  assert.equal(storage.values.has('oauth_start_budget'), false);
  assert.equal(storage.values.has('session'), false);
});

test('legacy unsigned callback forgery cannot allocate any owner object', async (t) => {
  let outboundFetches = 0;
  t.mock.method(globalThis, 'fetch', async () => {
    outboundFetches += 1;
    throw new Error('unexpected outbound fetch');
  });
  const f = fixture();
  const responses = await Promise.all(Array.from({ length: 100 }, (_, index) =>
    callback(f, `${ownerFor(index + 1)}.${nonce(index + 1)}`)));
  assert.equal(f.AUTH_SESSIONS.idLookups, 0);
  assert.equal(f.AUTH_SESSIONS.getCalls, 0);
  assert.equal(outboundFetches, 0);
  assert.ok(responses.every((response) => response.status === 400));
});

test('time bounds and noncanonical signatures fail before namespace access', async (t) => {
  let now = 1_800_000_000_250;
  t.mock.method(Date, 'now', () => now);
  const f = fixture();
  const owner = '3'.repeat(64);
  const flowId = nonce(11);
  const tooEarly = signState(owner, flowId, String(Math.floor(now / 1000)));
  const tooLate = signState(owner, flowId, String(Math.floor(now / 1000) + 901));
  for (const state of [tooEarly, tooLate, `${owner}.${flowId}.123.bad`, `${owner}.${flowId}`]) {
    const response = await callback(f, state);
    assert.equal(response.status, 400);
    assert.match(await response.text(), /data-state="expired"/);
  }

  const canonical = signState(owner, flowId, String(Math.floor(now / 1000) + 300));
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const finalIndex = alphabet.indexOf(canonical.at(-1));
  const noncanonical = canonical.slice(0, -1) + alphabet[finalIndex + 1];
  assert.deepEqual(Buffer.from(canonical.split('.')[3], 'base64url'), Buffer.from(noncanonical.split('.')[3], 'base64url'));
  assert.equal((await callback(f, noncanonical)).status, 400);
  assert.equal(f.AUTH_SESSIONS.idLookups, 0);
  assert.equal(f.AUTH_SESSIONS.getCalls, 0);
});

test('otherwise shaped callback with missing signing secret reports unavailable without lookup', async () => {
  const f = fixture();
  delete f.env.BOT_SHARED_SECRET;
  const state = signState('4'.repeat(64), nonce(12), String(Math.floor(Date.now() / 1000) + 300));
  const response = await callback(f, state);
  assert.equal(response.status, 503);
  assert.match(await response.text(), /data-state="unavailable"/);
  assert.equal(f.AUTH_SESSIONS.idLookups, 0);
  assert.equal((await callback(f, 'malformed')).status, 400);
});

test('pending callback requires the full persisted state, but a terminal replay stays handled', async () => {
  const f = fixture();
  const owner = '5'.repeat(64);
  const started = await start(f, owner);
  const state = new URL(started.body.authorization_url).searchParams.get('state');
  const [stateOwner, flowId, expiry] = state.split('.');
  const differentState = signState(stateOwner, flowId, String(Number(expiry) - 1));
  assert.equal((await callback(f, differentState)).status, 400);
  assert.equal(f.AUTH_SESSIONS.instances.get(owner).storage.values.get('session').status, 'pending');
  assert.equal((await callback(f, state)).status, 200);
  assert.equal((await callback(f, state)).status, 409);
});

test('100 valid-state replays never repeat a provider exchange', async (t) => {
  const f = fixture();
  const owner = '6'.repeat(64);
  const started = await start(f, owner);
  const state = new URL(started.body.authorization_url).searchParams.get('state');
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url) => {
    calls.push(String(url));
    if (String(url).endsWith('/login/oauth/access_token')) return Response.json({ access_token: 'temporary-token' });
    if (String(url).endsWith('/user')) return Response.json({ login: 'provider-identity' });
    return new Response(null, { status: 204 });
  });
  assert.equal((await callback(f, state, 'github', 'code=one-time-code')).status, 200);
  const lookups = f.AUTH_SESSIONS.idLookups;
  const replays = await Promise.all(Array.from({ length: 100 }, () => callback(f, state, 'github', 'code=one-time-code')));
  assert.ok(replays.every((response) => response.status === 409));
  assert.equal(calls.length, 3);
  // A signed replay still reaches its already-known owner object; it cannot create arbitrary owners.
  assert.equal(f.AUTH_SESSIONS.idLookups - lookups, 100);
  assert.equal(f.AUTH_SESSIONS.instances.size, 1);
});

test('invalid quota configuration fails before any owner object is allocated', async (t) => {
  for (const limit of [
    undefined, null, 6, {}, '', ' ', '\t', '\n', '0', '101', '-1', '+1',
    'abc', '6.5', '1e1', '0x10', 'NaN', 'Infinity', ' 5', '5 ', '5\n', '5\r\n',
  ]) {
    await t.test(`limit=${JSON.stringify(limit)}`, async () => {
      const f = fixture();
      if (limit === undefined) delete f.env.OAUTH_STARTS_PER_DAY;
      else f.env.OAUTH_STARTS_PER_DAY = limit;
      const result = await start(f, '2'.repeat(64));
      assert.equal(result.response.status, 503);
      assert.deepEqual(result.body, { status: 'error', error: 'unavailable' });
      assert.equal(f.AUTH_SESSIONS.idLookups, 0);
      assert.equal(f.AUTH_SESSIONS.getCalls, 0);
      assert.equal(f.AUTH_SESSIONS.instances.size, 0);
    });
  }
});
