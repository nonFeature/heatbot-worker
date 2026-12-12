import { callbackPage } from './callback-page.mjs';

const SESSION_KEY = 'session';
const START_BUDGET_KEY = 'oauth_start_budget';
const SESSION_TTL_SECONDS = 15 * 60;
const START_BUDGET_WINDOW_MS = 24 * 60 * 60 * 1000;
const EXPIRED_RESULT_GRACE_SECONDS = 60;
const OWNER_KEY_PATTERN = /^[a-f0-9]{64}$/;
const FLOW_ID_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const STATE_EXPIRY_PATTERN = /^\d{10}$/;
const SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const encoder = new TextEncoder();

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}

function base64Url(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function randomToken(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64Url(bytes);
}

function decodeCanonicalBase64Url(value) {
  if (typeof value !== 'string' || !SIGNATURE_PATTERN.test(value)) return null;
  try {
    const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = Uint8Array.from(binary, (character) => character.charCodeAt(0));
    return base64Url(bytes) === value ? bytes : null;
  } catch {
    return null;
  }
}

function parseState(value) {
  if (typeof value !== 'string') return null;
  const parts = value.split('.');
  if (parts.length !== 4 || !OWNER_KEY_PATTERN.test(parts[0]) ||
      !FLOW_ID_PATTERN.test(parts[1]) || !STATE_EXPIRY_PATTERN.test(parts[2]) ||
      !SIGNATURE_PATTERN.test(parts[3])) return null;
  const signature = decodeCanonicalBase64Url(parts[3]);
  if (!signature || signature.length !== 32) return null;
  return { ownerKey: parts[0], flowId: parts[1], expiresSeconds: parts[2], signature };
}

async function verifyState(value, provider, secret) {
  const parsed = parseState(value);
  if (!parsed) return { valid: false, malformed: true };
  if (typeof secret !== 'string' || secret.length === 0) return { valid: false, unavailable: true };
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify'],
  );
  const message = encoder.encode(
    `heatbot-oauth-state:v1:${provider}:${parsed.ownerKey}.${parsed.flowId}.${parsed.expiresSeconds}`,
  );
  const verified = await crypto.subtle.verify('HMAC', key, parsed.signature, message);
  if (!verified) return { valid: false };
  const expiresAt = Number(parsed.expiresSeconds) * 1000;
  const now = Date.now();
  if (expiresAt <= now || expiresAt > now + SESSION_TTL_SECONDS * 1000) return { valid: false };
  return { valid: true, ...parsed, expiresAt };
}

async function signState(ownerKey, flowId, expiresAt, provider, secret) {
  if (typeof secret !== 'string' || secret.length === 0) return null;
  const expiresSeconds = String(Math.floor(expiresAt / 1000));
  const payload = `${ownerKey}.${flowId}.${expiresSeconds}`;
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const signature = await crypto.subtle.sign(
    'HMAC', key, encoder.encode(`heatbot-oauth-state:v1:${provider}:${payload}`),
  );
  return `${payload}.${base64Url(new Uint8Array(signature))}`;
}

function startLimit(env) {
  const raw = env.OAUTH_STARTS_PER_DAY;
  if (typeof raw !== 'string' || !/^[0-9]+$/.test(raw)) return null;
  const value = Number(raw);
  return Number.isInteger(value) && value >= 1 && value <= 100 ? value : null;
}

async function createPkceChallenge(verifier) {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(verifier));
  return base64Url(new Uint8Array(digest));
}

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

function validCallbackUrl(raw, provider) {
  if (typeof raw !== 'string' || /[\s\\?#]/.test(raw)) return false;
  try {
    const url = new URL(raw);
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    return (url.protocol === 'https:' || (url.protocol === 'http:' && loopback)) &&
      url.username === '' && url.password === '' &&
      url.pathname === `/oauth/${provider}/callback`;
  } catch {
    return false;
  }
}

async function startSession(storage, { owner_key: ownerKey, provider }, env) {
  if (typeof env.BOT_SHARED_SECRET !== 'string' || env.BOT_SHARED_SECRET.length === 0) {
    return jsonResponse({ status: 'error', error: 'unavailable' }, 503);
  }
  const limit = startLimit(env);
  if (limit === null) return jsonResponse({ status: 'error', error: 'unavailable' }, 503);

  const current = await loadSession(storage);
  if (current) {
    if (current.provider === provider && current.status === 'pending') {
      return jsonResponse({ status: 'started', authorization_url: current.authorizationUrl });
    }
    return jsonResponse({ status: 'error', error: 'busy' }, 409);
  }

  const clientId = provider === 'github' ? env.GITHUB_CLIENT_ID : env.WAKATIME_CLIENT_ID;
  const clientSecret = provider === 'github' ? env.GITHUB_CLIENT_SECRET : env.WAKATIME_CLIENT_SECRET;
  const callbackUrl = provider === 'github' ? env.GITHUB_CALLBACK_URL : env.WAKATIME_CALLBACK_URL;
  if ([clientId, clientSecret].some((value) => typeof value !== 'string' || value.length === 0) ||
      !validCallbackUrl(callbackUrl, provider)) {
    return jsonResponse({ status: 'error', error: 'unavailable' }, 503);
  }

  const createdAt = Date.now();
  const budget = await loadStartBudget(storage, createdAt);
  if (budget.createdAt.length >= limit) {
    await rescheduleAlarm(storage, null);
    return jsonResponse({ status: 'error', error: 'ratelimit' }, 429);
  }

  const expiresAt = Math.floor(createdAt / 1000) * 1000 + SESSION_TTL_SECONDS * 1000;
  const nonce = randomToken();
  let state;
  try {
    state = await signState(ownerKey, nonce, expiresAt, provider, env.BOT_SHARED_SECRET);
  } catch {
    return jsonResponse({ status: 'error', error: 'unavailable' }, 503);
  }
  if (!state) return jsonResponse({ status: 'error', error: 'unavailable' }, 503);
  const verifier = provider === 'github' ? randomToken() : undefined;
  const challenge = verifier ? await createPkceChallenge(verifier) : undefined;
  const authorizationUrl = new URL(
    provider === 'github'
      ? 'https://github.com/login/oauth/authorize'
      : 'https://wakatime.com/oauth/authorize',
  );
  authorizationUrl.searchParams.set('client_id', clientId);
  authorizationUrl.searchParams.set('redirect_uri', callbackUrl);
  authorizationUrl.searchParams.set('response_type', 'code');
  authorizationUrl.searchParams.set('state', state);
  if (provider === 'github') {
    authorizationUrl.searchParams.set('scope', 'read:user');
    authorizationUrl.searchParams.set('code_challenge', challenge);
    authorizationUrl.searchParams.set('code_challenge_method', 'S256');
  } else {
    authorizationUrl.searchParams.set('scope', 'email');
  }

  const session = {
    ownerKey,
    provider,
    status: 'pending',
    createdAt,
    expiresAt,
    state,
    flowId: nonce,
    ...(verifier ? { verifier } : {}),
    authorizationUrl: authorizationUrl.toString(),
  };
  await storage.put(START_BUDGET_KEY, { createdAt: [...budget.createdAt, createdAt] });
  await storage.put(SESSION_KEY, session);
  await rescheduleAlarm(storage, session);
  return jsonResponse({ status: 'started', authorization_url: session.authorizationUrl });
}

async function providerJson(response) {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function formBody(entries) {
  const body = new URLSearchParams();
  for (const [key, value] of Object.entries(entries)) body.set(key, value);
  return body;
}

function providerFetch(url, init = {}) {
  return fetch(url, { ...init, redirect: 'error', signal: AbortSignal.timeout(10_000) });
}

async function revokeToken(provider, accessToken, env) {
  try {
    if (provider === 'github') {
      const credentials = btoa(`${env.GITHUB_CLIENT_ID}:${env.GITHUB_CLIENT_SECRET}`);
      await providerFetch(`https://api.github.com/applications/${encodeURIComponent(env.GITHUB_CLIENT_ID)}/token`, {
        method: 'DELETE',
        headers: {
          authorization: `Basic ${credentials}`,
          accept: 'application/vnd.github+json',
          'content-type': 'application/json',
          'user-agent': 'heatbot-worker',
        },
        body: JSON.stringify({ access_token: accessToken }),
      });
    } else {
      await providerFetch('https://wakatime.com/oauth/revoke', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          client_id: env.WAKATIME_CLIENT_ID,
          client_secret: env.WAKATIME_CLIENT_SECRET,
          token: accessToken,
        }),
      });
    }
  } catch {
    // Revocation is best-effort; never expose provider credentials to callers.
  }
}

async function exchangeAndIdentify(provider, code, session, env) {
  const clientId = provider === 'github' ? env.GITHUB_CLIENT_ID : env.WAKATIME_CLIENT_ID;
  const clientSecret = provider === 'github' ? env.GITHUB_CLIENT_SECRET : env.WAKATIME_CLIENT_SECRET;
  const callbackUrl = provider === 'github' ? env.GITHUB_CALLBACK_URL : env.WAKATIME_CALLBACK_URL;
  let accessToken;
  try {
    const tokenResponse = await providerFetch(
      provider === 'github'
        ? 'https://github.com/login/oauth/access_token'
        : 'https://wakatime.com/oauth/token',
      provider === 'github'
        ? {
            method: 'POST',
            headers: { accept: 'application/json', 'content-type': 'application/json' },
            body: JSON.stringify({
              client_id: clientId,
              client_secret: clientSecret,
              code,
              redirect_uri: callbackUrl,
              code_verifier: session.verifier,
            }),
          }
        : {
            method: 'POST',
            headers: { accept: 'application/json', 'content-type': 'application/x-www-form-urlencoded' },
            body: formBody({
              grant_type: 'authorization_code',
              client_id: clientId,
              client_secret: clientSecret,
              code,
              redirect_uri: callbackUrl,
            }),
          },
    );
    if (!tokenResponse.ok) return { error: 'provider' };
    const tokenBody = await providerJson(tokenResponse);
    if (typeof tokenBody?.access_token !== 'string' || tokenBody.access_token.length === 0) {
      return { error: 'invalid_response' };
    }
    accessToken = tokenBody.access_token;

    const identityResponse = await providerFetch(
      provider === 'github'
        ? 'https://api.github.com/user'
        : 'https://wakatime.com/api/v1/users/current',
      {
        headers: {
          authorization: `Bearer ${accessToken}`,
          accept: 'application/json',
          ...(provider === 'github' ? { 'user-agent': 'heatbot-worker' } : {}),
        },
      },
    );
    if (!identityResponse.ok) return { error: 'provider' };
    const identityBody = await providerJson(identityResponse);
    const identity = provider === 'github' ? identityBody?.login : identityBody?.data?.id;
    if ((typeof identity !== 'string' && typeof identity !== 'number') || String(identity).length === 0) {
      return { error: 'invalid_response' };
    }
    return { identity: String(identity) };
  } catch {
    return { error: 'provider' };
  } finally {
    if (accessToken) await revokeToken(provider, accessToken, env);
  }
}

async function loadStartBudget(storage, now = Date.now()) {
  const current = await storage.get(START_BUDGET_KEY);
  const createdAt = Array.isArray(current?.createdAt)
    ? current.createdAt
      .filter((value) => Number.isInteger(value) && value > now - START_BUDGET_WINDOW_MS && value <= now)
      .sort((a, b) => a - b)
    : [];
  if (createdAt.length === 0) {
    if (current) await storage.delete(START_BUDGET_KEY);
    return { createdAt: [] };
  }
  if (!current || createdAt.length !== current.createdAt.length) {
    await storage.put(START_BUDGET_KEY, { createdAt });
  }
  return { createdAt };
}

async function rescheduleAlarm(storage, session) {
  const budget = await loadStartBudget(storage);
  const candidates = [];
  if (session) candidates.push(session.status === 'error' && session.error === 'expired'
    ? session.cleanupAt : session.expiresAt);
  if (budget.createdAt.length > 0) candidates.push(budget.createdAt[0] + START_BUDGET_WINDOW_MS);
  if (candidates.length === 0) {
    await storage.deleteAlarm();
    return;
  }
  await storage.setAlarm(Math.min(...candidates));
}

async function clearSession(storage) {
  await storage.delete(SESSION_KEY);
  await rescheduleAlarm(storage, null);
}


async function saveResult(storage, session, result) {
  const expired = result.error === 'expired' || session.expiresAt <= Date.now();
  const cleanupAt = session.expiresAt + EXPIRED_RESULT_GRACE_SECONDS * 1000;
  if (expired && cleanupAt <= Date.now()) {
    await clearSession(storage);
    return;
  }
  // Only correlation and identity survive completion; drop PKCE and the auth URL.
  const finalSession = {
    ownerKey: session.ownerKey,
    provider: session.provider,
    flowId: session.flowId,
    createdAt: session.createdAt,
    expiresAt: session.expiresAt,
    status: expired ? 'error' : result.status,
    ...(expired ? { error: 'expired', cleanupAt } : result.status === 'complete'
      ? { identity: result.identity } : { error: result.error }),
  };
  await storage.put(SESSION_KEY, finalSession);
  await rescheduleAlarm(storage, finalSession);
}

async function loadSession(storage) {
  let session = await storage.get(SESSION_KEY);
  if (!session) return null;
  if (session.status === 'error' && session.error === 'expired') {
    if (session.cleanupAt <= Date.now()) {
      await clearSession(storage);
      return null;
    }
  } else if (session.expiresAt <= Date.now()) {
    await saveResult(storage, session, { status: 'error', error: 'expired' });
    session = await storage.get(SESSION_KEY);
  }
  return session ?? null;
}

async function processCallback(ctx, body, env) {
  const storage = ctx.storage;
  const claim = await ctx.blockConcurrencyWhile(async () => {
    const session = await loadSession(storage);
    const state = parseState(body.state);
    if (!session || !state || body.owner_key !== session.ownerKey ||
        state.ownerKey !== session.ownerKey || state.flowId !== session.flowId || body.provider !== session.provider) {
      return jsonResponse({ status: 'invalid_state' }, 400);
    }
    if (session.status === 'error' && session.error === 'expired') {
      return jsonResponse({ status: 'error', error: 'expired' }, 410);
    }
    if (session.status !== 'pending') return jsonResponse({ status: 'already_handled' }, 409);
    if (body.state !== session.state) return jsonResponse({ status: 'invalid_state' }, 400);
    if (body.oauth_error) {
      const error = body.oauth_error === 'access_denied' || body.oauth_error === 'user_denied'
        ? 'denied' : 'provider';
      await saveResult(storage, session, { status: 'error', error });
      return jsonResponse({ status: 'error', error });
    }
    if (typeof body.code !== 'string' || body.code.length === 0 || body.code.length > 4096) {
      await saveResult(storage, session, { status: 'error', error: 'invalid_response' });
      return jsonResponse({ status: 'error', error: 'invalid_response' });
    }
    await storage.put(SESSION_KEY, { ...session, status: 'processing' });
    return session;
  });
  if (claim instanceof Response) return claim;
  // Never hold the actor's input gate during external network I/O.
  const result = await exchangeAndIdentify(claim.provider, body.code, claim, env);
  return ctx.blockConcurrencyWhile(async () => {
    const current = await loadSession(storage);
    if (!current || current.flowId !== claim.flowId || current.status !== 'processing') {
      return jsonResponse({ status: 'invalid_state' }, 409);
    }
    await saveResult(storage, current, result.error
      ? { status: 'error', error: result.error }
      : { status: 'complete', identity: result.identity });
    return jsonResponse({ status: result.error ? 'error' : 'complete' });
  });
}

function sessionStub(env, ownerKey) {
  const id = env.AUTH_SESSIONS.idFromName(ownerKey);
  return env.AUTH_SESSIONS.get(id);
}

async function sessionRequest(env, ownerKey, path, body) {
  return sessionStub(env, ownerKey).fetch(new Request(`https://session.internal${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  }));
}

export class AuthSession {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.storage = ctx.storage;
    this.env = env;
  }

  async alarm() {
    return this.ctx.blockConcurrencyWhile(async () => {
      const session = await loadSession(this.storage);
      await rescheduleAlarm(this.storage, session);
    });
  }

  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== 'POST') return jsonResponse({ status: 'error', error: 'not_found' }, 404);
    const body = await readJson(request);
    if (!body || !OWNER_KEY_PATTERN.test(body.owner_key ?? '')) {
      return jsonResponse({ status: 'error', error: 'invalid_request' }, 400);
    }
    if (url.pathname === '/start') {
      if (!['github', 'wakatime'].includes(body.provider)) {
        return jsonResponse({ status: 'error', error: 'invalid_request' }, 400);
      }
      return this.ctx.blockConcurrencyWhile(() => startSession(this.storage, body, this.env));
    }
    if (url.pathname === '/result') {
      return this.ctx.blockConcurrencyWhile(async () => {
        const session = await loadSession(this.storage);
        if (!session) return jsonResponse({ status: 'idle' });
        if (['pending', 'processing'].includes(session.status)) return jsonResponse({ status: 'pending' });
        if (session.status === 'complete') {
          return jsonResponse({ status: 'complete', provider: session.provider, identity: session.identity, flow_id: session.flowId });
        }
        if (session.status === 'error' && ['expired', 'denied', 'provider', 'invalid_response'].includes(session.error)) {
          return jsonResponse({ status: 'error', provider: session.provider, error: session.error, flow_id: session.flowId });
        }
        return jsonResponse({ status: 'idle' });
      });
    }
    if (url.pathname === '/ack') {
      if (typeof body.flow_id !== 'string' || !FLOW_ID_PATTERN.test(body.flow_id)) {
        return jsonResponse({ status: 'error', error: 'invalid_request' }, 400);
      }
      return this.ctx.blockConcurrencyWhile(async () => {
        const session = await loadSession(this.storage);
        if (session?.flowId === body.flow_id && ['complete', 'error'].includes(session.status)) {
          await clearSession(this.storage);
        }
        return jsonResponse({ status: 'acknowledged' });
      });
    }
    if (url.pathname === '/cancel') {
      if (!['github', 'wakatime'].includes(body.provider)) {
        return jsonResponse({ status: 'error', error: 'invalid_request' }, 400);
      }
      return this.ctx.blockConcurrencyWhile(async () => {
        const session = await loadSession(this.storage);
        if (session?.provider === body.provider) await clearSession(this.storage);
        return jsonResponse({ status: 'cancelled' });
      });
    }
    if (url.pathname === '/callback') return processCallback(this.ctx, body, this.env);
    return jsonResponse({ status: 'error', error: 'not_found' }, 404);
  }
}

async function handleApiRequest(request, env, operation) {
  if (operation === 'start' && (typeof env.BOT_SHARED_SECRET !== 'string' || env.BOT_SHARED_SECRET.length === 0)) {
    return jsonResponse({ status: 'error', error: 'unavailable' }, 503);
  }
  if (!env.BOT_SHARED_SECRET || request.headers.get('authorization') !== `Bearer ${env.BOT_SHARED_SECRET}`) {
    return jsonResponse({ status: 'error', error: 'unauthorized' }, 401);
  }
  const body = await readJson(request);
  if (!body || !OWNER_KEY_PATTERN.test(body.owner_key ?? '') ||
      (['start', 'cancel'].includes(operation) && !['github', 'wakatime'].includes(body.provider)) ||
      (operation === 'ack' && (typeof body.flow_id !== 'string' || !FLOW_ID_PATTERN.test(body.flow_id)))) {
    return jsonResponse({ status: 'error', error: 'invalid_request' }, 400);
  }
  if (operation === 'start' && startLimit(env) === null) {
    return jsonResponse({ status: 'error', error: 'unavailable' }, 503);
  }
  if (!env.AUTH_SESSIONS) return jsonResponse({ status: 'error', error: 'unavailable' }, 503);
  return sessionRequest(env, body.owner_key, `/${operation}`, ['start', 'cancel'].includes(operation)
    ? { owner_key: body.owner_key, provider: body.provider }
    : operation === 'ack' ? { owner_key: body.owner_key, flow_id: body.flow_id }
    : { owner_key: body.owner_key });
}

async function handleCallback(request, env, provider) {
  const url = new URL(request.url);
  const state = url.searchParams.get('state') ?? '';
  let verified;
  try {
    verified = await verifyState(state, provider, env.BOT_SHARED_SECRET);
  } catch {
    return callbackPage('unavailable', provider, 503);
  }
  if (verified.unavailable) return callbackPage('unavailable', provider, 503);
  if (!verified.valid) return callbackPage('expired', provider, 400);
  if (!env.AUTH_SESSIONS) return callbackPage('unavailable', provider, 503);
  let result;
  try {
    result = await sessionRequest(env, verified.ownerKey, '/callback', {
      owner_key: verified.ownerKey,
      provider,
      state,
      code: url.searchParams.get('code'),
      oauth_error: url.searchParams.get('error'),
    });
  } catch {
    // The callback may already be claimed: never retry or expose the exception.
    return callbackPage('unavailable', provider, 503);
  }
  const body = await readJson(result);
  if (result.status === 400 || result.status === 410) {
    return callbackPage('expired', provider, 400);
  }
  if (result.status === 409) return callbackPage('handled', provider, 409);
  if (result.status >= 500) return callbackPage('unavailable', provider, 503);
  if (result.ok && body?.status === 'complete') return callbackPage('complete', provider);
  const pageState = body?.error === 'denied' ? 'denied'
    : body?.error === 'expired' ? 'expired' : 'error';
  return callbackPage(pageState, provider);
}

const worker = {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === 'POST' && url.pathname === '/api/auth/start') {
      return handleApiRequest(request, env, 'start');
    }
    if (request.method === 'POST' && url.pathname === '/api/auth/result') {
      return handleApiRequest(request, env, 'result');
    }
    if (request.method === 'POST' && url.pathname === '/api/auth/ack') {
      return handleApiRequest(request, env, 'ack');
    }
    if (request.method === 'POST' && url.pathname === '/api/auth/cancel') {
      return handleApiRequest(request, env, 'cancel');
    }
    if (request.method === 'GET' && url.pathname === '/oauth/github/callback') {
      return handleCallback(request, env, 'github');
    }
    if (request.method === 'GET' && url.pathname === '/oauth/wakatime/callback') {
      return handleCallback(request, env, 'wakatime');
    }
    return jsonResponse({ status: 'error', error: 'not_found' }, 404);
  },
};

export default worker;
