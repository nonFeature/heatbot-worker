import worker, { AuthSession as BaseAuthSession } from '../../src/index.mjs';

// Test-only instrumentation; never used by wrangler.json or production.
export class AuthSession extends BaseAuthSession {
  async fetch(request) {
    const path = new URL(request.url).pathname;
    if (path === '/test/session') {
      return Response.json((await this.storage.get('session')) ?? null);
    }
    if (path === '/test/expire' || path === '/test/cleanup') {
      const session = await this.storage.get('session');
      if (path === '/test/expire') session.expiresAt = Date.now() - 1;
      else session.cleanupAt = Date.now() - 1;
      await this.storage.put('session', session);
      await this.alarm();
      return Response.json({ ok: true });
    }
    return super.fetch(request);
  }
}

export default worker;
