import { test } from 'node:test';
import assert from 'node:assert/strict';
import { oidcProxy } from './next.ts';
import { cookieHeaderAfter } from './pages.ts';
import type { OidcAuth, SessionCheck } from './core.ts';
import { readConfig } from './config.ts';

const config = readConfig({ OIDC_ISSUER: 'https://id.example.com', OIDC_CLIENT_ID: 'c', OIDC_CLIENT_SECRET: 's', APP_URL: 'https://notes.example.com' });
const ada = { sub: 'u-42', name: 'Ada', groups: [], isAdmin: false };

function proxyWith(check: SessionCheck, options?: Parameters<typeof oidcProxy>[1]) {
  const seen: string[] = [];
  const auth: OidcAuth = {
    config,
    loginPath: (next) => (next && next !== '/' ? `/auth/login?next=${encodeURIComponent(next)}` : '/auth/login'),
    endSessionCookies: () => [],
    accountPath: () => '/auth/account',
    async handle(request) {
      seen.push(request.url);
      const path = new URL(request.url).pathname;
      if (path === '/auth/login') return new Response(null, { status: 302, headers: { location: 'https://id.example.com/authorize' } });
      if (path === '/auth/callback') return new Response(null, { status: 302, headers: { location: '/cellar?rack=2', 'set-cookie': 's=1; Path=/' } });
      return null;
    },
    async check() {
      return check;
    },
  };
  const proxy = oidcProxy(auth, options);
  // What Next hands over inside a container: the listening address.
  const run = (path: string, init?: RequestInit) => proxy(new Request(`http://0.0.0.0:3000${path}`, init));
  return { run, seen };
}

test('cookieHeaderAfter applies new values and removals', () => {
  assert.equal(cookieHeaderAfter('a=1; s=old; t=x', ['s=new; Path=/; HttpOnly', 't=; Max-Age=0; Path=/']), 'a=1; s=new');
  assert.equal(cookieHeaderAfter(null, ['s=new; Path=/']), 's=new');
  assert.equal(cookieHeaderAfter('s=old', ['s=; Max-Age=0']), '');
});

test('the sign-in routes are served on the public address', async () => {
  const p = proxyWith({ status: 'signedOut', setCookies: [] });
  const res = await p.run('/auth/login?next=%2Fa');
  assert.equal(res.headers.get('location'), 'https://id.example.com/authorize');
  assert.equal(p.seen[0], 'https://notes.example.com/auth/login?next=%2Fa');
});

test('a valid session passes through untouched', async () => {
  const res = await proxyWith({ status: 'ok', user: ada, setCookies: [] }).run('/cellar');
  assert.equal(res.headers.get('x-middleware-next'), '1');
  assert.deepEqual(res.headers.getSetCookie(), []);
});

test('a renewed session reaches both the browser and the page rendered for this request', async () => {
  const res = await proxyWith({ status: 'ok', user: ada, setCookies: ['s=new; Path=/; HttpOnly'] }).run('/cellar', { headers: { cookie: 'a=1; s=old' } });
  assert.equal(res.headers.get('x-middleware-next'), '1');
  assert.deepEqual(res.headers.getSetCookie(), ['s=new; Path=/; HttpOnly']);
  assert.equal(res.headers.get('x-middleware-request-cookie'), 'a=1; s=new');
  assert.match(res.headers.get('x-middleware-override-headers') ?? '', /cookie/);
});

test('signed out: pages go to sign-in on the public address, API and writes get 401, public paths pass', async () => {
  const p = proxyWith({ status: 'signedOut', setCookies: ['s=; Max-Age=0'] }, { public: (path) => path === '/offline.html' });
  const page = await p.run('/cellar?rack=2');
  assert.equal(page.status, 302);
  assert.equal(page.headers.get('location'), 'https://notes.example.com/auth/login?next=%2Fcellar%3Frack%3D2');
  assert.deepEqual(page.headers.getSetCookie(), ['s=; Max-Age=0']);
  const api = await p.run('/api/wines');
  assert.equal(api.status, 401);
  assert.deepEqual(await api.json(), { error: 'signed_out', loginUrl: '/auth/login' });
  assert.equal((await p.run('/cellar', { method: 'POST' })).status, 401);
  assert.equal((await p.run('/offline.html')).headers.get('x-middleware-next'), '1');
});

test('provider unreachable: 503 for pages and API', async () => {
  const p = proxyWith({ status: 'unavailable', setCookies: [] });
  const page = await p.run('/cellar');
  assert.equal(page.status, 503);
  assert.match(await page.text(), /Sign-in unavailable/);
  assert.equal((await p.run('/api/wines')).status, 503);
});

test('a redirect of the sign-in routes to a local path is made absolute (Next refuses relative ones)', async () => {
  const res = await proxyWith({ status: 'signedOut', setCookies: [] }).run('/auth/callback?code=x');
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), 'https://notes.example.com/cellar?rack=2');
  assert.deepEqual(res.headers.getSetCookie(), ['s=1; Path=/']);
});
