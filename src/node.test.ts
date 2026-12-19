import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { nodeAuth, checkNode } from './node.ts';
import type { OidcAuth, SessionCheck } from './core.ts';
import { readConfig } from './config.ts';

const config = readConfig({ OIDC_ISSUER: 'https://id.example.com', OIDC_CLIENT_ID: 'c', OIDC_CLIENT_SECRET: 's', APP_URL: 'https://notes.example.com' });
const ada = { sub: 'u-42', name: 'Ada', groups: [], isAdmin: false };

async function serverWith(check: SessionCheck, options?: Parameters<typeof nodeAuth>[1]) {
  const seen: string[] = [];
  const auth: OidcAuth = {
    config,
    loginPath: (next) => (next && next !== '/' ? `/auth/login?next=${encodeURIComponent(next)}` : '/auth/login'),
    endSessionCookies: () => [],
    accountPath: () => '/auth/account',
    async handle(request) {
      seen.push(request.url);
      if (new URL(request.url).pathname !== '/auth/callback') return null;
      const headers = new Headers({ location: '/' });
      headers.append('set-cookie', 'a=1; Path=/');
      headers.append('set-cookie', 'b=2; Path=/');
      return new Response(null, { status: 302, headers });
    },
    async check(request) {
      seen.push(`check ${request.headers.get('cookie') ?? ''}`);
      return check;
    },
  };
  const guard = nodeAuth(auth, options);
  const server = http.createServer(async (req, res) => {
    const visitor = await guard(req, res);
    if (!visitor) return;
    res.end(`hello ${visitor.user?.name ?? 'stranger'} ${visitor.accessToken ?? '-'}`);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const get = (path: string, init?: RequestInit) => fetch(base + path, { redirect: 'manual', ...init });
  return { get, seen, auth, close: () => new Promise((resolve) => server.close(resolve)) };
}

test('the sign-in routes are served with every cookie, on the public address', async () => {
  const s = await serverWith({ status: 'signedOut', setCookies: [] });
  const res = await s.get('/auth/callback?code=x');
  assert.equal(res.status, 302);
  assert.deepEqual(res.headers.getSetCookie(), ['a=1; Path=/', 'b=2; Path=/']);
  assert.equal(s.seen[0], 'https://notes.example.com/auth/callback?code=x');
  await s.close();
});

test('a signed-in person goes on, and a renewed session is written', async () => {
  const s = await serverWith({ status: 'ok', user: ada, accessToken: 'at1', setCookies: ['s=new; Path=/'] });
  const res = await s.get('/board', { headers: { cookie: 's=old' } });
  assert.equal(await res.text(), 'hello Ada at1');
  assert.deepEqual(res.headers.getSetCookie(), ['s=new; Path=/']);
  assert.ok(s.seen.includes('check s=old'));
  await s.close();
});

test('signed out: pages go to sign-in and come back, API and writes get 401, public paths pass', async () => {
  const s = await serverWith({ status: 'signedOut', setCookies: ['s=; Max-Age=0'] }, { public: (p) => p === '/health' });
  const page = await s.get('/board?tab=2');
  assert.equal(page.status, 302);
  assert.equal(page.headers.get('location'), '/auth/login?next=%2Fboard%3Ftab%3D2');
  assert.deepEqual(page.headers.getSetCookie(), ['s=; Max-Age=0']);
  const api = await s.get('/api/items');
  assert.equal(api.status, 401);
  assert.deepEqual(await api.json(), { error: 'signed_out', loginUrl: '/auth/login' });
  assert.equal((await s.get('/board', { method: 'POST' })).status, 401);
  assert.equal(await (await s.get('/health')).text(), 'hello stranger -');
  await s.close();
});

test('provider unreachable: 503, a page for people and JSON for the API', async () => {
  const s = await serverWith({ status: 'unavailable', setCookies: [] });
  const page = await s.get('/board', { headers: { 'accept-language': 'fr-FR' } });
  assert.equal(page.status, 503);
  assert.match(await page.text(), /Connexion indisponible/);
  assert.deepEqual(await (await s.get('/api/items')).json(), { error: 'auth_unavailable' });
  await s.close();
});

test('a path with two leading slashes stays on the app', async () => {
  const s = await serverWith({ status: 'signedOut', setCookies: [] });
  const res = await s.get('//evil.example/x');
  assert.equal(res.headers.get('location'), '/auth/login?next=%2Fevil.example%2Fx');
  await s.close();
});

test('checkNode reads the session of a bare request (WebSocket upgrade)', async () => {
  const s = await serverWith({ status: 'ok', user: ada, setCookies: [] });
  const fake = { url: '/ws', method: 'GET', headers: { cookie: 's=1', host: 'x' } } as unknown as http.IncomingMessage;
  const check = await checkNode(s.auth, fake);
  assert.equal(check.status, 'ok');
  assert.ok(s.seen.includes('check s=1'));
  await s.close();
});
