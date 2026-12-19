import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Hono } from 'hono';
import { oidcAuth, userOf, accessTokenOf } from './hono.ts';
import type { OidcAuth, SessionCheck } from './core.ts';
import { readConfig } from './config.ts';

const config = readConfig({ OIDC_ISSUER: 'https://id.example.com', OIDC_CLIENT_ID: 'c', OIDC_CLIENT_SECRET: 's', APP_URL: 'https://notes.example.com' });
const ada = { sub: 'u-42', name: 'Ada', groups: [], isAdmin: false };

function appWith(check: SessionCheck, options?: Parameters<typeof oidcAuth>[1]) {
  const auth: OidcAuth = {
    config,
    loginPath: (next) => (next && next !== '/' ? `/auth/login?next=${encodeURIComponent(next)}` : '/auth/login'),
    endSessionCookies: () => [],
    accountPath: () => '/auth/account',
    async handle(request) {
      return new URL(request.url).pathname === '/auth/login' ? new Response('to the provider', { status: 302 }) : null;
    },
    async check() {
      return check;
    },
  };
  const app = new Hono();
  app.use('*', oidcAuth(auth, options));
  app.get('/board', (c) => c.text(`hello ${userOf(c)?.name ?? 'stranger'} ${accessTokenOf(c) ?? '-'}`));
  app.get('/api/items', (c) => c.json({ by: userOf(c)?.sub ?? null }));
  app.post('/api/items', (c) => c.json({ ok: true }));
  return app;
}

test('the three sign-in routes are served by the package', async () => {
  const res = await appWith({ status: 'signedOut', setCookies: [] }).request('/auth/login');
  assert.equal(res.status, 302);
  assert.equal(await res.text(), 'to the provider');
});

test('a signed-in person reaches the app, which can read who they are', async () => {
  const res = await appWith({ status: 'ok', user: ada, accessToken: 'at1', setCookies: [] }).request('/board');
  assert.equal(await res.text(), 'hello Ada at1');
});

test('a renewed session cookie leaves with the response', async () => {
  const res = await appWith({ status: 'ok', user: ada, setCookies: ['__Host-app_session=new; Path=/'] }).request('/api/items');
  assert.deepEqual(res.headers.getSetCookie(), ['__Host-app_session=new; Path=/']);
});

test('a page without a session goes to sign-in and comes back to the same page', async () => {
  const res = await appWith({ status: 'signedOut', setCookies: ['__Host-app_session=; Max-Age=0'] }).request('/board?tab=2');
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/auth/login?next=%2Fboard%3Ftab%3D2');
  assert.deepEqual(res.headers.getSetCookie(), ['__Host-app_session=; Max-Age=0']);
});

test('an API call without a session gets a 401 in JSON, never a redirect', async () => {
  const app = appWith({ status: 'signedOut', setCookies: [] });
  for (const res of [await app.request('/api/items'), await app.request('/api/items', { method: 'POST' })]) {
    assert.equal(res.status, 401);
    assert.deepEqual(await res.json(), { error: 'signed_out', loginUrl: '/auth/login' });
  }
});

test('a form post to a page without a session is refused rather than redirected', async () => {
  const res = await appWith({ status: 'signedOut', setCookies: [] }).request('/board', { method: 'POST' });
  assert.equal(res.status, 401);
});

test('paths declared public are served to everyone, with the person when known', async () => {
  const open = { public: (path: string) => path === '/board' };
  assert.equal(await (await appWith({ status: 'signedOut', setCookies: [] }, open).request('/board')).text(), 'hello stranger -');
  assert.equal(await (await appWith({ status: 'ok', user: ada, setCookies: [] }, open).request('/board')).text(), 'hello Ada -');
  assert.equal((await appWith({ status: 'signedOut', setCookies: [] }, open).request('/api/items')).status, 401);
  assert.equal((await appWith({ status: 'unavailable', setCookies: [] }, open).request('/board')).status, 200);
});

test('when the provider is down: an error, never a redirect to it', async () => {
  const app = appWith({ status: 'unavailable', setCookies: [] });
  const page = await app.request('/board', { headers: { 'accept-language': 'fr' } });
  assert.equal(page.status, 503);
  assert.match(await page.text(), /Réessayer/);
  const api = await app.request('/api/items');
  assert.equal(api.status, 503);
  assert.deepEqual(await api.json(), { error: 'auth_unavailable' });
});
