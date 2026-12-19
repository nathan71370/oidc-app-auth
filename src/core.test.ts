import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createOidcAuth, type OidcAuth, type OidcAuthOptions } from './core.ts';
import { readConfig } from './config.ts';
import { GrantRefused, SignInRefused, type Provider, type TokenSet } from './provider.ts';

const config = readConfig({
  OIDC_ISSUER: 'https://id.example.com',
  OIDC_CLIENT_ID: 'notes',
  OIDC_CLIENT_SECRET: 'a-long-client-secret',
  APP_URL: 'https://notes.example.com',
});

const tokens = (over: Partial<TokenSet> = {}): TokenSet => ({
  accessToken: 'at1',
  expiresInSeconds: 300,
  refreshToken: 'rt1',
  idToken: 'id1',
  claims: { sub: 'u-42', name: 'Ada', email: 'ada@example.com', picture: 'https://id.example.com/a.png', groups: ['friends'] },
  ...over,
});

type Calls = { exchange: unknown[]; refresh: string[] };

function setup(over: Partial<Provider> = {}, configOver: Partial<typeof config> = {}, optionsOver: Partial<OidcAuthOptions> = {}) {
  let now = 1_800_000_000_000;
  const calls: Calls = { exchange: [], refresh: [] };
  const provider: Provider = {
    async newSecrets() {
      return { state: 'st', nonce: 'no', codeVerifier: 'ver', codeChallenge: 'chal' };
    },
    async authorizationUrl(p) {
      return `https://id.example.com/authorize?state=${p.state}&nonce=${p.nonce}&cc=${p.codeChallenge}&redirect_uri=${encodeURIComponent(p.redirectUri)}&scope=${encodeURIComponent(p.scope)}`;
    },
    async exchange(url, checks) {
      calls.exchange.push({ url: url.toString(), ...checks });
      return tokens();
    },
    async refresh(refreshToken) {
      calls.refresh.push(refreshToken);
      return tokens({ accessToken: 'at2', refreshToken: 'rt2', idToken: 'id2' });
    },
    async endSessionUrl(p) {
      return `https://id.example.com/logout?hint=${p.idToken ?? ''}&back=${encodeURIComponent(p.postLogoutRedirectUri)}`;
    },
    ...over,
  };
  const auth = createOidcAuth({ config: { ...config, ...configOver }, provider, now: () => now, ...optionsOver });
  return { auth, calls, advance: (ms: number) => (now += ms) };
}

/** A tiny cookie jar: applies Set-Cookie headers, gives back the Cookie header. */
class Jar {
  cookies = new Map<string, string>();
  apply(setCookies: string[]) {
    for (const line of setCookies) {
      const [pair, ...attrs] = line.split('; ');
      const eq = pair!.indexOf('=');
      const name = pair!.slice(0, eq);
      const value = pair!.slice(eq + 1);
      if (attrs.some((a) => a === 'Max-Age=0') || value === '') this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }
  header() {
    return [...this.cookies].map(([k, v]) => `${k}=${v}`).join('; ');
  }
  request(path: string, init: RequestInit = {}) {
    const headers = new Headers(init.headers);
    if (this.cookies.size) headers.set('cookie', this.header());
    return new Request(`https://notes.example.com${path}`, { ...init, headers });
  }
}

async function signIn(auth: OidcAuth, jar = new Jar(), next = '/board?x=1') {
  const start = await auth.handle(jar.request(`/auth/login?next=${encodeURIComponent(next)}`));
  jar.apply(start!.headers.getSetCookie());
  const back = await auth.handle(jar.request('/auth/callback?code=abc&state=st'));
  jar.apply(back!.headers.getSetCookie());
  return { jar, start: start!, back: back! };
}

test('paths that are not ours are left to the app', async () => {
  const { auth } = setup();
  assert.equal(await auth.handle(new Request('https://notes.example.com/board')), null);
  assert.equal(await auth.handle(new Request('https://notes.example.com/auth/other')), null);
});

test('login sends the browser to the provider with state, nonce and PKCE', async () => {
  const { auth } = setup();
  const res = (await auth.handle(new Request('https://notes.example.com/auth/login?next=/board')))!;
  assert.equal(res.status, 302);
  const to = new URL(res.headers.get('location')!);
  assert.equal(to.origin + to.pathname, 'https://id.example.com/authorize');
  assert.equal(to.searchParams.get('state'), 'st');
  assert.equal(to.searchParams.get('cc'), 'chal');
  assert.equal(to.searchParams.get('redirect_uri'), 'https://notes.example.com/auth/callback');
  const [cookie] = res.headers.getSetCookie();
  assert.match(cookie!, /^__Host-oidc_tx=[^;]+; Path=\/; Max-Age=600; HttpOnly; Secure; SameSite=Lax$/);
  assert.ok(!cookie!.includes('ver'), 'the verifier is not readable in the cookie');
  assert.equal(res.headers.get('cache-control'), 'no-store');
});

test('callback checks the answer, opens a session and returns to the page asked for', async () => {
  const { auth, calls } = setup();
  const { jar, back } = await signIn(auth);
  assert.equal(back.status, 302);
  assert.equal(back.headers.get('location'), '/board?x=1');
  assert.deepEqual(calls.exchange, [
    { url: 'https://notes.example.com/auth/callback?code=abc&state=st', state: 'st', nonce: 'no', codeVerifier: 'ver', redirectUri: 'https://notes.example.com/auth/callback' },
  ]);
  const session = back.headers.getSetCookie().find((c) => c.startsWith('__Host-app_session='))!;
  assert.match(session, /; Path=\/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax$/);
  assert.ok(!jar.cookies.has('__Host-oidc_tx'), 'the sign-in cookie is cleared');

  const check = await auth.check(jar.request('/board'));
  assert.equal(check.status, 'ok');
  assert.ok(check.status === 'ok');
  assert.deepEqual(check.user, {
    sub: 'u-42', name: 'Ada', email: 'ada@example.com', emailVerified: false, picture: 'https://id.example.com/a.png', groups: ['friends'], isAdmin: false,
  });
  assert.equal(check.accessToken, 'at1');
  assert.deepEqual(check.setCookies, []);
});

test('the way back never leaves the site', async () => {
  for (const next of ['https://evil.example/', '//evil.example', '/\\evil.example', '/\t/evil.example', 'board']) {
    const { auth } = setup();
    const { back } = await signIn(auth, new Jar(), next);
    assert.equal(back.headers.get('location'), '/', next);
  }
});

test('a callback without the sign-in cookie starts again instead of failing', async () => {
  const { auth, calls } = setup();
  const res = (await auth.handle(new Request('https://notes.example.com/auth/callback?code=abc&state=st')))!;
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/auth/login');
  assert.equal(calls.exchange.length, 0);
});

test('a refusal from the provider is shown, with a way to try again', async () => {
  const { auth } = setup();
  const jar = new Jar();
  jar.apply((await auth.handle(jar.request('/auth/login')))!.headers.getSetCookie());
  const res = (await auth.handle(jar.request('/auth/callback?error=access_denied&state=st', { headers: { 'accept-language': 'fr-FR' } })))!;
  assert.equal(res.status, 403);
  const html = await res.text();
  assert.match(html, /lang="fr"/);
  assert.match(html, /access_denied/);
  assert.match(html, /href="\/auth\/login"/);
});

test('an answer that fails the checks opens no session', async () => {
  const { auth } = setup({
    async exchange() {
      throw new SignInRefused('invalid_grant');
    },
  });
  const { jar, back } = await signIn(auth);
  assert.equal(back.status, 400);
  assert.ok(!jar.cookies.has('__Host-app_session'));
});

test('an error page never reflects markup from the address', async () => {
  const { auth } = setup();
  const jar = new Jar();
  jar.apply((await auth.handle(jar.request('/auth/login')))!.headers.getSetCookie());
  const res = (await auth.handle(jar.request('/auth/callback?error=%3Cscript%3Ealert(1)%3C/script%3E&state=st')))!;
  assert.ok(!(await res.text()).includes('<script>'));
});

test('no cookie, a foreign cookie or a tampered cookie mean signed out', async () => {
  const { auth } = setup();
  assert.equal((await auth.check(new Request('https://notes.example.com/'))).status, 'signedOut');
  const { jar } = await signIn(auth);
  const value = jar.cookies.get('__Host-app_session')!;
  jar.cookies.set('__Host-app_session', value.slice(0, -4) + 'AAAA');
  const check = await auth.check(jar.request('/'));
  assert.equal(check.status, 'signedOut');
  assert.match(check.setCookies[0]!, /^__Host-app_session=; .*Max-Age=0/);
});

test('a session sealed with another client secret is not accepted', async () => {
  const { auth } = setup();
  const { jar } = await signIn(auth);
  const other = setup({}, { clientSecret: 'another-client-secret' });
  assert.equal((await other.auth.check(jar.request('/'))).status, 'signedOut');
});

test('the admin group makes an admin', async () => {
  const { auth } = setup({
    async exchange() {
      return tokens({ claims: { sub: 'u-1', name: 'Root', groups: ['admin', 'friends'] } });
    },
  });
  const { jar } = await signIn(auth);
  const check = await auth.check(jar.request('/'));
  assert.ok(check.status === 'ok');
  assert.equal(check.user.isAdmin, true);
  assert.equal(check.user.email, undefined);
});

test('a name is found even when the provider sends none', async () => {
  const { auth } = setup({
    async exchange() {
      return tokens({ claims: { sub: 'u-1', preferred_username: 'ada', groups: 'not-a-list' } });
    },
  });
  const { jar } = await signIn(auth);
  const check = await auth.check(jar.request('/'));
  assert.ok(check.status === 'ok');
  assert.equal(check.user.name, 'ada');
  assert.deepEqual(check.user.groups, []);
});

test('an ID token without a subject opens no session', async () => {
  const { auth } = setup({
    async exchange() {
      return tokens({ claims: { name: 'Nobody' } });
    },
  });
  const { back } = await signIn(auth);
  assert.equal(back.status, 400);
});

test('with allowed groups, someone outside them is told so and gets no session', async () => {
  const { auth } = setup({}, { allowedGroups: ['family'] });
  const { jar, back } = await signIn(auth);
  assert.equal(back.status, 403);
  assert.ok(!jar.cookies.has('__Host-app_session'));
  const inside = setup({}, { allowedGroups: ['family', 'friends'] });
  assert.equal((await signIn(inside.auth)).back.status, 302);
  const admin = setup({ async exchange() { return tokens({ claims: { sub: 'a', groups: ['admin'] } }); } }, { allowedGroups: ['family'] });
  assert.equal((await signIn(admin.auth)).back.status, 302, 'the admin group always gets in');
});

test('once the access token has expired, the session is renewed and the cookie replaced', async () => {
  const { auth, calls, advance } = setup();
  const { jar } = await signIn(auth);
  advance(299_000);
  assert.deepEqual((await auth.check(jar.request('/'))).setCookies, []);
  advance(2_000);
  const check = await auth.check(jar.request('/'));
  assert.ok(check.status === 'ok');
  assert.deepEqual(calls.refresh, ['rt1']);
  assert.equal(check.accessToken, 'at2');
  assert.equal(check.setCookies.length, 1);
  jar.apply(check.setCookies);
  advance(1_000);
  await auth.check(jar.request('/'));
  assert.deepEqual(calls.refresh, ['rt1'], 'the renewed cookie is used as is');
});

test('a renewal brings the new name and groups', async () => {
  const { auth, advance } = setup({
    async refresh() {
      return tokens({ accessToken: 'at2', refreshToken: 'rt2', claims: { sub: 'u-42', name: 'Ada L.', groups: ['admin'] } });
    },
  });
  const { jar } = await signIn(auth);
  advance(301_000);
  const check = await auth.check(jar.request('/'));
  assert.ok(check.status === 'ok');
  assert.equal(check.user.name, 'Ada L.');
  assert.equal(check.user.isAdmin, true);
});

test('a renewal that answers for someone else ends the session', async () => {
  const { auth, advance } = setup({
    async refresh() {
      return tokens({ claims: { sub: 'u-99', name: 'Mallory' } });
    },
  });
  const { jar } = await signIn(auth);
  advance(301_000);
  assert.equal((await auth.check(jar.request('/'))).status, 'signedOut');
});

test('a renewal without an ID token keeps what was known', async () => {
  const { auth, advance } = setup({
    async refresh() {
      return { accessToken: 'at2', expiresInSeconds: 300 };
    },
  });
  const { jar } = await signIn(auth);
  advance(301_000);
  const check = await auth.check(jar.request('/'));
  assert.ok(check.status === 'ok');
  assert.equal(check.user.name, 'Ada');
  jar.apply(check.setCookies);
  advance(301_000);
  assert.equal((await auth.check(jar.request('/'))).status, 'ok', 'the refresh token was kept');
});

test('when the provider refuses the renewal, the session ends and the cookie is cleared', async () => {
  const { auth, advance } = setup({
    async refresh() {
      throw new GrantRefused();
    },
  });
  const { jar } = await signIn(auth);
  advance(301_000);
  const check = await auth.check(jar.request('/'));
  assert.equal(check.status, 'signedOut');
  assert.match(check.setCookies[0]!, /^__Host-app_session=; .*Max-Age=0/);
});

test('when the provider cannot be reached, nobody is signed out and nobody is let in', async () => {
  const { auth, advance } = setup({
    async refresh() {
      throw new TypeError('fetch failed');
    },
  });
  const { jar } = await signIn(auth);
  advance(301_000);
  const check = await auth.check(jar.request('/'));
  assert.equal(check.status, 'unavailable');
  assert.deepEqual(check.setCookies, []);
});

test('a session without a refresh token ends with its access token', async () => {
  const { auth, advance } = setup({
    async exchange() {
      return tokens({ refreshToken: undefined });
    },
  });
  const { jar } = await signIn(auth);
  advance(301_000);
  assert.equal((await auth.check(jar.request('/'))).status, 'signedOut');
});

test('requests arriving together renew once and get the same tokens', async () => {
  let release!: (t: TokenSet) => void;
  let count = 0;
  const { auth, advance } = setup({
    refresh() {
      count++;
      return new Promise<TokenSet>((resolve) => (release = resolve));
    },
  });
  const { jar } = await signIn(auth);
  advance(301_000);
  const both = Promise.all([auth.check(jar.request('/a')), auth.check(jar.request('/b'))]);
  await new Promise((r) => setTimeout(r, 20));
  release(tokens({ accessToken: 'at2', refreshToken: 'rt2' }));
  const [a, b] = await both;
  assert.equal(count, 1);
  assert.ok(a.status === 'ok' && b.status === 'ok');
  assert.equal(a.accessToken, 'at2');
  assert.equal(b.accessToken, 'at2');
  // A request still carrying the old cookie a moment later reuses that answer.
  const late = await auth.check(jar.request('/c'));
  assert.equal(count, 1);
  assert.ok(late.status === 'ok');
});

test('sign-out clears the session and goes through the provider', async () => {
  const { auth } = setup();
  const { jar } = await signIn(auth);
  const res = (await auth.handle(jar.request('/auth/logout', { method: 'POST', headers: { origin: 'https://notes.example.com' } })))!;
  assert.equal(res.status, 303);
  assert.equal(res.headers.get('location'), 'https://id.example.com/logout?hint=id1&back=https%3A%2F%2Fnotes.example.com%2F');
  jar.apply(res.headers.getSetCookie());
  assert.ok(!jar.cookies.has('__Host-app_session'));
});

test('sign-out without a provider page comes back to the app', async () => {
  const { auth } = setup({ async endSessionUrl() { return null; } });
  const { jar } = await signIn(auth);
  const res = (await auth.handle(jar.request('/auth/logout', { method: 'POST' })))!;
  assert.equal(res.headers.get('location'), '/');
});

test('sign-out only by POST, and not from another site', async () => {
  const { auth } = setup();
  const { jar } = await signIn(auth);
  assert.equal((await auth.handle(jar.request('/auth/logout')))!.status, 405);
  const foreign = (await auth.handle(jar.request('/auth/logout', { method: 'POST', headers: { origin: 'https://evil.example' } })))!;
  assert.equal(foreign.status, 403);
  assert.deepEqual(foreign.headers.getSetCookie(), []);
});

test('on plain http (local development) the cookies drop the __Host- prefix and Secure', async () => {
  const { auth } = setup({}, { appUrl: 'http://localhost:3000', redirectUri: 'http://localhost:3000/auth/callback' });
  const res = (await auth.handle(new Request('http://localhost:3000/auth/login')))!;
  assert.match(res.headers.getSetCookie()[0]!, /^oidc_tx=[^;]+; Path=\/; Max-Age=600; HttpOnly; SameSite=Lax$/);
});

test('a session too large for a cookie drops the ID token, then the access token', async () => {
  const big = 'x'.repeat(4000);
  const { auth } = setup({ async exchange() { return tokens({ idToken: big, accessToken: big }); } });
  const { jar } = await signIn(auth);
  assert.ok(jar.cookies.get('__Host-app_session')!.length < 3900);
  const check = await auth.check(jar.request('/'));
  assert.ok(check.status === 'ok');
  assert.equal(check.accessToken, undefined);
});

/** Starts a silent sign-in, then plays the provider's answer. */
async function silentSignIn(auth: OidcAuth, answer = 'code=abc&state=st', jar = new Jar()) {
  const start = (await auth.handle(jar.request(auth.loginPath('/board?x=1', { silent: true }))))!;
  jar.apply(start.headers.getSetCookie());
  const back = (await auth.handle(jar.request(`/auth/callback?${answer}`)))!;
  jar.apply(back.headers.getSetCookie());
  return { jar, start, back };
}

const wentBackQuietly = (back: Response, jar: Jar) => {
  assert.equal(back.status, 302);
  assert.equal(back.headers.get('location'), '/board?x=1');
  assert.equal(back.headers.get('cache-control'), 'no-store');
  assert.ok(!jar.cookies.has('__Host-app_session'), 'no session is opened');
  assert.ok(!jar.cookies.has('__Host-oidc_tx'), 'the sign-in cookie is cleared');
  assert.ok(!back.headers.getSetCookie().some((c) => c.startsWith('__Host-app_session=')));
};

test('loginPath builds the silent address, and the usual one is unchanged', () => {
  const { auth } = setup();
  assert.equal(auth.loginPath(), '/auth/login');
  assert.equal(auth.loginPath('/'), '/auth/login');
  assert.equal(auth.loginPath('/board?x=1'), '/auth/login?next=%2Fboard%3Fx%3D1');
  assert.equal(auth.loginPath('/board', {}), '/auth/login?next=%2Fboard');
  assert.equal(auth.loginPath('/board?x=1', { silent: true }), '/auth/login?silent=1&next=%2Fboard%3Fx%3D1');
  assert.equal(auth.loginPath(undefined, { silent: true }), '/auth/login?silent=1');
  assert.equal(auth.loginPath('//evil.example', { silent: true }), '/auth/login?silent=1');
});

test('a silent sign-in asks the provider with prompt=none, an ordinary one does not', async () => {
  const asked: unknown[] = [];
  const { auth } = setup({
    async authorizationUrl(p) {
      asked.push(p.prompt);
      return 'https://id.example.com/authorize';
    },
  });
  await auth.handle(new Request('https://notes.example.com/auth/login?silent=1&next=/board'));
  await auth.handle(new Request('https://notes.example.com/auth/login?next=/board'));
  await auth.handle(new Request('https://notes.example.com/auth/login?silent=0'));
  assert.deepEqual(asked, ['none', undefined, undefined]);
});

test('a silent sign-in that succeeds opens a session like any other', async () => {
  const { auth } = setup();
  const { jar, back } = await silentSignIn(auth);
  assert.equal(back.status, 302);
  assert.equal(back.headers.get('location'), '/board?x=1');
  assert.ok(!jar.cookies.has('__Host-oidc_tx'));
  const check = await auth.check(jar.request('/board'));
  assert.ok(check.status === 'ok');
  assert.equal(check.user.sub, 'u-42');
});

test('a silent sign-in with nobody signed in at the provider just goes back', async () => {
  const { auth, calls } = setup();
  const { jar, back } = await silentSignIn(auth, 'error=login_required&state=st');
  wentBackQuietly(back, jar);
  assert.equal(calls.exchange.length, 0);
  const denied = await silentSignIn(auth, 'error=access_denied&state=st');
  wentBackQuietly(denied.back, denied.jar);
});

test('a silent sign-in never shows a failure: refused, unreachable, no subject, outside the groups', async () => {
  const refused = setup({ async exchange() { throw new SignInRefused('invalid_grant'); } });
  const unreachable = setup({ async exchange() { throw new TypeError('fetch failed'); } });
  const nobody = setup({ async exchange() { return tokens({ claims: { name: 'Nobody' } }); } });
  const outside = setup({}, { allowedGroups: ['family'] });
  // Even with an error page of the app's own: silent means silent.
  const withErrorPath = setup({ async exchange() { throw new SignInRefused('invalid_grant'); } }, {}, { errorPath: '/sign-in-error' });
  for (const { auth } of [refused, unreachable, nobody, outside, withErrorPath]) {
    const { jar, back } = await silentSignIn(auth);
    wentBackQuietly(back, jar);
  }
});

test('a silent sign-in goes back when the provider cannot even be asked', async () => {
  const down = { async authorizationUrl(): Promise<string> { throw new TypeError('fetch failed'); } };
  const { auth } = setup(down);
  const res = (await auth.handle(new Request('https://notes.example.com/auth/login?silent=1&next=/board')))!;
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/board');
  // An ordinary sign-in fails as before.
  await assert.rejects(setup(down).auth.handle(new Request('https://notes.example.com/auth/login?next=/board')), TypeError);
});

test('silent is a property of the sign-in under way, not of the callback address', async () => {
  const { auth } = setup();
  const jar = new Jar();
  jar.apply((await auth.handle(jar.request('/auth/login?next=/board')))!.headers.getSetCookie());
  const res = (await auth.handle(jar.request('/auth/callback?error=login_required&state=st&silent=1')))!;
  assert.equal(res.status, 400);
  assert.match(await res.text(), /login_required/);
});

test('emailVerified is true only for an explicit true, and absent without an email', async () => {
  const verifiedAs = async (claims: Record<string, unknown>) => {
    const { auth } = setup({ async exchange() { return tokens({ claims: { sub: 'u-1', ...claims } }); } });
    const { jar } = await signIn(auth);
    const check = await auth.check(jar.request('/'));
    assert.ok(check.status === 'ok');
    return check.user;
  };
  assert.equal((await verifiedAs({ email: 'ada@example.com', email_verified: true })).emailVerified, true);
  assert.equal((await verifiedAs({ email: 'ada@example.com', email_verified: false })).emailVerified, false);
  assert.equal((await verifiedAs({ email: 'ada@example.com' })).emailVerified, false);
  assert.equal((await verifiedAs({ email: 'ada@example.com', email_verified: 'true' })).emailVerified, false);
  assert.equal((await verifiedAs({ email: 'ada@example.com', email_verified: 1 })).emailVerified, false);
  const noEmail = await verifiedAs({ email_verified: true });
  assert.equal(noEmail.emailVerified, undefined);
  assert.ok(!('emailVerified' in noEmail));
});

test('emailVerified is kept by a renewal without an ID token and follows one that has it', async () => {
  const verified = { sub: 'u-42', name: 'Ada', email: 'ada@example.com', email_verified: true };
  const kept = setup({
    async exchange() { return tokens({ claims: verified }); },
    async refresh() { return { accessToken: 'at2', expiresInSeconds: 300 }; },
  });
  const { jar } = await signIn(kept.auth);
  kept.advance(301_000);
  const check = await kept.auth.check(jar.request('/'));
  assert.ok(check.status === 'ok');
  assert.equal(check.setCookies.length, 1, 'the session was renewed');
  assert.equal(check.user.emailVerified, true);
  jar.apply(check.setCookies);
  const after = await kept.auth.check(jar.request('/'));
  assert.ok(after.status === 'ok');
  assert.equal(after.user.emailVerified, true, 'and it is in the renewed cookie');

  const changed = setup({
    async exchange() { return tokens({ claims: verified }); },
    async refresh() { return tokens({ claims: { ...verified, email_verified: false } }); },
  });
  const second = await signIn(changed.auth);
  changed.advance(301_000);
  const renewed = await changed.auth.check(second.jar.request('/'));
  assert.ok(renewed.status === 'ok');
  assert.equal(renewed.user.emailVerified, false);
});

test('with errorPath, a failed sign-in is sent to the app’s own page with the code', async () => {
  const at = { errorPath: '/sign-in-error' };
  const { auth } = setup({}, {}, at);
  const jar = new Jar();
  jar.apply((await auth.handle(jar.request('/auth/login')))!.headers.getSetCookie());
  const res = (await auth.handle(jar.request('/auth/callback?error=access_denied&state=st')))!;
  assert.equal(res.status, 302);
  assert.equal(res.headers.get('location'), '/sign-in-error?error=access_denied');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  jar.apply(res.headers.getSetCookie());
  assert.ok(!jar.cookies.has('__Host-oidc_tx'), 'the sign-in cookie is cleared');
  assert.ok(!jar.cookies.has('__Host-app_session'));

  const location = async (s: ReturnType<typeof setup>) => (await signIn(s.auth)).back.headers.get('location');
  assert.equal(await location(setup({ async exchange() { throw new SignInRefused('invalid_grant'); } }, {}, at)), '/sign-in-error?error=invalid_grant');
  assert.equal(await location(setup({ async exchange() { throw new TypeError('fetch failed'); } }, {}, at)), '/sign-in-error?error=provider_unreachable');
  assert.equal(await location(setup({ async exchange() { return tokens({ claims: {} }); } }, {}, at)), '/sign-in-error?error=no_subject');
  assert.equal(await location(setup({}, { allowedGroups: ['family'] }, at)), '/sign-in-error?error=not_in_allowed_groups');
  assert.equal(await location(setup({}, {}, at)), '/board?x=1', 'a sign-in that works is untouched');
});

test('the code given to errorPath is encoded and cut at 80 characters', async () => {
  const { auth } = setup({}, {}, { errorPath: '/sign-in-error' });
  const jar = new Jar();
  jar.apply((await auth.handle(jar.request('/auth/login')))!.headers.getSetCookie());
  const odd = (await auth.handle(jar.request('/auth/callback?error=a%26b%3Dc%20%3Cd%3E&state=st')))!;
  assert.equal(odd.headers.get('location'), '/sign-in-error?error=a%26b%3Dc%20%3Cd%3E');
  jar.apply((await auth.handle(jar.request('/auth/login')))!.headers.getSetCookie());
  const long = (await auth.handle(jar.request(`/auth/callback?error=${'e'.repeat(200)}&state=st`)))!;
  assert.equal(long.headers.get('location'), `/sign-in-error?error=${'e'.repeat(80)}`);
});

test('errorPath must be a local path', () => {
  for (const errorPath of ['https://evil.example/oops', '//evil.example', '/\\evil.example', 'sign-in-error', '']) {
    assert.throws(() => setup({}, {}, { errorPath }), /errorPath/, errorPath);
  }
  assert.doesNotThrow(() => setup({}, {}, { errorPath: '/sign-in-error' }));
});

test('endSessionCookies ends the session of this app only', async () => {
  const { auth } = setup();
  const { jar } = await signIn(auth);
  const lines = auth.endSessionCookies();
  assert.deepEqual(lines, ['__Host-app_session=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax']);
  jar.apply(lines);
  assert.equal((await auth.check(jar.request('/'))).status, 'signedOut');
  const local = setup({}, { appUrl: 'http://localhost:3000', redirectUri: 'http://localhost:3000/auth/callback' });
  assert.deepEqual(local.auth.endSessionCookies(), ['app_session=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax']);
});

// --- /auth/account: the provider's own account page ---

const accountProvider = { async accountUrl() { return 'https://id.example.com/account'; } };

test('/auth/account sends to the provider’s account page, with the way back to this app', async () => {
  const { auth } = setup(accountProvider);
  const res = await auth.handle(new Request('https://notes.example.com/auth/account?next=/library?tab=2'));
  assert.equal(res!.status, 302);
  assert.equal(res!.headers.get('cache-control'), 'no-store');
  const to = new URL(res!.headers.get('location')!);
  assert.equal(to.origin + to.pathname, 'https://id.example.com/account');
  assert.equal(to.searchParams.get('back'), 'https://notes.example.com/library?tab=2');
});

test('/auth/account without next comes back to the root of the app', async () => {
  const { auth } = setup(accountProvider);
  const res = await auth.handle(new Request('https://notes.example.com/auth/account'));
  assert.equal(new URL(res!.headers.get('location')!).searchParams.get('back'), 'https://notes.example.com/');
});

test('/auth/account never carries a foreign way back', async () => {
  const { auth } = setup(accountProvider);
  for (const next of ['//evil.example', 'https://evil.example/', '/\\evil.example', 'javascript:alert(1)']) {
    const res = await auth.handle(new Request(`https://notes.example.com/auth/account?next=${encodeURIComponent(next)}`));
    assert.equal(new URL(res!.headers.get('location')!).searchParams.get('back'), 'https://notes.example.com/', next);
  }
});

test('/auth/account keeps a query the provider’s address already has', async () => {
  const { auth } = setup({ async accountUrl() { return 'https://id.example.com/realms/home/account?referrer=app'; } });
  const to = new URL((await auth.handle(new Request('https://notes.example.com/auth/account')))!.headers.get('location')!);
  assert.equal(to.searchParams.get('referrer'), 'app');
  assert.equal(to.searchParams.get('back'), 'https://notes.example.com/');
});

test('/auth/account is a 404 when the provider announces no account page, or cannot be asked', async () => {
  for (const over of [{}, { async accountUrl() { return null; } }, { async accountUrl(): Promise<string | null> { throw new Error('down'); } }]) {
    const { auth } = setup(over);
    const res = await auth.handle(new Request('https://notes.example.com/auth/account'));
    assert.equal(res!.status, 404);
  }
});

test('accountPath builds the link an app shows', () => {
  const { auth } = setup();
  assert.equal(auth.accountPath(), '/auth/account');
  assert.equal(auth.accountPath('/library?tab=2'), `/auth/account?next=${encodeURIComponent('/library?tab=2')}`);
  assert.equal(auth.accountPath('//evil.example'), '/auth/account');
});
