import type { OidcAppConfig } from './config.ts';
import { GrantRefused, openidProvider, SignInRefused, type Provider, type TokenSet } from './provider.ts';
import { sealer } from './seal.ts';

export interface User {
  /** Stable identifier of the person at the provider. */
  sub: string;
  name: string;
  email?: string;
  /** Whether the provider vouches for `email` (`email_verified` exactly `true`); undefined without an email. */
  emailVerified?: boolean;
  picture?: string;
  groups: string[];
  isAdmin: boolean;
}

export type SessionCheck =
  /** `setCookies` must be sent with the response: it carries a renewed session. */
  | { status: 'ok'; user: User; accessToken?: string; setCookies: string[] }
  | { status: 'signedOut'; setCookies: string[] }
  /** The provider could not be asked: let nobody in, sign nobody out. */
  | { status: 'unavailable'; setCookies: string[] };

export interface OidcAuth {
  config: OidcAppConfig;
  /** Serves `/auth/login`, `/auth/callback`, `/auth/logout` and `/auth/account`; null for any other path. */
  handle(request: Request): Promise<Response | null>;
  /** Who is making this request. */
  check(request: Request): Promise<SessionCheck>;
  /**
   * Address that signs in and comes back to `next` (a path of this app). With `silent`, the
   * provider shows nothing: the person comes back signed in, or simply comes back.
   */
  loginPath(next?: string, options?: { silent?: boolean }): string;
  /**
   * Address of the provider's account page for the signed-in person (profile, sign-in methods),
   * coming back to `next` (a path of this app). A 404 when the provider announces no such page.
   */
  accountPath(next?: string): string;
  /**
   * The `Set-Cookie` line(s) that end this app's own session, without contacting the provider:
   * for an app that must refuse a signed-in person after the fact.
   */
  endSessionCookies(): string[];
}

export interface OidcAuthOptions {
  config: OidcAppConfig;
  /** Defaults to the provider at `config.issuer`. */
  provider?: Provider;
  now?: () => number;
  /** How long a session may live between sign-ins, in seconds. Default: 30 days. */
  sessionMaxAge?: number;
  /** Name shown on the error pages. */
  appName?: string;
  /**
   * A page of this app (a local path such as `/sign-in-error`) that replaces the built-in
   * error page: a failed sign-in is redirected to `<errorPath>?error=<code>`.
   */
  errorPath?: string;
}

interface Session {
  user: User;
  /** Access token expiry, seconds since the epoch (`exp` itself is the cookie's own). */
  ate: number;
  at?: string;
  rt?: string;
  it?: string;
}

const TX_MAX_AGE = 600;
const COOKIE_LIMIT = 3900;
/** How long the answer to a renewal is reused for requests still carrying the old cookie. */
const RENEWAL_REUSE_MS = 30_000;

// One leading slash, no backslash or control character: stays on this site.
const localPath = (path: string | null | undefined): string =>
  path && /^\/(?![/\\])/.test(path) && !/[\u0000-\u001f\u007f\\]/.test(path) ? path : '/';

function readCookie(request: Request, name: string): string | undefined {
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0 && part.slice(0, eq).trim() === name) return part.slice(eq + 1).trim();
  }
  return undefined;
}

const escapeHtml = (s: string): string =>
  s.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]!);

const text = (value: unknown): string | undefined => (typeof value === 'string' && value.trim() ? value.trim() : undefined);

export function createOidcAuth(options: OidcAuthOptions): OidcAuth {
  const { config } = options;
  const provider = options.provider ?? openidProvider(config);
  const now = options.now ?? Date.now;
  const sessionMaxAge = options.sessionMaxAge ?? 30 * 24 * 3600;
  const secure = config.appUrl.startsWith('https://');
  const prefix = secure ? '__Host-' : '';
  const SESSION = `${prefix}app_session`;
  const TX = `${prefix}oidc_tx`;
  const sessions = sealer(config.clientSecret, 'session');
  const transactions = sealer(config.clientSecret, 'sign-in');
  const seconds = () => Math.floor(now() / 1000);
  const { errorPath } = options;
  if (errorPath !== undefined && localPath(errorPath) !== errorPath) {
    throw new Error('oidc-app-auth: errorPath must be a local path such as /sign-in-error');
  }

  const cookie = (name: string, value: string, maxAge: number) =>
    `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly${secure ? '; Secure' : ''}; SameSite=Lax`;
  const clear = (name: string) => cookie(name, '', 0);

  function userFrom(claims: Record<string, unknown>): User | null {
    const sub = text(claims.sub);
    if (!sub) return null;
    const rawGroups = claims[config.groupsClaim];
    const groups = Array.isArray(rawGroups) ? rawGroups.filter((g): g is string => typeof g === 'string') : [];
    const email = text(claims.email);
    return {
      sub,
      name: text(claims.name) ?? text(claims.preferred_username) ?? text(claims.nickname) ?? email?.split('@')[0] ?? sub,
      email,
      // Only an explicit `true` counts: a missing or oddly typed claim proves nothing.
      ...(email ? { emailVerified: claims.email_verified === true } : {}),
      picture: text(claims.picture),
      groups,
      isAdmin: groups.includes(config.adminGroup),
    };
  }

  const allowed = (user: User): boolean =>
    config.allowedGroups === null || user.isAdmin || user.groups.some((g) => config.allowedGroups!.includes(g));

  /** The session cookie; tokens are dropped, biggest loss last, when it would not fit. */
  async function sessionCookie(session: Session): Promise<string> {
    const expires = seconds() + sessionMaxAge;
    for (const drop of [[], ['it'], ['it', 'at']] as (keyof Session)[][]) {
      const slim = { ...session };
      for (const key of drop) delete slim[key];
      const value = await sessions.seal(slim as unknown as Record<string, unknown>, expires);
      if (value.length <= COOKIE_LIMIT || drop.length === 2) return cookie(SESSION, value, sessionMaxAge);
    }
    throw new Error('unreachable');
  }

  function sessionFrom(tokens: TokenSet, previous?: Session): Session | null {
    const user = tokens.claims ? userFrom(tokens.claims) : (previous?.user ?? null);
    if (!user) return null;
    // A renewal must speak about the same person.
    if (previous && user.sub !== previous.user.sub) return null;
    return {
      user,
      ate: seconds() + tokens.expiresInSeconds,
      at: tokens.accessToken,
      rt: tokens.refreshToken ?? previous?.rt,
      it: tokens.idToken ?? previous?.it,
    };
  }

  // Requests arriving together carry the same refresh token: ask once, and
  // let the ones a moment behind reuse the answer instead of replaying a
  // token the provider has already rotated.
  const renewals = new Map<string, Promise<TokenSet>>();
  function renew(refreshToken: string): Promise<TokenSet> {
    let pending = renewals.get(refreshToken);
    if (!pending) {
      pending = provider.refresh(refreshToken);
      renewals.set(refreshToken, pending);
      const forget = () => renewals.delete(refreshToken);
      pending.then(() => setTimeout(forget, RENEWAL_REUSE_MS).unref?.(), forget);
    }
    return pending;
  }

  function errorPage(request: Request, status: number, code: string): Response {
    if (errorPath) return redirect(`${errorPath}?error=${encodeURIComponent(code.slice(0, 80))}`, 302, [clear(TX)]);
    const fr = /^fr\b/i.test(request.headers.get('accept-language') ?? '');
    const denied = status === 403;
    const title = denied ? (fr ? 'Accès refusé' : 'Access denied') : fr ? 'Connexion impossible' : 'Sign-in failed';
    const lead = denied
      ? fr ? 'Ton compte n’a pas accès à cette application.' : 'Your account does not have access to this application.'
      : fr ? 'La connexion n’a pas abouti. Rien n’a été modifié.' : 'The sign-in did not go through. Nothing was changed.';
    const app = options.appName ? ` — ${escapeHtml(options.appName)}` : '';
    const html = `<!doctype html><html lang="${fr ? 'fr' : 'en'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${title}${app}</title>
<style>:root{color-scheme:light dark}body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:Canvas;color:CanvasText}main{padding:32px;max-width:420px}h1{font-size:1.6rem;margin:0 0 12px}p{line-height:1.5;margin:0 0 8px;opacity:.75}code{font-size:.85em}a{display:inline-block;margin-top:20px;padding:10px 20px;border-radius:10px;background:CanvasText;color:Canvas;font-weight:600;text-decoration:none}</style></head>
<body><main><h1>${title}</h1><p>${lead}</p><p><code>${escapeHtml(code.slice(0, 80))}</code></p><a href="/auth/login">${fr ? 'Réessayer' : 'Try again'}</a></main></body></html>`;
    return new Response(html, {
      status,
      headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'set-cookie': clear(TX) },
    });
  }

  function redirect(location: string, status: 302 | 303, cookies: string[]): Response {
    const headers = new Headers({ location, 'cache-control': 'no-store' });
    for (const c of cookies) headers.append('set-cookie', c);
    return new Response(null, { status, headers });
  }

  async function login(url: URL): Promise<Response> {
    const next = localPath(url.searchParams.get('next'));
    const silent = url.searchParams.get('silent') === '1';
    const secrets = await provider.newSecrets();
    const tx = await transactions.seal(
      { state: secrets.state, nonce: secrets.nonce, verifier: secrets.codeVerifier, next, ...(silent ? { silent: true } : {}) },
      seconds() + TX_MAX_AGE,
    );
    let to: string;
    try {
      to = await provider.authorizationUrl({
        redirectUri: config.redirectUri,
        scope: config.scopes,
        state: secrets.state,
        nonce: secrets.nonce,
        codeChallenge: secrets.codeChallenge,
        ...(silent ? { prompt: 'none' as const } : {}),
      });
    } catch (err) {
      if (!silent) throw err;
      // A silent sign-in never shows a failure, not even a provider that is down.
      console.error('[oidc-app-auth] the provider could not be reached for a silent sign-in:', err);
      return redirect(next, 302, [clear(TX)]);
    }
    return redirect(to, 302, [cookie(TX, tx, TX_MAX_AGE)]);
  }

  async function callback(request: Request, url: URL): Promise<Response> {
    const tx = await transactions.open(readCookie(request, TX), seconds());
    // No sign-in under way (cookie expired, link opened twice): start again.
    if (!tx) return redirect('/auth/login', 302, []);
    // A silent sign-in that fails, for whatever reason, just goes back where it came from:
    // no page, no session. `login_required` is the ordinary case (nobody signed in there).
    const fail = (status: number, code: string): Response =>
      tx.silent === true ? redirect(localPath(String(tx.next)), 302, [clear(TX)]) : errorPage(request, status, code);
    const error = url.searchParams.get('error');
    if (error) return fail(error === 'access_denied' ? 403 : 400, error);

    let tokens: TokenSet;
    try {
      // The provider is told the public address, whatever the proxy shows us.
      tokens = await provider.exchange(new URL(`${config.redirectUri}${url.search}`), {
        redirectUri: config.redirectUri,
        state: String(tx.state),
        nonce: String(tx.nonce),
        codeVerifier: String(tx.verifier),
      });
    } catch (err) {
      if (err instanceof SignInRefused) return fail(400, err.code);
      console.error('[oidc-app-auth] the provider could not be reached during sign-in:', err);
      return fail(502, 'provider_unreachable');
    }
    const session = sessionFrom(tokens);
    if (!session) return fail(400, 'no_subject');
    if (!allowed(session.user)) return fail(403, 'not_in_allowed_groups');
    return redirect(localPath(String(tx.next)), 302, [await sessionCookie(session), clear(TX)]);
  }

  async function logout(request: Request): Promise<Response> {
    if (request.method !== 'POST') return new Response(null, { status: 405, headers: { allow: 'POST' } });
    const origin = request.headers.get('origin');
    if (origin && origin !== config.appUrl) return new Response(null, { status: 403 });
    const session = (await sessions.open(readCookie(request, SESSION), seconds())) as Session | null;
    let to: string | null = null;
    try {
      to = await provider.endSessionUrl({ idToken: session?.it, postLogoutRedirectUri: config.postLogoutRedirectUri });
    } catch (err) {
      console.error('[oidc-app-auth] sign-out: the provider could not be reached, local session ended only:', err);
    }
    return redirect(to ?? '/', 303, [clear(SESSION)]);
  }

  async function account(url: URL): Promise<Response> {
    let to: string | null = null;
    try {
      to = (await provider.accountUrl?.()) ?? null;
    } catch (err) {
      console.error('[oidc-app-auth] account page: the provider could not be reached:', err);
    }
    if (!to) return new Response(null, { status: 404, headers: { 'cache-control': 'no-store' } });
    const target = new URL(to);
    // Where the provider's page links back to: always this app, never a value taken as is.
    target.searchParams.set('back', new URL(localPath(url.searchParams.get('next')), config.appUrl).href);
    return redirect(target.href, 302, []);
  }

  return {
    config,
    loginPath(next, pathOptions) {
      const query = [
        ...(pathOptions?.silent ? ['silent=1'] : []),
        ...(next && localPath(next) !== '/' ? [`next=${encodeURIComponent(localPath(next))}`] : []),
      ];
      return query.length ? `/auth/login?${query.join('&')}` : '/auth/login';
    },
    endSessionCookies: () => [clear(SESSION)],
    accountPath(next) {
      return next && localPath(next) !== '/' ? `/auth/account?next=${encodeURIComponent(localPath(next))}` : '/auth/account';
    },

    async handle(request) {
      const url = new URL(request.url);
      if (url.pathname === '/auth/login') return login(url);
      if (url.pathname === '/auth/callback') return callback(request, url);
      if (url.pathname === '/auth/logout') return logout(request);
      if (url.pathname === '/auth/account') return account(url);
      return null;
    },

    async check(request) {
      const raw = readCookie(request, SESSION);
      if (!raw) return { status: 'signedOut', setCookies: [] };
      const session = (await sessions.open(raw, seconds())) as Session | null;
      const over: SessionCheck = { status: 'signedOut', setCookies: [clear(SESSION)] };
      if (!session?.user?.sub) return over;
      if (!allowed(session.user)) return over;
      if (session.ate > seconds()) return { status: 'ok', user: session.user, accessToken: session.at, setCookies: [] };
      if (!session.rt) return over;

      let tokens: TokenSet;
      try {
        tokens = await renew(session.rt);
      } catch (err) {
        if (err instanceof GrantRefused) return over;
        console.error('[oidc-app-auth] the provider could not be reached to renew a session:', err);
        return { status: 'unavailable', setCookies: [] };
      }
      const renewed = sessionFrom(tokens, session);
      if (!renewed || !allowed(renewed.user)) return over;
      return { status: 'ok', user: renewed.user, accessToken: renewed.at, setCookies: [await sessionCookie(renewed)] };
    },
  };
}
