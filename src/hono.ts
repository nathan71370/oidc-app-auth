import type { Context, MiddlewareHandler } from 'hono';
import type { OidcAuth, User } from './core.ts';
import { unavailableHtml } from './pages.ts';

export interface HonoAuthOptions {
  /** Paths served without a session (the person is still known when signed in). */
  public?: (path: string) => boolean;
  /** Paths answered in JSON (401/503) instead of a redirect or a page. Default: under `/api/`. */
  api?: (path: string) => boolean;
}

const USER = 'oidcUser';
const TOKEN = 'oidcAccessToken';

/** The signed-in person, or undefined on a public path visited anonymously. */
export const userOf = (c: Context): User | undefined => c.get(USER as never) as User | undefined;

/** The provider's access token for this person, e.g. to call the provider's own API. */
export const accessTokenOf = (c: Context): string | undefined => c.get(TOKEN as never) as string | undefined;

const unavailablePage = (c: Context): Response => c.html(unavailableHtml(c.req.header('accept-language')), 503, { 'cache-control': 'no-store' });

/**
 * Mount on `*`, before the app's own routes: serves the sign-in routes, then
 * lets a request through only with a valid session (or on a public path).
 */
export function oidcAuth(auth: OidcAuth, options: HonoAuthOptions = {}): MiddlewareHandler {
  const isPublic = options.public ?? (() => false);
  const isApi = options.api ?? ((path: string) => path.startsWith('/api/'));

  return async (c, next) => {
    const own = await auth.handle(c.req.raw);
    if (own) return own;

    const check = await auth.check(c.req.raw);
    for (const cookie of check.setCookies) c.header('set-cookie', cookie, { append: true });

    if (check.status === 'ok') {
      c.set(USER as never, check.user as never);
      c.set(TOKEN as never, check.accessToken as never);
      return next();
    }
    const path = c.req.path;
    if (isPublic(path)) return next();

    if (check.status === 'unavailable') {
      return isApi(path) ? c.json({ error: 'auth_unavailable' }, 503) : unavailablePage(c);
    }
    const url = new URL(c.req.url);
    if (isApi(path)) return c.json({ error: 'signed_out', loginUrl: auth.loginPath() }, 401);
    if (c.req.method !== 'GET' && c.req.method !== 'HEAD') return c.json({ error: 'signed_out', loginUrl: auth.loginPath() }, 401);
    return c.redirect(auth.loginPath(url.pathname + url.search), 302);
  };
}
