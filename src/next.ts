import { NextResponse } from 'next/server.js';
import type { OidcAuth, SessionCheck } from './core.ts';
import { cookieHeaderAfter, unavailableHtml } from './pages.ts';

export interface NextAuthOptions {
  /** Paths served without a session. */
  public?: (path: string) => boolean;
  /** Paths answered in JSON (401/503) instead of a redirect or a page. Default: under `/api/`. */
  api?: (path: string) => boolean;
}

// Inside a container the request URL names the listening address, not the public one.
const publicRequest = (auth: OidcAuth, request: Request): Request => {
  const url = new URL(request.url);
  return new Request(new URL(url.pathname + url.search, auth.config.appUrl), { method: request.method, headers: request.headers });
};

/**
 * The body of `proxy.ts`: serves the sign-in routes, renews the session (a server component
 * cannot write cookies, so it has to happen here) and keeps signed-out visitors out.
 * The matcher must cover every path that reads the session, API routes included.
 */
export function oidcProxy(auth: OidcAuth, options: NextAuthOptions = {}): (request: Request) => Promise<Response> {
  const isPublic = options.public ?? (() => false);
  const isApi = options.api ?? ((path: string) => path.startsWith('/api/'));

  return async (incoming) => {
    const request = publicRequest(auth, incoming);
    const own = await auth.handle(request);
    if (own) {
      // Next refuses a relative `Location` from the proxy; the core answers with local paths.
      const location = own.headers.get('location');
      if (!location?.startsWith('/')) return own;
      const headers = new Headers(own.headers);
      headers.set('location', new URL(location, auth.config.appUrl).href);
      return new Response(own.body, { status: own.status, headers });
    }

    const check = await auth.check(request);
    const withCookies = <T extends Response>(response: T): T => {
      for (const cookie of check.setCookies) response.headers.append('set-cookie', cookie);
      return response;
    };
    const url = new URL(request.url);
    const path = url.pathname;

    if (check.status === 'ok' || isPublic(path)) {
      if (check.setCookies.length === 0) return NextResponse.next();
      // The page rendered for this very request must read the renewed session, not the old one.
      const headers = new Headers(incoming.headers);
      const cookie = cookieHeaderAfter(incoming.headers.get('cookie'), check.setCookies);
      if (cookie) headers.set('cookie', cookie);
      else headers.delete('cookie');
      return withCookies(NextResponse.next({ request: { headers } }));
    }
    const noStore = { 'cache-control': 'no-store' };
    if (check.status === 'unavailable') {
      if (isApi(path)) return NextResponse.json({ error: 'auth_unavailable' }, { status: 503, headers: noStore });
      return new Response(unavailableHtml(request.headers.get('accept-language')), { status: 503, headers: { 'content-type': 'text/html; charset=utf-8', ...noStore } });
    }
    if (isApi(path) || (request.method !== 'GET' && request.method !== 'HEAD')) {
      return withCookies(NextResponse.json({ error: 'signed_out', loginUrl: auth.loginPath() }, { status: 401, headers: noStore }));
    }
    return withCookies(NextResponse.redirect(new URL(auth.loginPath(path + url.search), auth.config.appUrl), { status: 302, headers: noStore }));
  };
}

/**
 * Who is behind the current request, in a server component, a route handler or a server
 * action. Never renews anything by itself: `oidcProxy` did, just before, for the same request.
 */
export async function currentSession(auth: OidcAuth): Promise<SessionCheck> {
  const { headers } = await import('next/headers.js');
  const cookie = (await headers()).get('cookie') ?? '';
  return auth.check(new Request(auth.config.appUrl, { headers: { cookie } }));
}
