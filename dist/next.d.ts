import type { OidcAuth, SessionCheck } from './core.ts';
export interface NextAuthOptions {
    /** Paths served without a session. */
    public?: (path: string) => boolean;
    /** Paths answered in JSON (401/503) instead of a redirect or a page. Default: under `/api/`. */
    api?: (path: string) => boolean;
}
/**
 * The body of `proxy.ts`: serves the sign-in routes, renews the session (a server component
 * cannot write cookies, so it has to happen here) and keeps signed-out visitors out.
 * The matcher must cover every path that reads the session, API routes included.
 */
export declare function oidcProxy(auth: OidcAuth, options?: NextAuthOptions): (request: Request) => Promise<Response>;
/**
 * Who is behind the current request, in a server component, a route handler or a server
 * action. Never renews anything by itself: `oidcProxy` did, just before, for the same request.
 */
export declare function currentSession(auth: OidcAuth): Promise<SessionCheck>;
