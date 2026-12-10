import type { Context, MiddlewareHandler } from 'hono';
import type { OidcAuth, User } from './core.ts';
export interface HonoAuthOptions {
    /** Paths served without a session (the person is still known when signed in). */
    public?: (path: string) => boolean;
    /** Paths answered in JSON (401/503) instead of a redirect or a page. Default: under `/api/`. */
    api?: (path: string) => boolean;
}
/** The signed-in person, or undefined on a public path visited anonymously. */
export declare const userOf: (c: Context) => User | undefined;
/** The provider's access token for this person, e.g. to call the provider's own API. */
export declare const accessTokenOf: (c: Context) => string | undefined;
/**
 * Mount on `*`, before the app's own routes: serves the sign-in routes, then
 * lets a request through only with a valid session (or on a public path).
 */
export declare function oidcAuth(auth: OidcAuth, options?: HonoAuthOptions): MiddlewareHandler;
