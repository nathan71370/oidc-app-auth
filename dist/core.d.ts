import type { OidcAppConfig } from './config.ts';
import { type Provider } from './provider.ts';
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
{
    status: 'ok';
    user: User;
    accessToken?: string;
    setCookies: string[];
} | {
    status: 'signedOut';
    setCookies: string[];
}
/** The provider could not be asked: let nobody in, sign nobody out. */
 | {
    status: 'unavailable';
    setCookies: string[];
};
export interface OidcAuth {
    config: OidcAppConfig;
    /** Serves `/auth/login`, `/auth/callback` and `/auth/logout`; null for any other path. */
    handle(request: Request): Promise<Response | null>;
    /** Who is making this request. */
    check(request: Request): Promise<SessionCheck>;
    /**
     * Address that signs in and comes back to `next` (a path of this app). With `silent`, the
     * provider shows nothing: the person comes back signed in, or simply comes back.
     */
    loginPath(next?: string, options?: {
        silent?: boolean;
    }): string;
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
export declare function createOidcAuth(options: OidcAuthOptions): OidcAuth;
