import type { OidcAppConfig } from './config.ts';
import { type Provider } from './provider.ts';
export interface User {
    /** Stable identifier of the person at the provider. */
    sub: string;
    name: string;
    email?: string;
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
    /** Address that signs in and comes back to `next` (a path of this app). */
    loginPath(next?: string): string;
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
}
export declare function createOidcAuth(options: OidcAuthOptions): OidcAuth;
