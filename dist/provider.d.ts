import type { OidcAppConfig } from './config.ts';
export interface TokenSet {
    accessToken: string;
    expiresInSeconds: number;
    refreshToken?: string;
    idToken?: string;
    /** Verified claims of the ID token, when there is one. */
    claims?: Record<string, unknown>;
}
/** The provider said no to this sign-in (bad code, failed check…). */
export declare class SignInRefused extends Error {
    code: string;
    constructor(code: string);
}
/** The provider no longer accepts the refresh token: the session is over. */
export declare class GrantRefused extends Error {
    constructor();
}
/**
 * What the core needs from an OpenID Connect provider. The real one is built
 * on `openid-client`; tests pass their own.
 */
export interface Provider {
    newSecrets(): Promise<{
        state: string;
        nonce: string;
        codeVerifier: string;
        codeChallenge: string;
    }>;
    /** `prompt: 'none'` asks for an answer without showing anything: signed in already, or an error. */
    authorizationUrl(p: {
        redirectUri: string;
        scope: string;
        state: string;
        nonce: string;
        codeChallenge: string;
        prompt?: 'none';
    }): Promise<string>;
    /** Throws SignInRefused when the answer fails a check; anything else means "could not ask". */
    exchange(callbackUrl: URL, checks: {
        redirectUri: string;
        state: string;
        nonce: string;
        codeVerifier: string;
    }): Promise<TokenSet>;
    /** Throws GrantRefused on `invalid_grant`; anything else means "could not ask". */
    refresh(refreshToken: string): Promise<TokenSet>;
    endSessionUrl(p: {
        idToken?: string;
        postLogoutRedirectUri: string;
    }): Promise<string | null>;
}
/** The provider at `config.issuer`. Its metadata is read on first use and kept. */
export declare function openidProvider(config: OidcAppConfig): Provider;
