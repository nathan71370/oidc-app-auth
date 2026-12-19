import * as oidc from 'openid-client';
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
export class SignInRefused extends Error {
  code: string;
  constructor(code: string) {
    super(`sign-in refused: ${code}`);
    this.code = code;
  }
}

/** The provider no longer accepts the refresh token: the session is over. */
export class GrantRefused extends Error {
  constructor() {
    super('refresh token refused');
  }
}

/**
 * What the core needs from an OpenID Connect provider. The real one is built
 * on `openid-client`; tests pass their own.
 */
export interface Provider {
  newSecrets(): Promise<{ state: string; nonce: string; codeVerifier: string; codeChallenge: string }>;
  /** `prompt: 'none'` asks for an answer without showing anything: signed in already, or an error. */
  authorizationUrl(p: { redirectUri: string; scope: string; state: string; nonce: string; codeChallenge: string; prompt?: 'none' }): Promise<string>;
  /** Throws SignInRefused when the answer fails a check; anything else means "could not ask". */
  exchange(callbackUrl: URL, checks: { redirectUri: string; state: string; nonce: string; codeVerifier: string }): Promise<TokenSet>;
  /** Throws GrantRefused on `invalid_grant`; anything else means "could not ask". */
  refresh(refreshToken: string): Promise<TokenSet>;
  endSessionUrl(p: { idToken?: string; postLogoutRedirectUri: string }): Promise<string | null>;
  /**
   * The page where a signed-in person manages their own account at the provider, or null when
   * it announces none. Optional: a provider written before this existed simply has no such page.
   */
  accountUrl?(): Promise<string | null>;
}

/**
 * The `account_endpoint` of a provider's metadata, when it can be trusted as a link target.
 * The field is not part of OpenID Connect Discovery: providers that have such a page may
 * announce it, the others do not. Kept only when it is on the issuer's own origin, so the
 * metadata cannot turn `/auth/account` into a redirect to somewhere else.
 */
export function accountEndpoint(metadata: Record<string, unknown>, issuer: string): string | null {
  const raw = metadata.account_endpoint;
  if (typeof raw !== 'string' || raw === '') return null;
  let url: URL;
  let home: URL;
  try {
    url = new URL(raw);
    home = new URL(issuer);
  } catch {
    return null;
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
  if (url.username || url.password) return null;
  return url.origin === home.origin ? url.href : null;
}

type Tokens = oidc.TokenEndpointResponse & oidc.TokenEndpointResponseHelpers;

function toTokenSet(tokens: Tokens): TokenSet {
  return {
    accessToken: tokens.access_token,
    expiresInSeconds: typeof tokens.expires_in === 'number' && tokens.expires_in > 0 ? tokens.expires_in : 3600,
    refreshToken: tokens.refresh_token,
    idToken: tokens.id_token,
    claims: tokens.claims() as Record<string, unknown> | undefined,
  };
}

/** `error` of an OAuth error answer, whichever class carries it. */
function oauthError(err: unknown): string | null {
  if (err instanceof oidc.ResponseBodyError || err instanceof oidc.AuthorizationResponseError) return err.error;
  return null;
}

/** The provider at `config.issuer`. Its metadata is read on first use and kept. */
export function openidProvider(config: OidcAppConfig): Provider {
  let discovered: Promise<oidc.Configuration> | null = null;
  const server = () => {
    discovered ??= oidc
      .discovery(new URL(config.issuer), config.clientId, config.clientSecret, undefined, {
        // Plain http is refused by the library; a provider on localhost needs it.
        execute: config.issuer.startsWith('http://') ? [oidc.allowInsecureRequests] : [],
      })
      .catch((err) => {
        discovered = null; // try again next time rather than staying broken
        throw err;
      });
    return discovered;
  };

  return {
    async newSecrets() {
      const codeVerifier = oidc.randomPKCECodeVerifier();
      return {
        state: oidc.randomState(),
        nonce: oidc.randomNonce(),
        codeVerifier,
        codeChallenge: await oidc.calculatePKCECodeChallenge(codeVerifier),
      };
    },
    async authorizationUrl(p) {
      return oidc
        .buildAuthorizationUrl(await server(), {
          redirect_uri: p.redirectUri,
          scope: p.scope,
          state: p.state,
          nonce: p.nonce,
          code_challenge: p.codeChallenge,
          code_challenge_method: 'S256',
          ...(p.prompt ? { prompt: p.prompt } : {}),
        })
        .toString();
    },
    async exchange(callbackUrl, checks) {
      const configuration = await server();
      try {
        return toTokenSet(
          await oidc.authorizationCodeGrant(configuration, callbackUrl, {
            expectedState: checks.state,
            expectedNonce: checks.nonce,
            pkceCodeVerifier: checks.codeVerifier,
            idTokenExpected: true,
          }),
        );
      } catch (err) {
        const code = oauthError(err);
        if (code) throw new SignInRefused(code);
        // A failed validation (state, nonce, issuer, signature) is a refusal too.
        if (err instanceof oidc.ClientError) throw new SignInRefused('invalid_response');
        throw err;
      }
    },
    async refresh(refreshToken) {
      try {
        return toTokenSet(await oidc.refreshTokenGrant(await server(), refreshToken));
      } catch (err) {
        if (oauthError(err) === 'invalid_grant') throw new GrantRefused();
        throw err;
      }
    },
    async accountUrl() {
      return accountEndpoint((await server()).serverMetadata() as Record<string, unknown>, config.issuer);
    },
    async endSessionUrl(p) {
      const configuration = await server();
      if (!configuration.serverMetadata().end_session_endpoint) return null;
      return oidc
        .buildEndSessionUrl(configuration, {
          post_logout_redirect_uri: p.postLogoutRedirectUri,
          ...(p.idToken ? { id_token_hint: p.idToken } : {}),
        })
        .toString();
    },
  };
}
