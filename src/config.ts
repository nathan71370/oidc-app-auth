/** Everything the package needs to know, read from environment variables. */
export interface OidcAppConfig {
  issuer: string;
  clientId: string;
  clientSecret: string;
  /** Public origin of the app, without a trailing slash. */
  appUrl: string;
  /** `<appUrl>/auth/callback` — register it at the provider. */
  redirectUri: string;
  /** `<appUrl>/` — register it at the provider as a post-logout redirect URI. */
  postLogoutRedirectUri: string;
  scopes: string;
  /** Claim holding the list of groups. */
  groupsClaim: string;
  /** Members of this group are admins of the app (and always allowed in). */
  adminGroup: string;
  /** When set, only members of these groups get a session. Null: the provider decides. */
  allowedGroups: string[] | null;
}

type Env = Record<string, string | undefined>;

const REQUIRED = ['OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET', 'APP_URL'] as const;
const LOCAL = new Set(['localhost', '127.0.0.1', '[::1]']);

function origin(name: string, value: string, originOnly: boolean): string {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error(`${name} must be an http(s) URL, got "${value}"`);
  }
  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error(`${name} must be an http(s) URL`);
  if (originOnly) {
    if (url.pathname !== '/' || url.search || url.hash) throw new Error(`${name} must be an origin, without a path (e.g. https://app.example.com)`);
    if (url.protocol === 'http:' && !LOCAL.has(url.hostname)) throw new Error(`${name} must use https (plain http is only accepted on localhost)`);
    return url.origin;
  }
  return value.replace(/\/+$/, '');
}

export function readConfig(env: Env = process.env): OidcAppConfig {
  const get = (key: string) => env[key]?.trim() || undefined;
  const missing = REQUIRED.filter((key) => !get(key));
  if (missing.length) throw new Error(`OIDC sign-in is not configured: missing ${missing.join(', ')}`);

  const appUrl = origin('APP_URL', get('APP_URL')!, true);
  const scopes = (get('OIDC_SCOPES') ?? 'openid profile email').split(/[\s,]+/).filter(Boolean);
  if (!scopes.includes('openid')) throw new Error('OIDC_SCOPES must include openid');
  const allowed = get('OIDC_ALLOWED_GROUPS')?.split(',').map((g) => g.trim()).filter(Boolean);

  return {
    issuer: origin('OIDC_ISSUER', get('OIDC_ISSUER')!, false),
    clientId: get('OIDC_CLIENT_ID')!,
    clientSecret: get('OIDC_CLIENT_SECRET')!,
    appUrl,
    redirectUri: `${appUrl}/auth/callback`,
    postLogoutRedirectUri: `${appUrl}/`,
    scopes: scopes.join(' '),
    groupsClaim: get('OIDC_GROUPS_CLAIM') ?? 'groups',
    adminGroup: get('OIDC_ADMIN_GROUP') ?? 'admin',
    allowedGroups: allowed?.length ? allowed : null,
  };
}
