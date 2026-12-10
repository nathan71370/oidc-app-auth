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
export declare function readConfig(env?: Env): OidcAppConfig;
export {};
