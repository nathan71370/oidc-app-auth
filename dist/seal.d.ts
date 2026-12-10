/**
 * Cookies are encrypted with a key derived from the client secret: nothing
 * else to configure, and rotating the secret ends every session. `purpose`
 * separates the keys, so a sign-in cookie can never pass for a session.
 */
export declare function sealer(clientSecret: string, purpose: string): {
    seal(payload: Record<string, unknown>, expiresAtSeconds: number): Promise<string>;
    /** The payload, or null for anything that is not a valid, unexpired value of ours. */
    open(value: string | undefined, nowSeconds: number): Promise<Record<string, unknown> | null>;
};
