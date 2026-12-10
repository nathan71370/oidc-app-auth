import { hkdfSync } from 'node:crypto';
import { EncryptJWT, jwtDecrypt } from 'jose';
/**
 * Cookies are encrypted with a key derived from the client secret: nothing
 * else to configure, and rotating the secret ends every session. `purpose`
 * separates the keys, so a sign-in cookie can never pass for a session.
 */
export function sealer(clientSecret, purpose) {
    const key = new Uint8Array(hkdfSync('sha256', clientSecret, 'oidc-app-auth', purpose, 32));
    return {
        async seal(payload, expiresAtSeconds) {
            return new EncryptJWT(payload)
                .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
                .setExpirationTime(expiresAtSeconds)
                .encrypt(key);
        },
        /** The payload, or null for anything that is not a valid, unexpired value of ours. */
        async open(value, nowSeconds) {
            if (!value)
                return null;
            try {
                const { payload } = await jwtDecrypt(value, key, {
                    keyManagementAlgorithms: ['dir'],
                    contentEncryptionAlgorithms: ['A256GCM'],
                    currentDate: new Date(nowSeconds * 1000),
                });
                return payload;
            }
            catch {
                return null;
            }
        },
    };
}
