import { unavailableHtml } from "./pages.js";
const USER = 'oidcUser';
const TOKEN = 'oidcAccessToken';
/** The signed-in person, or undefined on a public path visited anonymously. */
export const userOf = (c) => c.get(USER);
/** The provider's access token for this person, e.g. to call the provider's own API. */
export const accessTokenOf = (c) => c.get(TOKEN);
const unavailablePage = (c) => c.html(unavailableHtml(c.req.header('accept-language')), 503, { 'cache-control': 'no-store' });
/**
 * Mount on `*`, before the app's own routes: serves the sign-in routes, then
 * lets a request through only with a valid session (or on a public path).
 */
export function oidcAuth(auth, options = {}) {
    const isPublic = options.public ?? (() => false);
    const isApi = options.api ?? ((path) => path.startsWith('/api/'));
    return async (c, next) => {
        const own = await auth.handle(c.req.raw);
        if (own)
            return own;
        const check = await auth.check(c.req.raw);
        for (const cookie of check.setCookies)
            c.header('set-cookie', cookie, { append: true });
        if (check.status === 'ok') {
            c.set(USER, check.user);
            c.set(TOKEN, check.accessToken);
            return next();
        }
        const path = c.req.path;
        if (isPublic(path))
            return next();
        if (check.status === 'unavailable') {
            return isApi(path) ? c.json({ error: 'auth_unavailable' }, 503) : unavailablePage(c);
        }
        const url = new URL(c.req.url);
        if (isApi(path))
            return c.json({ error: 'signed_out', loginUrl: auth.loginPath() }, 401);
        if (c.req.method !== 'GET' && c.req.method !== 'HEAD')
            return c.json({ error: 'signed_out', loginUrl: auth.loginPath() }, 401);
        return c.redirect(auth.loginPath(url.pathname + url.search), 302);
    };
}
