const USER = 'oidcUser';
const TOKEN = 'oidcAccessToken';
/** The signed-in person, or undefined on a public path visited anonymously. */
export const userOf = (c) => c.get(USER);
/** The provider's access token for this person, e.g. to call the provider's own API. */
export const accessTokenOf = (c) => c.get(TOKEN);
function unavailablePage(c) {
    const fr = /^fr\b/i.test(c.req.header('accept-language') ?? '');
    const html = `<!doctype html><html lang="${fr ? 'fr' : 'en'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${fr ? 'Indisponible' : 'Unavailable'}</title>
<style>:root{color-scheme:light dark}body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:Canvas;color:CanvasText}main{padding:32px;max-width:420px}h1{font-size:1.6rem;margin:0 0 12px}p{line-height:1.5;margin:0;opacity:.75}a{display:inline-block;margin-top:20px;padding:10px 20px;border-radius:10px;background:CanvasText;color:Canvas;font-weight:600;text-decoration:none}</style></head>
<body><main><h1>${fr ? 'Connexion indisponible' : 'Sign-in unavailable'}</h1><p>${fr ? 'Le service d’identité ne répond pas. Réessaie dans un instant.' : 'The identity service is not responding. Try again in a moment.'}</p><a href="">${fr ? 'Réessayer' : 'Try again'}</a></main></body></html>`;
    return c.html(html, 503, { 'cache-control': 'no-store' });
}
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
