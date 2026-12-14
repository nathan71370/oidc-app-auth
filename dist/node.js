import { unavailableHtml } from './pages.js';
/** The request as the package reads it: public address, method and headers (bodies are never read). */
export function toRequest(auth, req) {
    const headers = new Headers();
    for (const [name, value] of Object.entries(req.headers)) {
        if (value === undefined)
            continue;
        headers.set(name, Array.isArray(value) ? value.join(name === 'cookie' ? '; ' : ', ') : value);
    }
    // One leading slash only: `//host/path` would be read as another origin.
    const path = `/${(req.url ?? '/').replace(/^\/+/, '')}`;
    return new Request(new URL(path, auth.config.appUrl), { method: req.method ?? 'GET', headers });
}
/** Who is behind a request that has no response to write cookies on (a WebSocket upgrade). */
export const checkNode = (auth, req) => auth.check(toRequest(auth, req));
async function send(res, response) {
    res.statusCode = response.status;
    response.headers.forEach((value, name) => {
        if (name !== 'set-cookie')
            res.setHeader(name, value);
    });
    for (const cookie of response.headers.getSetCookie())
        res.appendHeader('set-cookie', cookie);
    res.end(Buffer.from(await response.arrayBuffer()));
}
const json = (res, status, body) => {
    res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
    res.end(JSON.stringify(body));
};
/**
 * For a plain `node:http` server. Call it first in the request listener: it serves the
 * sign-in routes and answers itself when the visitor may not go on (then it returns null).
 * Otherwise it returns who is there and the listener carries on.
 */
export function nodeAuth(auth, options = {}) {
    const isPublic = options.public ?? (() => false);
    const isApi = options.api ?? ((path) => path.startsWith('/api/'));
    return async (req, res) => {
        const request = toRequest(auth, req);
        const own = await auth.handle(request);
        if (own) {
            await send(res, own);
            return null;
        }
        const check = await auth.check(request);
        for (const cookie of check.setCookies)
            res.appendHeader('set-cookie', cookie);
        if (check.status === 'ok')
            return { user: check.user, accessToken: check.accessToken };
        const url = new URL(request.url);
        const path = url.pathname;
        if (isPublic(path))
            return {};
        if (check.status === 'unavailable') {
            if (isApi(path))
                json(res, 503, { error: 'auth_unavailable' });
            else {
                res.writeHead(503, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
                res.end(unavailableHtml(request.headers.get('accept-language')));
            }
            return null;
        }
        if (isApi(path) || (request.method !== 'GET' && request.method !== 'HEAD'))
            json(res, 401, { error: 'signed_out', loginUrl: auth.loginPath() });
        else {
            res.writeHead(302, { location: auth.loginPath(path + url.search), 'cache-control': 'no-store' });
            res.end();
        }
        return null;
    };
}
