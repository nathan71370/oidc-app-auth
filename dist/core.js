import { GrantRefused, openidProvider, SignInRefused } from './provider.js';
import { sealer } from './seal.js';
const TX_MAX_AGE = 600;
const COOKIE_LIMIT = 3900;
/** How long the answer to a renewal is reused for requests still carrying the old cookie. */
const RENEWAL_REUSE_MS = 30_000;
// One leading slash, no backslash or control character: stays on this site.
const localPath = (path) => path && /^\/(?![/\\])/.test(path) && !/[\u0000-\u001f\u007f\\]/.test(path) ? path : '/';
function readCookie(request, name) {
    for (const part of (request.headers.get('cookie') ?? '').split(';')) {
        const eq = part.indexOf('=');
        if (eq > 0 && part.slice(0, eq).trim() === name)
            return part.slice(eq + 1).trim();
    }
    return undefined;
}
const escapeHtml = (s) => s.replace(/[&<>"']/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[ch]);
const text = (value) => (typeof value === 'string' && value.trim() ? value.trim() : undefined);
export function createOidcAuth(options) {
    const { config } = options;
    const provider = options.provider ?? openidProvider(config);
    const now = options.now ?? Date.now;
    const sessionMaxAge = options.sessionMaxAge ?? 30 * 24 * 3600;
    const secure = config.appUrl.startsWith('https://');
    const prefix = secure ? '__Host-' : '';
    const SESSION = `${prefix}app_session`;
    const TX = `${prefix}oidc_tx`;
    const sessions = sealer(config.clientSecret, 'session');
    const transactions = sealer(config.clientSecret, 'sign-in');
    const seconds = () => Math.floor(now() / 1000);
    const { errorPath } = options;
    if (errorPath !== undefined && localPath(errorPath) !== errorPath) {
        throw new Error('oidc-app-auth: errorPath must be a local path such as /sign-in-error');
    }
    const cookie = (name, value, maxAge) => `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly${secure ? '; Secure' : ''}; SameSite=Lax`;
    const clear = (name) => cookie(name, '', 0);
    function userFrom(claims) {
        const sub = text(claims.sub);
        if (!sub)
            return null;
        const rawGroups = claims[config.groupsClaim];
        const groups = Array.isArray(rawGroups) ? rawGroups.filter((g) => typeof g === 'string') : [];
        const email = text(claims.email);
        return {
            sub,
            name: text(claims.name) ?? text(claims.preferred_username) ?? text(claims.nickname) ?? email?.split('@')[0] ?? sub,
            email,
            // Only an explicit `true` counts: a missing or oddly typed claim proves nothing.
            ...(email ? { emailVerified: claims.email_verified === true } : {}),
            picture: text(claims.picture),
            groups,
            isAdmin: groups.includes(config.adminGroup),
        };
    }
    const allowed = (user) => config.allowedGroups === null || user.isAdmin || user.groups.some((g) => config.allowedGroups.includes(g));
    /** The session cookie; tokens are dropped, biggest loss last, when it would not fit. */
    async function sessionCookie(session) {
        const expires = seconds() + sessionMaxAge;
        for (const drop of [[], ['it'], ['it', 'at']]) {
            const slim = { ...session };
            for (const key of drop)
                delete slim[key];
            const value = await sessions.seal(slim, expires);
            if (value.length <= COOKIE_LIMIT || drop.length === 2)
                return cookie(SESSION, value, sessionMaxAge);
        }
        throw new Error('unreachable');
    }
    function sessionFrom(tokens, previous) {
        const user = tokens.claims ? userFrom(tokens.claims) : (previous?.user ?? null);
        if (!user)
            return null;
        // A renewal must speak about the same person.
        if (previous && user.sub !== previous.user.sub)
            return null;
        return {
            user,
            ate: seconds() + tokens.expiresInSeconds,
            at: tokens.accessToken,
            rt: tokens.refreshToken ?? previous?.rt,
            it: tokens.idToken ?? previous?.it,
        };
    }
    // Requests arriving together carry the same refresh token: ask once, and
    // let the ones a moment behind reuse the answer instead of replaying a
    // token the provider has already rotated.
    const renewals = new Map();
    function renew(refreshToken) {
        let pending = renewals.get(refreshToken);
        if (!pending) {
            pending = provider.refresh(refreshToken);
            renewals.set(refreshToken, pending);
            const forget = () => renewals.delete(refreshToken);
            pending.then(() => setTimeout(forget, RENEWAL_REUSE_MS).unref?.(), forget);
        }
        return pending;
    }
    function errorPage(request, status, code) {
        if (errorPath)
            return redirect(`${errorPath}?error=${encodeURIComponent(code.slice(0, 80))}`, 302, [clear(TX)]);
        const fr = /^fr\b/i.test(request.headers.get('accept-language') ?? '');
        const denied = status === 403;
        const title = denied ? (fr ? 'Accès refusé' : 'Access denied') : fr ? 'Connexion impossible' : 'Sign-in failed';
        const lead = denied
            ? fr ? 'Ton compte n’a pas accès à cette application.' : 'Your account does not have access to this application.'
            : fr ? 'La connexion n’a pas abouti. Rien n’a été modifié.' : 'The sign-in did not go through. Nothing was changed.';
        const app = options.appName ? ` — ${escapeHtml(options.appName)}` : '';
        const html = `<!doctype html><html lang="${fr ? 'fr' : 'en'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${title}${app}</title>
<style>:root{color-scheme:light dark}body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:Canvas;color:CanvasText}main{padding:32px;max-width:420px}h1{font-size:1.6rem;margin:0 0 12px}p{line-height:1.5;margin:0 0 8px;opacity:.75}code{font-size:.85em}a{display:inline-block;margin-top:20px;padding:10px 20px;border-radius:10px;background:CanvasText;color:Canvas;font-weight:600;text-decoration:none}</style></head>
<body><main><h1>${title}</h1><p>${lead}</p><p><code>${escapeHtml(code.slice(0, 80))}</code></p><a href="/auth/login">${fr ? 'Réessayer' : 'Try again'}</a></main></body></html>`;
        return new Response(html, {
            status,
            headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'set-cookie': clear(TX) },
        });
    }
    function redirect(location, status, cookies) {
        const headers = new Headers({ location, 'cache-control': 'no-store' });
        for (const c of cookies)
            headers.append('set-cookie', c);
        return new Response(null, { status, headers });
    }
    async function login(url) {
        const next = localPath(url.searchParams.get('next'));
        const silent = url.searchParams.get('silent') === '1';
        const secrets = await provider.newSecrets();
        const tx = await transactions.seal({ state: secrets.state, nonce: secrets.nonce, verifier: secrets.codeVerifier, next, ...(silent ? { silent: true } : {}) }, seconds() + TX_MAX_AGE);
        let to;
        try {
            to = await provider.authorizationUrl({
                redirectUri: config.redirectUri,
                scope: config.scopes,
                state: secrets.state,
                nonce: secrets.nonce,
                codeChallenge: secrets.codeChallenge,
                ...(silent ? { prompt: 'none' } : {}),
            });
        }
        catch (err) {
            if (!silent)
                throw err;
            // A silent sign-in never shows a failure, not even a provider that is down.
            console.error('[oidc-app-auth] the provider could not be reached for a silent sign-in:', err);
            return redirect(next, 302, [clear(TX)]);
        }
        return redirect(to, 302, [cookie(TX, tx, TX_MAX_AGE)]);
    }
    async function callback(request, url) {
        const tx = await transactions.open(readCookie(request, TX), seconds());
        // No sign-in under way (cookie expired, link opened twice): start again.
        if (!tx)
            return redirect('/auth/login', 302, []);
        // A silent sign-in that fails, for whatever reason, just goes back where it came from:
        // no page, no session. `login_required` is the ordinary case (nobody signed in there).
        const fail = (status, code) => tx.silent === true ? redirect(localPath(String(tx.next)), 302, [clear(TX)]) : errorPage(request, status, code);
        const error = url.searchParams.get('error');
        if (error)
            return fail(error === 'access_denied' ? 403 : 400, error);
        let tokens;
        try {
            // The provider is told the public address, whatever the proxy shows us.
            tokens = await provider.exchange(new URL(`${config.redirectUri}${url.search}`), {
                redirectUri: config.redirectUri,
                state: String(tx.state),
                nonce: String(tx.nonce),
                codeVerifier: String(tx.verifier),
            });
        }
        catch (err) {
            if (err instanceof SignInRefused)
                return fail(400, err.code);
            console.error('[oidc-app-auth] the provider could not be reached during sign-in:', err);
            return fail(502, 'provider_unreachable');
        }
        const session = sessionFrom(tokens);
        if (!session)
            return fail(400, 'no_subject');
        if (!allowed(session.user))
            return fail(403, 'not_in_allowed_groups');
        return redirect(localPath(String(tx.next)), 302, [await sessionCookie(session), clear(TX)]);
    }
    async function logout(request) {
        if (request.method !== 'POST')
            return new Response(null, { status: 405, headers: { allow: 'POST' } });
        const origin = request.headers.get('origin');
        if (origin && origin !== config.appUrl)
            return new Response(null, { status: 403 });
        const session = (await sessions.open(readCookie(request, SESSION), seconds()));
        let to = null;
        try {
            to = await provider.endSessionUrl({ idToken: session?.it, postLogoutRedirectUri: config.postLogoutRedirectUri });
        }
        catch (err) {
            console.error('[oidc-app-auth] sign-out: the provider could not be reached, local session ended only:', err);
        }
        return redirect(to ?? '/', 303, [clear(SESSION)]);
    }
    async function account(url) {
        let to = null;
        try {
            to = (await provider.accountUrl?.()) ?? null;
        }
        catch (err) {
            console.error('[oidc-app-auth] account page: the provider could not be reached:', err);
        }
        if (!to)
            return new Response(null, { status: 404, headers: { 'cache-control': 'no-store' } });
        const target = new URL(to);
        // Where the provider's page links back to: always this app, never a value taken as is.
        target.searchParams.set('back', new URL(localPath(url.searchParams.get('next')), config.appUrl).href);
        return redirect(target.href, 302, []);
    }
    return {
        config,
        loginPath(next, pathOptions) {
            const query = [
                ...(pathOptions?.silent ? ['silent=1'] : []),
                ...(next && localPath(next) !== '/' ? [`next=${encodeURIComponent(localPath(next))}`] : []),
            ];
            return query.length ? `/auth/login?${query.join('&')}` : '/auth/login';
        },
        endSessionCookies: () => [clear(SESSION)],
        accountPath(next) {
            return next && localPath(next) !== '/' ? `/auth/account?next=${encodeURIComponent(localPath(next))}` : '/auth/account';
        },
        async handle(request) {
            const url = new URL(request.url);
            if (url.pathname === '/auth/login')
                return login(url);
            if (url.pathname === '/auth/callback')
                return callback(request, url);
            if (url.pathname === '/auth/logout')
                return logout(request);
            if (url.pathname === '/auth/account')
                return account(url);
            return null;
        },
        async check(request) {
            const raw = readCookie(request, SESSION);
            if (!raw)
                return { status: 'signedOut', setCookies: [] };
            const session = (await sessions.open(raw, seconds()));
            const over = { status: 'signedOut', setCookies: [clear(SESSION)] };
            if (!session?.user?.sub)
                return over;
            if (!allowed(session.user))
                return over;
            if (session.ate > seconds())
                return { status: 'ok', user: session.user, accessToken: session.at, setCookies: [] };
            if (!session.rt)
                return over;
            let tokens;
            try {
                tokens = await renew(session.rt);
            }
            catch (err) {
                if (err instanceof GrantRefused)
                    return over;
                console.error('[oidc-app-auth] the provider could not be reached to renew a session:', err);
                return { status: 'unavailable', setCookies: [] };
            }
            const renewed = sessionFrom(tokens, session);
            if (!renewed || !allowed(renewed.user))
                return over;
            return { status: 'ok', user: renewed.user, accessToken: renewed.at, setCookies: [await sessionCookie(renewed)] };
        },
    };
}
