<div align="center">

# oidc-app-auth

**Sign-in for small self-hosted web apps, through any OpenID Connect provider.**

Authentik, Keycloak, Authelia, Pocket ID, Zitadel… Three routes and an encrypted session cookie; no database, no session store.

[![MIT license](https://img.shields.io/badge/license-MIT-black)](LICENSE)

<a href="https://buymeacoffee.com/AzRoDoRzA"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me a Coffee" height="40"></a>

</div>

It is a thin layer over [`openid-client`](https://github.com/panva/openid-client)
(the certified library): authorization code flow with PKCE, state and nonce,
as a confidential client.

- `GET /auth/login?next=/path` starts the sign-in. With `silent=1` it asks
  the provider without showing anything (see [Silent sign-in](#silent-sign-in)).
- `GET /auth/callback` finishes it and opens the session.
- `POST /auth/logout` ends the session, then goes through the provider's
  `end_session_endpoint` when it has one.

## Configuration

The same variables in every app:

| Variable | Purpose | Default |
| --- | --- | --- |
| `OIDC_ISSUER` | Issuer URL of the provider (its `/.well-known/openid-configuration` is read from there) | required |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | The client registered at the provider | required |
| `APP_URL` | Public origin of the app, e.g. `https://notes.example.com` | required |
| `OIDC_SCOPES` | Scopes to request | `openid profile email` |
| `OIDC_GROUPS_CLAIM` | Claim holding the person's groups | `groups` |
| `OIDC_ADMIN_GROUP` | Members of this group get `user.isAdmin` | `admin` |
| `OIDC_ALLOWED_GROUPS` | Comma-separated; when set, only these groups (and admins) get a session. Leave unset when the provider already restricts who may use the client | — |

Register at the provider:

- redirect URI: `<APP_URL>/auth/callback`
- post-logout redirect URI: `<APP_URL>/`

Some providers only send groups, or only issue refresh tokens, for specific
scopes: add them to `OIDC_SCOPES` (for example `groups`, `offline_access`).

## Hono

```ts
import { Hono } from 'hono';
import { createOidcAuth, readConfig } from 'oidc-app-auth';
import { oidcAuth, userOf } from 'oidc-app-auth/hono';

const auth = createOidcAuth({ config: readConfig(), appName: 'Notes' });

const app = new Hono();
app.get('/api/health', (c) => c.json({ ok: true })); // mounted before: stays open
app.use('*', oidcAuth(auth));
app.get('/api/me', (c) => c.json(userOf(c)));
```

- A page without a session is redirected to `/auth/login?next=…` and comes back
  to the same page. An API call (under `/api/` by default) gets
  `401 {"error":"signed_out","loginUrl":"/auth/login"}` instead: reload the page
  once from the client.
- `oidcAuth(auth, { public: (path) => … })` serves some paths to everyone;
  `userOf(c)` is then `undefined` for an anonymous visitor.
- `accessTokenOf(c)` gives the provider's access token, to call its API.

A sign-out button is a plain form:

```html
<form method="post" action="/auth/logout"><button>Sign out</button></form>
```

## Next.js (16+, App Router)

The session is renewed in `proxy.ts`, because a server component cannot write
cookies. Its matcher must cover every path that reads the session, API routes
included.

```ts
// src/lib/auth.ts
import { createOidcAuth, readConfig } from 'oidc-app-auth';
export const auth = createOidcAuth({ config: readConfig(), appName: 'Notes' });

// src/proxy.ts
import { oidcProxy } from 'oidc-app-auth/next';
import { auth } from '@/lib/auth';
export const proxy = oidcProxy(auth, { public: (path) => path === '/offline.html' });
export const config = { matcher: ['/((?!_next/static|_next/image|favicon.ico|icons/).*)'] };

// anywhere on the server: a page, a route handler, a server action
import { currentSession } from 'oidc-app-auth/next';
const session = await currentSession(auth); // { status: 'ok', user, accessToken } | 'signedOut' | 'unavailable'
```

The proxy serves `/auth/login`, `/auth/callback` and `/auth/logout` itself: no
route file is needed. `currentSession` only reads; treat anything but `ok` as
"not signed in" (it can only happen on a path the matcher or `public` lets
through).

## node:http

```ts
import http from 'node:http';
import { createOidcAuth, readConfig } from 'oidc-app-auth';
import { nodeAuth, checkNode } from 'oidc-app-auth/node';

const auth = createOidcAuth({ config: readConfig(), appName: 'Notes' });
const guard = nodeAuth(auth, { public: (path) => path === '/api/health' });

const server = http.createServer(async (req, res) => {
  const visitor = await guard(req, res);
  if (!visitor) return;            // it answered: a sign-in route, a redirect, 401 or 503
  res.end(`hello ${visitor.user?.name}`);
});

// A WebSocket upgrade has no response to carry cookies: read only.
server.on('upgrade', async (req, socket) => {
  const check = await checkNode(auth, req);
  if (check.status !== 'ok') return socket.destroy();
});
```

## Any other server

The core speaks the Fetch API (`Request` in, `Response` out):

```ts
const own = await auth.handle(request);   // a Response for /auth/*, else null
const check = await auth.check(request);  // { status: 'ok', user, accessToken, setCookies } | 'signedOut' | 'unavailable'
```

Always send `check.setCookies` with your response: it carries a renewed
session, or clears a dead one.

## Silent sign-in

`GET /auth/login?silent=1&next=/path` (built by
`auth.loginPath('/path', { silent: true })`) asks the provider with
`prompt=none`: someone already signed in there comes back with a session,
without seeing a single screen. Anyone else simply comes back to `next` with
no session: a silent sign-in never shows an error page, whatever went wrong.

It suits a public page that wants to recognise its regulars. Send a visitor
there once only (remember the attempt in a cookie or a query parameter), or a
visitor who is not signed in would be sent back and forth forever.

## Account page

`GET /auth/account?next=/path` (built by `auth.accountPath('/path')`) sends
the person to the provider's own account page, where they change what belongs
to the provider: profile, photo, sign-in methods. The address carries
`back=<this app>/path`, so that page can offer a link back.

It works with a provider that announces such a page as `account_endpoint` in
its discovery document. That field is not part of OpenID Connect Discovery;
it is used only when it is on the issuer's own origin. With any other
provider the route answers 404: show the link only where you know it leads
somewhere.

```html
<a href="/auth/account">My account</a>
```

## Options

`createOidcAuth({ config, … })` also takes:

| Option | Purpose | Default |
| --- | --- | --- |
| `appName` | Name shown on the built-in error pages | — |
| `errorPath` | A page of the app (a local path such as `/sign-in-error`) shown instead of the built-in error page: a failed sign-in is redirected to `<errorPath>?error=<code>`, where the code is the provider's (`access_denied`…) or one of `provider_unreachable`, `no_subject`, `not_in_allowed_groups`, `invalid_response`. Keep that page reachable without a session | built-in page |
| `sessionMaxAge` | How long a session may live between sign-ins, in seconds | 30 days |
| `provider` | Your own implementation of `Provider` | the one at `OIDC_ISSUER` |

`user.emailVerified` is `true` only when the ID token says
`email_verified: true`, `false` for any other email, and absent when there is
no email. Check it before trusting `user.email` to identify someone.

To turn away someone who is signed in (a rule the app decides after the
fact), send `auth.endSessionCookies()` as `Set-Cookie` headers: they end the
app's own session and leave the provider's alone.

## How sessions behave

- The session lives in a cookie (`__Host-app_session`: `HttpOnly`, `Secure`,
  `SameSite=Lax`, no `Domain`), encrypted with a key derived from the client
  secret. It holds the person's identity and the provider's tokens. Rotating
  the client secret ends every session.
- **The provider stays in charge.** When the access token expires, the session
  is renewed with the refresh token, which also brings the current name and
  groups. If the provider refuses (account disabled, access removed, signed
  out there), the session ends. With short-lived access tokens, a decision
  taken at the provider reaches the app within minutes.
- **Provider unreachable:** sessions hold until their access token expires;
  after that requests get a 503 "try again" answer. Nobody is signed out, and
  nobody is redirected to a provider that is down.
- Requests arriving together renew once. Very large tokens that would not fit
  in a cookie are dropped (ID token first, then access token); sign-out then
  asks the provider without a hint.
- On plain `http://localhost` (development) the cookies lose the `__Host-`
  prefix and `Secure`.

## Install

Not on npm: pin a tag from GitHub.

```json
{ "dependencies": { "oidc-app-auth": "github:nathan71370/oidc-app-auth#v0.3.0" } }
```

The repository ships the compiled `dist/`, so nothing is built at install time.

## Development

```bash
npm install
npm test          # node --test, TypeScript run directly (Node ≥ 22.18)
npm run build     # writes dist/
```

## Support

oidc-app-auth is free and stays that way. If it is useful to you, you can buy me a coffee.

<a href="https://buymeacoffee.com/AzRoDoRzA"><img src="https://cdn.buymeacoffee.com/buttons/v2/default-yellow.png" alt="Buy Me a Coffee" height="48"></a>

## License

MIT
