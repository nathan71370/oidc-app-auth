import type { IncomingMessage, ServerResponse } from 'node:http';
import type { OidcAuth, SessionCheck, User } from './core.ts';
import { unavailableHtml } from './pages.ts';

export interface NodeAuthOptions {
  /** Paths served without a session (the person is still known when signed in). */
  public?: (path: string) => boolean;
  /** Paths answered in JSON (401/503) instead of a redirect or a page. Default: under `/api/`. */
  api?: (path: string) => boolean;
}

/** Who makes the request; `user` is undefined on a public path visited anonymously. */
export interface NodeVisitor {
  user?: User;
  /** The provider's access token for this person, e.g. to call the provider's own API. */
  accessToken?: string;
}

/** The request as the package reads it: public address, method and headers (bodies are never read). */
export function toRequest(auth: OidcAuth, req: IncomingMessage): Request {
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined) continue;
    headers.set(name, Array.isArray(value) ? value.join(name === 'cookie' ? '; ' : ', ') : value);
  }
  // One leading slash only: `//host/path` would be read as another origin.
  const path = `/${(req.url ?? '/').replace(/^\/+/, '')}`;
  return new Request(new URL(path, auth.config.appUrl), { method: req.method ?? 'GET', headers });
}

/** Who is behind a request that has no response to write cookies on (a WebSocket upgrade). */
export const checkNode = (auth: OidcAuth, req: IncomingMessage): Promise<SessionCheck> => auth.check(toRequest(auth, req));

async function send(res: ServerResponse, response: Response): Promise<void> {
  res.statusCode = response.status;
  response.headers.forEach((value, name) => {
    if (name !== 'set-cookie') res.setHeader(name, value);
  });
  for (const cookie of response.headers.getSetCookie()) res.appendHeader('set-cookie', cookie);
  res.end(Buffer.from(await response.arrayBuffer()));
}

const json = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(JSON.stringify(body));
};

/**
 * For a plain `node:http` server. Call it first in the request listener: it serves the
 * sign-in routes and answers itself when the visitor may not go on (then it returns null).
 * Otherwise it returns who is there and the listener carries on.
 */
export function nodeAuth(auth: OidcAuth, options: NodeAuthOptions = {}): (req: IncomingMessage, res: ServerResponse) => Promise<NodeVisitor | null> {
  const isPublic = options.public ?? (() => false);
  const isApi = options.api ?? ((path: string) => path.startsWith('/api/'));

  return async (req, res) => {
    const request = toRequest(auth, req);
    const own = await auth.handle(request);
    if (own) {
      await send(res, own);
      return null;
    }
    const check = await auth.check(request);
    for (const cookie of check.setCookies) res.appendHeader('set-cookie', cookie);
    if (check.status === 'ok') return { user: check.user, accessToken: check.accessToken };

    const url = new URL(request.url);
    const path = url.pathname;
    if (isPublic(path)) return {};

    if (check.status === 'unavailable') {
      if (isApi(path)) json(res, 503, { error: 'auth_unavailable' });
      else {
        res.writeHead(503, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
        res.end(unavailableHtml(request.headers.get('accept-language')));
      }
      return null;
    }
    if (isApi(path) || (request.method !== 'GET' && request.method !== 'HEAD')) json(res, 401, { error: 'signed_out', loginUrl: auth.loginPath() });
    else {
      res.writeHead(302, { location: auth.loginPath(path + url.search), 'cache-control': 'no-store' });
      res.end();
    }
    return null;
  };
}
