import type { IncomingMessage, ServerResponse } from 'node:http';
import type { OidcAuth, SessionCheck, User } from './core.ts';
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
export declare function toRequest(auth: OidcAuth, req: IncomingMessage): Request;
/** Who is behind a request that has no response to write cookies on (a WebSocket upgrade). */
export declare const checkNode: (auth: OidcAuth, req: IncomingMessage) => Promise<SessionCheck>;
/**
 * For a plain `node:http` server. Call it first in the request listener: it serves the
 * sign-in routes and answers itself when the visitor may not go on (then it returns null).
 * Otherwise it returns who is there and the listener carries on.
 */
export declare function nodeAuth(auth: OidcAuth, options?: NodeAuthOptions): (req: IncomingMessage, res: ServerResponse) => Promise<NodeVisitor | null>;
