/** The page shown when the provider cannot be asked who is there. */
export function unavailableHtml(acceptLanguage) {
    const fr = /^fr\b/i.test(acceptLanguage ?? '');
    return `<!doctype html><html lang="${fr ? 'fr' : 'en'}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${fr ? 'Indisponible' : 'Unavailable'}</title>
<style>:root{color-scheme:light dark}body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:system-ui,sans-serif;background:Canvas;color:CanvasText}main{padding:32px;max-width:420px}h1{font-size:1.6rem;margin:0 0 12px}p{line-height:1.5;margin:0;opacity:.75}a{display:inline-block;margin-top:20px;padding:10px 20px;border-radius:10px;background:CanvasText;color:Canvas;font-weight:600;text-decoration:none}</style></head>
<body><main><h1>${fr ? 'Connexion indisponible' : 'Sign-in unavailable'}</h1><p>${fr ? 'Le service d’identité ne répond pas. Réessaie dans un instant.' : 'The identity service is not responding. Try again in a moment.'}</p><a href="">${fr ? 'Réessayer' : 'Try again'}</a></main></body></html>`;
}
/** The request's Cookie header once the response's Set-Cookie lines are applied to it. */
export function cookieHeaderAfter(cookieHeader, setCookies) {
    const jar = new Map();
    for (const part of (cookieHeader ?? '').split(';')) {
        const eq = part.indexOf('=');
        if (eq > 0)
            jar.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim());
    }
    for (const line of setCookies) {
        const [pair = '', ...attributes] = line.split(';');
        const eq = pair.indexOf('=');
        if (eq <= 0)
            continue;
        const name = pair.slice(0, eq).trim();
        const value = pair.slice(eq + 1).trim();
        const gone = value === '' || attributes.some((a) => /^\s*max-age\s*=\s*0\s*$/i.test(a));
        if (gone)
            jar.delete(name);
        else
            jar.set(name, value);
    }
    return [...jar].map(([name, value]) => `${name}=${value}`).join('; ');
}
