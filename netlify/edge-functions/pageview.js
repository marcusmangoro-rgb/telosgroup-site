// Page views counted on our own server, without JavaScript in the visitor's browser (21 Dec 2026).
//
// GoatCounter's script (js/count.js) is blocked by ad blockers and some browsers, so it under-counts. This function runs on
// Netlify's edge in front of the site's HTML pages only (assets are excluded below, and the answer must be an HTML page
// with status 200). The page is served exactly as before; after it has been sent, one small POST goes to our own server
// (signup.telosgroup.co.uk/v, tender-digest telos/page_beacon.py) with:
//   p    the page path (no query string)
//   r    the referring site's domain only (never the full address)
//   ua   the browser's own description of itself (the server keeps only its class: phone / computer / automated / other)
//   m sfm sfs sfu al pf   the method, the browser's fetch mode / site / user flags, whether it sent a language, prefetch
//   cc   the country
//   c    a one-way hash of the address and browser, which the server re-hashes with a salt that changes every day and is
//        never written down (so it can count distinct visitors for a day, and nothing links one day to the next)
// No cookie is set or read, and the address itself is never sent or kept. If our server is down the page still loads.

const BEACON = 'https://signup.telosgroup.co.uk/v';

async function hashHex(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(d).slice(0, 8)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function refDomain(referer, own) {
  try {
    const h = new URL(String(referer || '')).hostname.toLowerCase().replace(/^www\./, '');
    if (!h) return '';
    return h === own || h.endsWith('.' + own) ? 'self' : h.slice(0, 80);
  } catch (e) {
    return '';
  }
}

export async function viewBody(request, context, url) {
  const h = request.headers;
  const purpose = ((h.get('sec-purpose') || '') + ' ' + (h.get('purpose') || '') + ' ' + (h.get('x-moz') || '')).toLowerCase();
  const ua = (h.get('user-agent') || '').slice(0, 300);
  const ip = (context && context.ip) || '';
  return new URLSearchParams({
    v: '1',
    p: url.pathname.slice(0, 200),
    r: refDomain(h.get('referer'), 'telosgroup.co.uk'),
    ua,
    m: request.method,
    sfu: h.get('sec-fetch-user') === '?1' ? '1' : '0',
    sfm: (h.get('sec-fetch-mode') || '').slice(0, 16),
    sfs: (h.get('sec-fetch-site') || '').slice(0, 16),
    al: h.get('accept-language') ? '1' : '0',
    pf: purpose.includes('prefetch') || purpose.includes('prerender') ? '1' : '0',
    cc: ((context && context.geo && context.geo.country && context.geo.country.code) || '').slice(0, 2),
    c: ip ? await hashHex('tt-view|' + ip + '|' + ua) : '',
  }).toString();
}

export default async (request, context) => {
  const res = await context.next();
  try {
    const type = (res.headers.get('content-type') || '').toLowerCase();
    if (request.method !== 'GET' || res.status !== 200 || !type.startsWith('text/html')) return res;
    const url = new URL(request.url);
    const work = (async () => {
      try {
        await fetch(BEACON, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: 'https://telosgroup.co.uk' },
          body: await viewBody(request, context, url),
          signal: AbortSignal.timeout(4000),
        });
      } catch (e) { /* our server is down: the page was still served */ }
    })();
    if (context && typeof context.waitUntil === 'function') context.waitUntil(work);
  } catch (e) { /* counting must never break a page */ }
  return res;
};

// HTML pages only: every asset type on the site and the paths other code answers are left out, so they cost nothing here.
export const config = {
  path: '/*',
  excludedPath: [
    '/t', '/t/*', '/fb', '/fb/*', '/f/*', '/account', '/account/*', '/js/*', '/fonts/*',
    '/*.js', '/*.css', '/*.png', '/*.jpg', '/*.jpeg', '/*.webp', '/*.gif', '/*.svg', '/*.ico', '/*.mp4', '/*.webm',
    '/*.json', '/*.txt', '/*.xml', '/*.woff', '/*.woff2', '/*.pdf', '/*.map',
  ],
};
