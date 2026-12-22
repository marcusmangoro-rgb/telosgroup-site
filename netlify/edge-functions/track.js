// Forwarding and counting for the Monday email's links (21 Dec 2026). Runs on Netlify's edge in front of /t/ and /fb/.
//
// /t/?k=<key>&d=<code>          forwards straight away (302) to a fixed page for the code:
//                                 f<ref> c<guid> s<ref>   a notice page (same three templates as t/index.html)
//                                 h                       the home page
//                                 l<20 chars>             a subscriber's own list page /f/<key>/
// /t/?k=<key>&s=<sig>&u=<url>   forwards to <url> (https:// unless it says http://) ONLY if <sig> is a valid Ed25519
//                               signature of the key and the address under PUBLIC_KEY. The private key never leaves the
//                               Monday build, so nobody else can make a link that forwards anywhere: no open redirect.
// Anything else (a damaged or made-up link) goes to the home page.
// /fb/?k=<key>&a=y|n            the feedback page itself is served as before; the visit is also counted (below).
//
// Counting: after the answer is sent, one small POST to our own server (signup.telosgroup.co.uk/c/<key>) with the
// request's method, the browser's own description of itself, whether the browser says a person clicked
// (Sec-Fetch-User), whether it is a prefetch, whether it sent a language, the country, and a one-way hash of the
// address for the server's rate limit. The address itself is never sent or kept. If our server is down the link
// still works; only that count is lost (GoatCounter, below, keeps a second count of the browser clicks).
// If anything here fails, the static page (t/index.html) takes over and does the same in the browser.

const PUBLIC_KEY = '5sBhxSBrAf2pldqda5kfb9fCWXFXgge8NjliKwym3mU';
const HOME = 'https://telosgroup.co.uk/';
const BEACON = 'https://signup.telosgroup.co.uk/c/';
const COUNTER = 'https://telosgroup.goatcounter.com/count';
const KEY = /^[a-z2-7]{12}$/;
const PORTALS = {
  f: ['https://www.find-tender.service.gov.uk/Notice/', /^(?:\d{6}-\d{4})$/],
  c: ['https://www.contractsfinder.service.gov.uk/Notice/', /^(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/],
  s: ['https://www.publiccontractsscotland.gov.uk/search/show/search_view.aspx?ID=', /^(?:[A-Z]{3}\d{3,9})$/],
};
// 22 Dec 2026: the signature link (d=h) carries r=email from the email builders; the home page then knows the visitor came
// from an email (?ref=email), so a sign-up can be counted by source. Only these values pass.
const REFS = new Set(['email']);
// 22 Dec 2026: mail-security services that open the links in mail to check them, by their published or registered
// address blocks (ARIN / RIPE records of AS22843, AS26211 and AS52129 Proofpoint; AS30031 Mimecast; AS15324 Barracuda;
// Microsoft Exchange Online Protection's published ranges). A hit from one is sent as sn=<name> and never counted as a
// person (tender-digest crm/clicks.py). The address itself is still never sent.
const SCANNER_NETS = [
  ['proofpoint', ['67.231.144.0/20', '148.163.128.0/19', '205.220.160.0/19', '185.132.180.0/22', '185.183.28.0/22',
                  '208.84.64.0/22', '208.86.200.0/22', '66.159.224.0/19', '208.56.8.0/22']],
  ['mimecast', ['205.139.110.0/24', '207.211.30.0/24', '207.211.31.0/25', '170.10.128.0/21', '91.220.42.0/24', '185.58.84.0/22', '195.130.217.0/24',
                '41.74.192.0/22', '103.96.20.0/22']],
  ['barracuda', ['64.235.144.0/20', '209.222.80.0/21']],
  ['microsoft', ['40.92.0.0/15', '40.107.0.0/16', '52.100.0.0/14', '104.47.0.0/17']],
];

function ip4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s || ''));
  if (!m) return null;
  const p = m.slice(1).map(Number);
  return p.some((x) => x > 255) ? null : ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
}

export function scannerNet(ip) {
  const a = ip4(ip);
  if (a === null) return '';
  for (const [name, nets] of SCANNER_NETS) {
    for (const n of nets) {
      const [base, bits] = n.split('/');
      const b = ip4(base), k = Number(bits);
      const mask = k === 0 ? 0 : (0xffffffff << (32 - k)) >>> 0;
      if (b !== null && ((a & mask) >>> 0) === ((b & mask) >>> 0)) return name;
    }
  }
  return '';
}

export function homeDest(r) {
  return REFS.has(String(r || '')) ? HOME + '?ref=' + r : HOME;
}

const AUTOMATED = /bot\b|bot\/|crawl|spider|slurp|headless|preview|scan|monitor|python|curl|wget|java\/|go-http|okhttp|libwww|httpclient|axios|node-fetch|undici|phantom|selenium|puppeteer|playwright|lighthouse|proofpoint|mimecast|barracuda|safelinks|urldefense|symantec|forcepoint|trend ?micro|sophos|ironport|fireeye|cisco|zscaler|telos-?check/i;

export function codeDest(code) {
  const c = String(code || '');
  if (c === 'h') return HOME;
  if (c.charAt(0) === 'l' && /^[a-z2-7]{20}$/.test(c.slice(1))) return 'https://telosgroup.co.uk/f/' + c.slice(1) + '/';
  const p = Object.prototype.hasOwnProperty.call(PORTALS, c.charAt(0)) ? PORTALS[c.charAt(0)] : null;
  return p && p[1].test(c.slice(1)) ? p[0] + c.slice(1) : '';
}

export function fullDest(u) {
  const s = String(u || '');
  if (!s || /[\s]/.test(s)) return '';
  const full = /^https?:\/\//i.test(s) ? s : 'https://' + s;
  try {
    const x = new URL(full);
    return (x.protocol === 'https:' || x.protocol === 'http:') && x.hostname ? full : '';
  } catch (e) {
    return '';
  }
}

function unb64u(s) {
  const t = String(s).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(t + '==='.slice((t.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

let keyPromise = null;
export async function signedDest(k, s, u) {
  const dest = fullDest(u);
  if (!dest || !KEY.test(k) || !/^[A-Za-z0-9_-]{86}$/.test(s || '')) return '';
  keyPromise = keyPromise || crypto.subtle.importKey('raw', unb64u(PUBLIC_KEY), { name: 'Ed25519' }, false, ['verify']);
  const key = await keyPromise;
  const msg = new TextEncoder().encode('tt1\n' + k + '\n' + dest);
  // the signature covers the address as written; the browser is sent its normalised form (non-ASCII percent-encoded)
  return (await crypto.subtle.verify({ name: 'Ed25519' }, key, unb64u(s), msg)) ? new URL(dest).href : '';
}

async function hashHex(text) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return Array.from(new Uint8Array(d).slice(0, 8)).map((b) => b.toString(16).padStart(2, '0')).join('');
}

export async function beaconBody(request, context) {
  const h = request.headers;
  const purpose = ((h.get('sec-purpose') || '') + ' ' + (h.get('purpose') || '') + ' ' + (h.get('x-moz') || '')).toLowerCase();
  const ip = (context && context.ip) || '';
  const f = new URLSearchParams({
    v: '2', src: 'edge', m: request.method,
    ua: (h.get('user-agent') || '').slice(0, 300),
    sfu: h.get('sec-fetch-user') === '?1' ? '1' : '0',
    sfm: (h.get('sec-fetch-mode') || '').slice(0, 16),
    sfs: (h.get('sec-fetch-site') || '').slice(0, 16),
    al: h.get('accept-language') ? '1' : '0',
    pf: purpose.includes('prefetch') || purpose.includes('prerender') ? '1' : '0',
    cc: ((context && context.geo && context.geo.country && context.geo.country.code) || '').slice(0, 2),
    c: ip ? await hashHex('tt-conn|' + ip) : '',
    sn: scannerNet(ip),
  });
  return f.toString();
}

function count(request, context, k, code) {
  if (!KEY.test(k || '')) return;
  const work = (async () => {
    try {
      await fetch(BEACON + k, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Origin: 'https://telosgroup.co.uk' },
        body: await beaconBody(request, context),
        signal: AbortSignal.timeout(4000),
      });
    } catch (e) { /* our server is down: the link still worked */ }
    try {
      const ua = request.headers.get('user-agent') || '';
      if (request.method === 'GET' && !AUTOMATED.test(ua)) {
        const url = COUNTER + '?p=' + encodeURIComponent('click/' + k) + '&e=true&t=' + encodeURIComponent(code || 'u')
          + '&rnd=' + Math.random().toString(36).slice(2);
        await fetch(url, { headers: { 'User-Agent': ua }, signal: AbortSignal.timeout(3000) });
      }
    } catch (e) { /* the second count is optional */ }
  })();
  if (context && typeof context.waitUntil === 'function') context.waitUntil(work);
}

function redirect(dest) {
  return new Response(null, {
    status: 302,
    headers: { Location: dest, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', 'X-Robots-Tag': 'noindex, nofollow' },
  });
}

export default async (request, context) => {
  let url;
  try {
    url = new URL(request.url);
  } catch (e) {
    return context.next();
  }
  const q = url.searchParams;
  const k = q.get('k') || '';
  if (url.pathname.startsWith('/fb')) {
    try { count(request, context, k, 'fb'); } catch (e) { /* the page still loads */ }
    return context.next();
  }
  let dest = '';
  try {
    if (q.get('d')) dest = q.get('d') === 'h' ? homeDest(q.get('r')) : codeDest(q.get('d'));
    else if (q.get('u')) dest = await signedDest(k, q.get('s'), q.get('u'));
  } catch (e) {
    return context.next();       // could not check here (e.g. no Ed25519): the page checks in the browser
  }
  if (!dest) return redirect(HOME);
  try { count(request, context, k, q.get('d') || 'u'); } catch (e) { /* the link still works */ }
  return redirect(dest);
};

export const config = { path: ['/t', '/t/*', '/fb', '/fb/*'] };
