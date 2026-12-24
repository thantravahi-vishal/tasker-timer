// Tasker's one-minute timer. Every minute it reads the game from the private
// data repository and sends any deadline reminder that is due.
const H = 36e5, enc = new TextEncoder();
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const url64 = bytes => b64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const raw = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const join = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let i = 0; for (const p of parts) { out.set(p, i); i += p.length; } return out; };

const span = ms => {
  const min = Math.max(1, Math.round(ms / 6e4)), h = Math.round(min / 60);
  if (min < 60) return `${min} minute${min > 1 ? 's' : ''}`;
  return h < 48 ? `${h} hour${h > 1 ? 's' : ''}` : `${Math.round(h / 24)} days`;
};

// One "coming up" and one "deadline passed" reminder per quest, player and deadline.
// The keys match notify.mjs in tasker-data, so the two never repeat each other.
export function reminders(state, sent, now) {
  const out = [];
  for (const q of Object.values(state.quests || {})) {
    if (q.status !== 'open') continue;
    for (const to of q.who === 'both' ? ['a', 'b'] : [q.who]) {
      const key = kind => `${q.id}:${to}:${kind}:${q.due}`;
      if (now >= q.due) {
        if (now - q.due < 24 * H && !sent[key('late')]) out.push({ key: key('late'), to, title: 'Deadline passed', body: `${q.title}. Still time to rescue it.`, tag: q.id });
      } else if (now >= q.due - q.rem * H && !sent[key('soon')]) {
        out.push({ key: key('soon'), to, title: `Due in ${span(q.due - now)}`, body: q.title, tag: q.id });
      }
    }
  }
  return out;
}

// Web push message encryption (RFC 8291, aes128gcm).
export async function encrypt(sub, text) {
  const client = raw(sub.keys.p256dh), auth = raw(sub.keys.auth), salt = crypto.getRandomValues(new Uint8Array(16));
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const own = new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey));
  const peer = await crypto.subtle.importKey('raw', client, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, pair.privateKey, 256));
  const hkdf = async (ikm, salt, info, len) => new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']), len * 8));
  const ikm = await hkdf(shared, auth, join(enc.encode('WebPush: info\0'), client, own), 32);
  const key = await hkdf(ikm, salt, enc.encode('Content-Encoding: aes128gcm\0'), 16);
  const iv = await hkdf(ikm, salt, enc.encode('Content-Encoding: nonce\0'), 12);
  const body = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await crypto.subtle.importKey('raw', key, 'AES-GCM', false, ['encrypt']), join(enc.encode(text), new Uint8Array([2])));
  return join(salt, new Uint8Array([0, 0, 16, 0, own.length]), own, new Uint8Array(body));
}

// Proves to Apple that the message comes from this game.
export async function vapid(endpoint, keys, now) {
  const pub = raw(keys.publicKey);
  const key = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', d: keys.privateKey, x: url64(pub.slice(1, 33)), y: url64(pub.slice(33)) }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const part = o => url64(enc.encode(JSON.stringify(o)));
  const head = part({ typ: 'JWT', alg: 'ES256' }) + '.' + part({ aud: new URL(endpoint).origin, exp: Math.floor(now / 1000) + 12 * 3600, sub: 'https://github.com' });
  return `vapid t=${head}.${url64(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, enc.encode(head)))}, k=${keys.publicKey}`;
}

export async function run(env, now) {
  const token = env.GAME_KEY.match(/(?:github_pat_|gh[a-z]_)\w+/)?.[0] ?? env.GAME_KEY.trim(); // an invite link works too
  const gh = (path, o = {}) => fetch(`https://api.github.com/repos/${env.DATA_REPO}/contents/${path}`, { ...o, headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'User-Agent': 'tasker-timer' } });
  const load = async path => {
    const r = await gh(path);
    if (r.status === 404) return { data: null };
    if (!r.ok) throw new Error(`GitHub answered ${r.status} for ${path}`);
    const j = await r.json();
    return { sha: j.sha, data: JSON.parse(new TextDecoder().decode(raw(j.content.replace(/\s/g, '')))) };
  };
  const save = (path, data, sha) => gh(path, { method: 'PUT', body: JSON.stringify({ message: 'Timer', content: btoa(Array.from(enc.encode(JSON.stringify(data, null, 1)), c => String.fromCharCode(c)).join('')), ...(sha ? { sha } : {}) }) });

  // Tells the app, and the half-hourly check, that this timer is running.
  if (new Date(now).getUTCMinutes() % 10 === 0) {
    const t = await load('timer.json');
    if (!t.data || now - t.data.seen > 12 * H) await save('timer.json', { seen: now }, t.sha);
  }

  const state = (await load('state.json')).data;
  if (!state || !reminders(state, {}, now).length) return 0;
  const sent = await load('sent.json'), jobs = reminders(state, sent.data || {}, now).filter(j => Object.values(state.subs || {}).some(s => s.p === j.to));
  if (!jobs.length) return 0;
  // Record first, so that a hiccup can never repeat a reminder every minute.
  const claim = await save('sent.json', { ...sent.data, ...Object.fromEntries(jobs.map(j => [j.key, now])) }, sent.sha);
  if (!claim.ok) return 0; // someone else just wrote it; the next minute tries again
  const keys = (await load('push-key.json')).data;
  for (const job of jobs) for (const { p, sub } of Object.values(state.subs)) {
    if (p !== job.to) continue;
    for (let i = 0; i < 3; i++) {
      const r = await fetch(sub.endpoint, { method: 'POST', headers: { Authorization: await vapid(sub.endpoint, keys, now), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', TTL: '86400', Urgency: 'high' }, body: await encrypt(sub, JSON.stringify({ title: job.title, body: job.body, tag: job.tag })) }).catch(() => null);
      if (r && r.status < 500 && r.status !== 429) break;
    }
  }
  return jobs.length;
}

export default {
  scheduled: (event, env, ctx) => ctx.waitUntil(run(env, event.scheduledTime)),
  fetch: () => new Response('Tasker timer'),
};
