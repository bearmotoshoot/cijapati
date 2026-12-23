// cijapati-worker.js
// Binding: R2_BUCKET (R2) · Secret: WORKER_SECRET (min. 32 karakter acak)
const DIR = 'cijapati-dir/', USERS = '_private/photographers.json', CONF = '_private/config.json';
const enc = new TextEncoder();
const CORS = {
  'Access-Control-Allow-Origin': '*', // ganti dengan domain Pages Anda bila mau dikunci
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS'
};
const PUB = 'public, max-age=60, s-maxage=300';

class Fail extends Error { constructor(msg, status = 400) { super(msg); this.status = status; } }
const json = (d, status = 200) => new Response(JSON.stringify(d), {
  status, headers: { ...CORS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
});

const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const hmacKey = env => crypto.subtle.importKey('raw', enc.encode(env.WORKER_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
const hashPw = async (pw, salt) => b64(await crypto.subtle.digest('SHA-256', enc.encode(salt + ':' + pw)));

async function sign(env, username) {
  const body = b64(enc.encode(JSON.stringify({ username, exp: Date.now() + 7 * 864e5 })));
  return body + '.' + b64(await crypto.subtle.sign('HMAC', await hmacKey(env), enc.encode(body)));
}
async function verify(env, req) {
  try {
    const [body, sig] = req.headers.get('Authorization').replace('Bearer ', '').split('.');
    if (!await crypto.subtle.verify('HMAC', await hmacKey(env), unb64(sig), enc.encode(body))) throw 0;
    const p = JSON.parse(new TextDecoder().decode(unb64(body)));
    if (p.exp < Date.now()) throw 0;
    return p.username;
  } catch { throw new Fail('Sesi habis, silakan login lagi', 401); }
}

async function read(env, key, fallback) {
  const o = await env.R2_BUCKET.get(key);
  return o ? o.json() : fallback;
}
// Baca-ubah-tulis dengan cek etag agar unggahan bersamaan tidak saling menimpa
async function mutate(env, ctx, req, key, fallback, fn) {
  for (let i = 0; i < 5; i++) {
    const o = await env.R2_BUCKET.get(key);
    const data = o ? await o.json() : structuredClone(fallback);
    const result = await fn(data);
    const ok = await env.R2_BUCKET.put(key, JSON.stringify(data), {
      onlyIf: o ? { etagMatches: o.etag } : { etagDoesNotMatch: '*' },
      httpMetadata: { contentType: 'application/json' }
    });
    if (ok) {
      if (key.startsWith(DIR)) ctx.waitUntil(caches.default.delete(new URL('/' + key, req.url).href));
      return result;
    }
  }
  throw new Fail('Server sedang sibuk, coba lagi', 409);
}

const monthFile = m => `${DIR}${m}.json`;
const months = async env => (await read(env, DIR + 'index.json', { months: [] })).months;
const allItems = async env => (await Promise.all((await months(env)).map(async m =>
  (await read(env, monthFile(m), { items: [] })).items.map(x => ({ ...x, month: m }))))).flat();
const delCover = (env, key) => key && env.R2_BUCKET.delete(key);
const profile = u => ({ username: u.username, name: u.name, wa: u.wa, ig: u.ig, pinned: !!u.pinned });

function cleanWa(v) {
  let n = String(v || '').replace(/\D/g, '');
  if (n.startsWith('0')) n = '62' + n.slice(1);
  if (n.startsWith('8')) n = '62' + n;
  if (!/^628\d{7,12}$/.test(n)) throw new Fail('Nomor WhatsApp tidak valid');
  return n;
}
const cleanIg = v => String(v || '').trim().replace(/^.*instagram\.com\//, '').replace(/^@/, '').replace(/[^\w.]/g, '').slice(0, 30);
const text = (v, max, label) => {
  const s = String(v || '').trim().slice(0, max);
  if (!s) throw new Fail(label + ' wajib diisi');
  return s;
};

async function syncProfile(env, ctx, req, u) {
  for (const m of await months(env)) {
    const has = (await read(env, monthFile(m), { items: [] })).items.some(x => x.owner === u.username);
    if (has) await mutate(env, ctx, req, monthFile(m), { items: [] }, d => d.items.forEach(x => {
      if (x.owner === u.username) Object.assign(x, { name: u.name, wa: u.wa, ig: u.ig, pinned: !!u.pinned });
    }));
  }
}

async function removeEntry(env, ctx, req, month, id, owner) {
  if (!/^\d{4}-\d{2}$/.test(month)) throw new Fail('Bulan tidak valid');
  return mutate(env, ctx, req, monthFile(month), { items: [] }, d => {
    const i = d.items.findIndex(x => x.id === id && (!owner || x.owner === owner));
    if (i < 0) throw new Fail('Sesi tidak ditemukan', 404);
    return d.items.splice(i, 1)[0];
  });
}

async function saveSession(env, ctx, req, username, id) {
  if (+req.headers.get('Content-Length') > 300000) throw new Fail('Unggahan terlalu besar', 413);
  const f = await req.formData();
  const date = String(f.get('date'));
  if (!/^20\d\d-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/.test(date)) throw new Fail('Tanggal tidak valid');
  const start = String(f.get('start')), end = String(f.get('end'));
  if (![start, end].every(t => /^([01]\d|2[0-3]):[0-5]\d$/.test(t))) throw new Fail('Jam tidak valid');
  let link;
  try { link = new URL(f.get('link')); } catch { throw new Fail('Link galeri tidak valid'); }
  if (link.protocol !== 'https:') throw new Fail('Link harus diawali https://');
  const spot = text(f.get('spot'), 60, 'Lokasi');
  const spots = (await read(env, CONF, {})).spots || [];
  if (spots.length && !spots.includes(spot)) throw new Fail('Pilih lokasi dari daftar');

  const u = (await read(env, USERS, { users: [] })).users.find(x => x.username === username);
  if (!u) throw new Fail('Akun tidak ditemukan', 401);

  const month = date.slice(0, 7), oldMonth = String(f.get('month') || '');
  let old = null;
  if (id) {
    old = (await read(env, monthFile(oldMonth), { items: [] })).items.find(x => x.id === id && x.owner === username);
    if (!old) throw new Fail('Sesi tidak ditemukan', 404);
  }

  let cover = old?.cover, uploaded = null;
  const file = f.get('cover');
  if (file && file.size) {
    if (file.size > 150000) throw new Fail('Sampul terlalu besar');
    const buf = await file.arrayBuffer(), h = new Uint8Array(buf, 0, 12);
    const webp = String.fromCharCode(...h.slice(8, 12)) === 'WEBP', jpg = h[0] === 0xff && h[1] === 0xd8;
    if (!webp && !jpg) throw new Fail('Format sampul harus WebP/JPEG');
    uploaded = cover = `${DIR}covers/${crypto.randomUUID()}.${webp ? 'webp' : 'jpg'}`;
    await env.R2_BUCKET.put(cover, buf, { httpMetadata: { contentType: webp ? 'image/webp' : 'image/jpeg' } });
  }
  if (!cover) throw new Fail('Foto sampul wajib diunggah');

  const item = { id: id || crypto.randomUUID(), owner: username, name: u.name, wa: u.wa, ig: u.ig,
    pinned: !!u.pinned, date, start, end, spot, link: link.href, cover, created: old?.created || Date.now() };
  try {
    await mutate(env, ctx, req, monthFile(month), { items: [] }, d => {
      const i = d.items.findIndex(x => x.id === item.id);
      if (i >= 0) d.items[i] = item; else d.items.push(item);
    });
  } catch (e) { await delCover(env, uploaded); throw e; }
  await mutate(env, ctx, req, DIR + 'index.json', { months: [] }, d => {
    d.months = [...new Set([...d.months, month])].sort().reverse();
  });
  if (old && oldMonth !== month) await removeEntry(env, ctx, req, oldMonth, id, username);
  if (old && uploaded) await delCover(env, old.cover);
  return item;
}

async function api(req, env, ctx, path) {
  const method = req.method;
  const body = async () => { try { return await req.json(); } catch { throw new Fail('Data tidak valid'); } };

  if (path === 'register' && method === 'POST') {
    const b = await body(), conf = await read(env, CONF, {});
    if (!conf.invite || b.invite !== conf.invite) throw new Fail('Kode undangan salah atau pendaftaran ditutup', 403);
    const username = String(b.username || '').trim().toLowerCase();
    if (!/^[a-z][a-z0-9_.]{2,23}$/.test(username)) throw new Fail('Username 3–24 karakter, diawali huruf');
    if (String(b.password || '').length < 8) throw new Fail('Password minimal 8 karakter');
    const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    const u = { username, name: text(b.name, 40, 'Nama brand'), wa: cleanWa(b.wa), ig: cleanIg(b.ig), salt, hash: await hashPw(b.password, salt) };
    await mutate(env, ctx, req, USERS, { users: [] }, d => {
      if (d.users.some(x => x.username === username || x.wa === u.wa)) throw new Fail('Username atau nomor WA sudah terdaftar');
      d.users.push(u);
    });
    return json({ token: await sign(env, username), user: profile(u) });
  }

  if (path === 'login' && method === 'POST') {
    const b = await body(), id = String(b.id || '').trim().toLowerCase();
    let wa = null;
    try { wa = cleanWa(id); } catch {}
    const u = (await read(env, USERS, { users: [] })).users.find(x => x.username === id || (wa && /^[\d+\s-]+$/.test(id) && x.wa === wa));
    if (!u || u.hash !== await hashPw(String(b.password), u.salt)) throw new Fail('Akun atau password salah', 401);
    return json({ token: await sign(env, u.username), user: profile(u) });
  }

  if (path === 'spots' && method === 'GET') return json({ spots: (await read(env, CONF, {})).spots || [] });

  if (path.startsWith('admin')) {
    if (!env.WORKER_SECRET || req.headers.get('Authorization') !== 'Admin ' + env.WORKER_SECRET) throw new Fail('Kunci admin salah', 401);
    if (method === 'GET') {
      const d = await read(env, USERS, { users: [] });
      const conf = await read(env, CONF, {});
      return json({ invite: conf.invite || '', spots: conf.spots || [], users: d.users.map(profile), items: await allItems(env) });
    }
    const b = await body();
    if (path === 'admin/config') {
      const spots = [...new Set(String(b.spots || '').split('\n').map(x => x.trim().slice(0, 60)).filter(Boolean))].slice(0, 50);
      await env.R2_BUCKET.put(CONF, JSON.stringify({ invite: String(b.invite || '').trim(), spots }));
    } else if (path === 'admin/reset') {
      if (String(b.password || '').length < 8) throw new Fail('Password minimal 8 karakter');
      await mutate(env, ctx, req, USERS, { users: [] }, async d => {
        const x = d.users.find(x => x.username === b.username);
        if (!x) throw new Fail('Akun tidak ditemukan', 404);
        x.hash = await hashPw(b.password, x.salt);
      });
    }
    else if (path === 'admin/pin') {
      const u = await mutate(env, ctx, req, USERS, { users: [] }, d => {
        const x = d.users.find(x => x.username === b.username);
        if (!x) throw new Fail('Akun tidak ditemukan', 404);
        x.pinned = !!b.pinned;
        return x;
      });
      await syncProfile(env, ctx, req, u);
    } else if (path === 'admin/delete') {
      const x = await removeEntry(env, ctx, req, String(b.month), b.id);
      await delCover(env, x.cover);
    } else throw new Fail('Tidak ditemukan', 404);
    return json({ ok: true });
  }

  const username = await verify(env, req);
  if (path === 'me' && method === 'PUT') {
    const b = await body();
    if (b.password && b.password.length < 8) throw new Fail('Password minimal 8 karakter');
    const u = await mutate(env, ctx, req, USERS, { users: [] }, async d => {
      const x = d.users.find(x => x.username === username);
      if (!x) throw new Fail('Akun tidak ditemukan', 401);
      const wa = cleanWa(b.wa);
      if (d.users.some(y => y !== x && y.wa === wa)) throw new Fail('Nomor WA dipakai akun lain');
      if (b.password) {
        if (x.hash !== await hashPw(String(b.oldPassword), x.salt)) throw new Fail('Password lama salah');
        x.hash = await hashPw(b.password, x.salt);
      }
      Object.assign(x, { name: text(b.name, 40, 'Nama brand'), wa, ig: cleanIg(b.ig) });
      return x;
    });
    await syncProfile(env, ctx, req, u);
    return json({ user: profile(u) });
  }
  if (path === 'sessions' && method === 'GET') return json({ items: (await allItems(env)).filter(x => x.owner === username) });
  if (path === 'sessions' && method === 'POST') return json(await saveSession(env, ctx, req, username));
  const m = path.match(/^sessions\/([\w-]+)$/);
  if (m && method === 'PUT') return json(await saveSession(env, ctx, req, username, m[1]));
  if (m && method === 'DELETE') {
    const x = await removeEntry(env, ctx, req, new URL(req.url).searchParams.get('month'), m[1], username);
    await delCover(env, x.cover);
    return json({ ok: true });
  }
  throw new Fail('Tidak ditemukan', 404);
}

async function publicFile(req, env, ctx, key) {
  const url = new URL(req.url), cacheKey = url.origin + url.pathname;
  const hit = await caches.default.match(cacheKey);
  if (hit) return hit;
  const o = await env.R2_BUCKET.get(key);
  if (!o && key !== DIR + 'index.json') return new Response('Not found', { status: 404, headers: CORS });
  const res = new Response(o ? o.body : '{"months":[]}', { headers: {
    ...CORS,
    'Content-Type': o?.httpMetadata?.contentType || 'application/json',
    'Cache-Control': key.startsWith(DIR + 'covers/') ? 'public, max-age=31536000, immutable' : PUB
  } });
  ctx.waitUntil(caches.default.put(cacheKey, res.clone()));
  return res;
}

// Mengembalikan null bila path bukan milik Cijapati (mudah digabung ke Worker lama)
export async function handleCijapati(req, env, ctx) {
  const path = new URL(req.url).pathname.slice(1);
  if (!path.startsWith('cj/api/') && !path.startsWith(DIR)) return null;
  if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
  try {
    if (path.startsWith(DIR)) return await publicFile(req, env, ctx, path);
    if (!env.WORKER_SECRET) throw new Fail('WORKER_SECRET belum diatur', 500);
    return await api(req, env, ctx, path.slice(7));
  } catch (e) {
    if (!(e instanceof Fail)) console.error(e);
    return json({ error: e instanceof Fail ? e.message : 'Kesalahan server' }, e.status || 500);
  }
}

export default {
  async fetch(req, env, ctx) {
    return (await handleCijapati(req, env, ctx)) || new Response('Not found', { status: 404 });
  }
};
