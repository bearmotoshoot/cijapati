// worker.js
// Binding: R2_BUCKET (R2)
// Secret: WORKER_SECRET (tanda tangan token, minimal 32 karakter acak).
// Owner admin ditetapkan melalui username akun fotografer, bukan password admin terpisah.
const DIR = 'cijapati-dir/', USERS = '_private/photographers.json', CONF = '_private/config.json';
const FAILS = '_private/fail/';
const QRIS = DIR + 'qris/';
// Logo FG dipakai bersama banyak sesi: hanya dihapus saat diganti, bukan saat sesi dihapus
const LOGO = DIR + 'covers/logo-';
const enc = new TextEncoder();
const CORS = {
  'Access-Control-Allow-Origin': 'https://fotocijapati.my.id', // domain web; tambahan lain di ORIGINS
  'Access-Control-Allow-Headers': 'Authorization, Content-Type',
  'Access-Control-Allow-Methods': 'GET, POST, PUT, DELETE, OPTIONS'
};
// Hanya web ini yang boleh memanggil API dari browser
const ORIGINS = ['https://fotocijapati.my.id', 'https://www.fotocijapati.my.id', 'https://fotocijapati.pages.dev'];
const SESSION = 6 * 36e5; // semua sesi, termasuk owner/admin, maksimal 6 jam sejak login
const OWNER_USERNAME = 'bearmotoshoot'; // satu-satunya akun yang boleh mengakses panel admin
const MINPW = 6; // hanya berlaku untuk password baru; akun lama tetap bisa login
const CACHE_HOST = 'https://fotocijapati.my.id'; // satu kunci cache untuk domain dengan dan tanpa www
const KEEP = 12, COPY_MAX = 300; // jumlah backup disimpan; maksimal foto disalin sekali jalan
const PUB = 'public, max-age=300, s-maxage=300'; // 5 menit: hapus cache hanya berlaku di data center setempat
// Satu-satunya file R2 yang boleh dibaca publik (selain ini, mis. _private/, ditolak)
const PUBLIC_KEY = /^cijapati-dir\/(?:index\.json|\d{4}-(?:0[1-9]|1[0-2])\.json|(?:covers|qris)\/[\w-]+(?:\.[\w-]+)*\.(?:webp|jpe?g|png|WEBP|JPE?G|PNG))$/;

const cacheControl = key => key.startsWith(DIR + 'covers/') || key.startsWith(QRIS) ? 'public, max-age=31536000, immutable' : 'public, max-age=60';

// Bila PUBLIC_BUCKET dipasang: semua key cijapati-dir/ ada di bucket publik, sisanya (_private/) tetap privat
function withPublicBucket(env) {
  // Baru pindah setelah CDN_URL diisi; sebelumnya bucket publik hanya diisi lewat tombol backup
  if (!env.PUBLIC_BUCKET || !env.CDN_URL) return env;
  const pick = key => key.startsWith(DIR) ? env.PUBLIC_BUCKET : env.R2_BUCKET;
  return { ...env, R2_BUCKET: {
    get: (key, o) => pick(key).get(key, o),
    head: key => pick(key).head(key),
    delete: key => pick(key).delete(key),
    list: o => pick(o.prefix).list(o),
    put: (key, value, o = {}) => pick(key).put(key, value, key.startsWith(DIR)
      ? { ...o, httpMetadata: { ...o.httpMetadata, cacheControl: cacheControl(key) } } : o)
  } };
}

class Fail extends Error { constructor(msg, status = 400) { super(msg); this.status = status; } }
const SEC_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Frame-Options': 'DENY'
};
const json = (d, status = 200) => new Response(JSON.stringify(d), {
  status, headers: { ...CORS, ...SEC_HEADERS, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
});

const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const tokenSecret = env => env.TOKEN_SECRET || env.WORKER_SECRET;
const hmacKey = (env, secret = env.WORKER_SECRET) => crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
const hmac = async (env, s, secret = env.WORKER_SECRET) => b64(await crypto.subtle.sign('HMAC', await hmacKey(env, secret), enc.encode(s)));
// Password baru memakai PBKDF2-SHA256 (per-user salt, tidak bergantung pada WORKER_SECRET/TOKEN_SECRET).
// Format lama (h1. dan SHA-256) tetap didukung agar 41 akun fotografer yang ada tidak perlu reset password.
const pbkdf2 = async (pw, salt, iter = 100000) => {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode('cijapati:' + salt), iterations: iter, hash: 'SHA-256' }, key, 256);
  return 'p2.' + b64(bits);
};
const hashPw = async (env, pw, salt) => pbkdf2(pw, salt);
async function matchPw(env, pw, u) {
  if (u.hash.startsWith('p2.')) return u.hash === await pbkdf2(pw, u.salt);
  if (u.hash.startsWith('h1.')) return u.hash === ('h1.' + await hmac(env, 'user:' + u.salt + ':' + pw, env.WORKER_SECRET));
  return u.hash === b64(await crypto.subtle.digest('SHA-256', enc.encode(u.salt + ':' + pw))); // format lama
}
// Berubah otomatis saat password diganti, sehingga sesi lama langsung tidak berlaku
const stamp = async (env, u) => (await hmac(env, 'sesi:' + u.hash, tokenSecret(env))).slice(0, 16);

async function sign(env, u, expiresAt = Date.now() + SESSION) {
  // Saat profil disimpan atau password diganti, token baru tetap memakai batas sesi login awal.
  const body = b64(enc.encode(JSON.stringify({ username: u.username, v: await stamp(env, u), sv: 2, iat: expiresAt - SESSION, exp: expiresAt })));
  return body + '.' + b64(await crypto.subtle.sign('HMAC', await hmacKey(env, tokenSecret(env)), enc.encode(body)));
}
async function verify(env, req) {
  try {
    const header = req.headers.get('Authorization') || '';
    if (!header.startsWith('Bearer ')) throw 0;
    const [body, sig] = header.slice(7).split('.');
    if (!body || !sig || !await crypto.subtle.verify('HMAC', await hmacKey(env, tokenSecret(env)), unb64(sig), enc.encode(body))) throw 0;
    const p = JSON.parse(new TextDecoder().decode(unb64(body)));
    if (p.sv !== 2 || !Number.isFinite(p.iat) || p.iat > Date.now() || !Number.isFinite(p.exp) || p.exp - p.iat !== SESSION || p.exp <= Date.now()) throw 0;
    return p;
  } catch { throw new Fail('Sesi habis, silakan login lagi', 401); }
}

// 5 kali salah dari IP yang sama = dikunci 15 menit
async function limit(env, req, scope, check, message) {
  const ip = req.headers.get('CF-Connecting-IP') || 'lokal';
  const key = FAILS + b64(await crypto.subtle.digest('SHA-256', enc.encode(scope + '|' + ip)));
  const fail = await read(env, key, { n: 0, at: 0 });
  const fresh = Date.now() - fail.at < 9e5;
  if (fresh && fail.n >= 5) throw new Fail('Terlalu banyak percobaan, coba lagi 15 menit lagi', 429);
  if (!await check()) {
    await env.R2_BUCKET.put(key, JSON.stringify({ n: fresh ? fail.n + 1 : 1, at: Date.now() }));
    throw new Fail(message, 401);
  }
  if (fail.n) await env.R2_BUCKET.delete(key);
}
async function requireOwner(env, req) {
  const session = await verify(env, req);
  const account = (await read(env, USERS, { users: [] })).users.find(x => x.username === session.username);
  if (!account || account.pending || account.disabled || session.v !== await stamp(env, account))
    throw new Fail('Sesi habis atau akun tidak aktif, silakan login lagi', 401);
  if (account.username !== OWNER_USERNAME) throw new Fail('Panel admin hanya dapat diakses owner Bear Motoshoot', 403);
  return { session, account };
}

// ===== D1 Database Helpers (aktif otomatis bila binding env.DB dipasang) =====
const rowToUser = r => ({
  username: r.username, name: r.name, wa: r.wa || '', ig: r.ig || '', logo: r.logo || '',
  salt: r.salt, hash: r.hash, role: r.role || 'fg',
  pending: !!r.pending, disabled: !!r.disabled
});
async function d1ReadUsers(env) {
  const { results } = await env.DB.prepare('SELECT username,name,wa,ig,logo,salt,hash,role,pending,disabled FROM users').all();
  return results && results.length ? { users: results.map(rowToUser) } : null;
}
async function d1WriteConfig(env, data) {
  if (!env.DB) return;
  await env.DB.prepare(
    "INSERT OR REPLACE INTO config (key, value, updated_at) VALUES ('app', ?, datetime('now'))"
  ).bind(JSON.stringify(data)).run();
}
// Semua baris dikirim sebagai satu JSON, jadi jumlah query tetap kecil berapa pun datanya
const USER_COLS = ['username','name','wa','ig','logo','salt','hash','role','pending','disabled'];
const SESSION_COLS = ['id','owner','name','date','month','start','end','spot','link','cover'];
const insertRows = (env, table, cols, rows) => env.DB.prepare(
  `INSERT OR REPLACE INTO ${table} (${cols.map(c => `"${c}"`).join(',')}) ` +
  `SELECT ${cols.map(c => `json_extract(value,'$.${c}')`).join(',')} FROM json_each(?)`
).bind(JSON.stringify(rows));
const userRow = u => ({
  username: u.username, name: u.name || u.username, wa: u.wa || '', ig: u.ig || '', logo: u.logo || '',
  salt: u.salt || '', hash: u.hash || '', role: u.role || 'fg', pending: u.pending ? 1 : 0, disabled: u.disabled ? 1 : 0
});
const sessionRow = (s, month) => ({
  id: s.id, owner: s.owner || '', name: s.name || '', date: s.date || '', month,
  start: s.start || '', end: s.end || '', spot: s.spot || 'Cijapati', link: s.link || '', cover: s.cover || ''
});
// Hanya baris yang berubah atau hilang
function diff(before, after, key) {
  const old = new Map(before.map(x => [x[key], JSON.stringify(x)]));
  const keep = new Set(after.map(x => x[key]));
  return {
    changed: after.filter(x => old.get(x[key]) !== JSON.stringify(x)),
    removed: before.filter(x => !keep.has(x[key])).map(x => x[key])
  };
}
async function d1SaveUsers(env, before, after) {
  const { changed, removed } = diff(before.map(userRow), after.map(userRow), 'username');
  const stmts = [];
  if (removed.length) stmts.push(env.DB.prepare('DELETE FROM users WHERE username IN (SELECT value FROM json_each(?))').bind(JSON.stringify(removed)));
  if (changed.length) stmts.push(insertRows(env, 'users', USER_COLS, changed));
  if (stmts.length) await env.DB.batch(stmts);
}
async function d1SaveMonth(env, month, before, after) {
  const { changed, removed } = diff(before.map(s => sessionRow(s, month)), after.map(s => sessionRow(s, month)), 'id');
  const stmts = [];
  // "month = ?" menjaga sesi yang baru dipindah ke bulan lain agar tidak ikut terhapus
  if (removed.length) stmts.push(env.DB.prepare('DELETE FROM sessions WHERE month = ? AND id IN (SELECT value FROM json_each(?))').bind(month, JSON.stringify(removed)));
  if (changed.length) stmts.push(insertRows(env, 'sessions', SESSION_COLS, changed));
  if (stmts.length) await env.DB.batch(stmts);
}
// Salin ulang seluruh isi R2 ke D1 (tombol di panel admin). Error sengaja diteruskan agar terlihat.
async function d1Resync(env) {
  if (!env.DB) throw new Fail('Binding DB belum terhubung', 500);
  const users = (await read(env, USERS, { users: [] })).users;
  const sessions = await allItems(env);
  const confFile = await env.R2_BUCKET.get(CONF);
  try {
    const stmts = [env.DB.prepare('DELETE FROM users'), env.DB.prepare('DELETE FROM sessions')];
    if (users.length) stmts.push(insertRows(env, 'users', USER_COLS, users.map(userRow)));
    if (sessions.length) stmts.push(insertRows(env, 'sessions', SESSION_COLS, sessions.map(s => sessionRow(s, s.month))));
    await env.DB.batch(stmts); // satu transaksi: bila gagal, data D1 lama tetap utuh
    if (confFile) await d1WriteConfig(env, await confFile.json());
  } catch (e) {
    throw new Fail('D1 Error: ' + (e?.message || String(e)), 500);
  }
  const count = async t => (await env.DB.prepare(`SELECT COUNT(*) AS n FROM ${t}`).first()).n;
  return { users: await count('users'), r2Users: users.length, sessions: await count('sessions'), r2Sessions: sessions.length };
}

async function read(env, key, fallback) {
  const o = await env.R2_BUCKET.get(key);
  return o ? o.json() : fallback;
}
// Baca-ubah-tulis dengan cek etag agar unggahan bersamaan tidak saling menimpa
// Bila env.DB terpasang, perubahan users/sessions ikut disinkronkan ke D1.
async function mutate(env, ctx, req, key, fallback, fn) {
  for (let i = 0; i < 5; i++) {
    const o = await env.R2_BUCKET.get(key);
    const data = o ? await o.json() : structuredClone(fallback);
    const before = structuredClone(data);
    const result = await fn(data);
    if (JSON.stringify(before) === JSON.stringify(data)) return result;
    const ok = await env.R2_BUCKET.put(key, JSON.stringify(data), {
      onlyIf: o ? { etagMatches: o.etag } : { etagDoesNotMatch: '*' },
      httpMetadata: { contentType: 'application/json' }
    });
    if (ok) {
      if (env.DB) {
        const m = key.match(/^cijapati-dir\/(\d{4}-\d{2})\.json$/);
        if (key === USERS) await d1SaveUsers(env, before.users, data.users).catch(e => console.error('D1 sync users:', e?.message));
        else if (m) await d1SaveMonth(env, m[1], before.items, data.items).catch(e => console.error('D1 sync month:', e?.message));
      }
      if (key.startsWith(DIR) || key === USERS || key === SCHED) ctx.waitUntil(purge(key));
      return result;
    }
  }
  throw new Fail('Server sedang sibuk, coba lagi', 409);
}

// Cache edge untuk daftar/tampilan agar tidak membaca R2 berulang. Jangan dipakai untuk akun atau proses simpan.
const inner = key => CACHE_HOST + '/__cache/' + key;
async function cached(env, ctx, key, fallback, name = key, pick = d => d) {
  const hit = await caches.default.match(inner(name));
  if (hit) return hit.json();
  const data = pick(await read(env, key, fallback)); // hanya hasil saringan yang masuk cache
  ctx.waitUntil(caches.default.put(inner(name), new Response(JSON.stringify(data), {
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=300' }
  })));
  return data;
}
const FG_LIST = 'fg-list'; // cache daftar FG publik: hanya nama dan logo
const SCHED_PUB = 'schedule-publik'; // cache jadwal publik
const purge = key => Promise.all([CACHE_HOST + '/' + key, inner(key), ...(key === USERS ? [inner(FG_LIST)] : []),
  ...(key === USERS || key === SCHED ? [inner(SCHED_PUB)] : [])]
  .map(u => caches.default.delete(u)));

// Jadwal kehadiran FG: diatur admin, disimpan privat
const SCHED = '_private/schedule.json';
const todayWib = () => new Date(Date.now() + 7 * 36e5).toISOString().slice(0, 10);
const isScheduleActive = x => {
  const s = new Date(Date.now() + 7 * 36e5).toISOString();
  const date = s.slice(0, 10), time = s.slice(11, 16);
  if (x.date > date) return true;
  if (x.date < date) return false;
  return !x.end || x.end > time;
};

// Satu jadwal per tanggal (data versi lama per lokasi digabung), yang lewat dibuang
const byDate = items => Object.values(items.filter(x => x.date >= todayWib()).reduce((m, x) => {
  const o = m[x.date] ||= { date: x.date, start: x.start || '', end: x.end || '', hidden: !!x.hidden, users: [] };
  o.users = [...new Set([...o.users, ...(x.users || [])])];
  return m;
}, {})).sort((a, b) => a.date.localeCompare(b.date));
const schedules = async env => byDate((await read(env, SCHED, { items: [] })).items);

// Sesi per bulan: month = 'latest', 'all', atau YYYY-MM. Tanpa month = semua (halaman versi lama)
// Hanya untuk admin dan fotografer: dibaca langsung dari R2 agar selalu terbaru
async function listSessions(env, req) {
  const all = await months(env);
  let month = new URL(req.url).searchParams.get('month') || 'all';
  if (month === 'latest') month = all[0] || 'all';
  const pick = month === 'all' ? all : all.filter(m => m === month);
  const items = (await Promise.all(pick.map(async m =>
    (await read(env, monthFile(m), { items: [] })).items.map(x => ({ ...x, month: m }))))).flat();
  return { items, months: all, month };
}

const monthFile = m => `${DIR}${m}.json`;
const months = async env => (await read(env, DIR + 'index.json', { months: [] })).months;
const allItems = async env => (await Promise.all((await months(env)).map(async m =>
  (await read(env, monthFile(m), { items: [] })).items.map(x => ({ ...x, month: m }))))).flat();
const delCover = (env, key) => key && !key.startsWith(LOGO) && env.R2_BUCKET.delete(key);
const profile = u => ({ username: u.username, name: u.name, wa: u.wa, ig: u.ig, role: u.username === OWNER_USERNAME ? 'owner' : 'photographer', pinned: !!u.pinned, pending: !!u.pending, disabled: !!u.disabled, logo: u.logo || '', foto: !u.noFoto, video: !u.noVideo });

function cleanWa(v) {
  let n = String(v || '').replace(/\D/g, '');
  if (n.startsWith('0')) n = '62' + n.slice(1);
  if (n.startsWith('8')) n = '62' + n;
  if (!/^628\d{7,12}$/.test(n)) throw new Fail('Nomor WhatsApp tidak valid');
  return n;
}
const cleanIg = v => String(v || '').trim().replace(/^.*instagram\.com\//, '').replace(/^@/, '').replace(/[^\w.]/g, '').slice(0, 30);
const text = (v, max, label) => {
  const s = clean(v, max);
  if (!s) throw new Fail(label + ' wajib diisi');
  return s;
};

const httpsUrl = v => {
  const s = String(v || '').trim();
  if (!s) return '';
  try {
    const u = new URL(s);
    if (u.protocol === 'https:' && s.length <= 500) return u.href;
  } catch {}
  throw new Fail('URL QRIS harus diawali https://');
};
const clean = (v, max) => String(v ?? '').replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, max);
function cleanSupports(list) {
  if (!Array.isArray(list)) throw new Fail('Daftar metode support tidak valid');
  if (list.length > 10) throw new Fail('Metode support maksimal 10');
  return list.map(x => ({ label: clean(x?.label, 30), number: clean(x?.number, 40), holder: clean(x?.holder, 60) }))
    .filter(x => x.label || x.number || x.holder)
    .map(x => {
      if (!x.label || !x.number) throw new Fail('Nama bank/e-wallet dan nomor wajib diisi');
      return x;
    });
}

// Unggah gambar QRIS ke R2 (file asli, tanpa kompresi ulang agar tetap bisa dipindai)
async function uploadQris(env, req) {
  const tooBig = () => new Fail('Gambar QRIS maksimal 1 MB', 413);
  if (+req.headers.get('Content-Length') > 1100000) throw tooBig();
  const file = (await req.formData()).get('qris');
  if (!file?.size) throw new Fail('Pilih gambar QRIS');
  if (file.size > 1e6) throw tooBig();
  const buf = await file.arrayBuffer(), h = new Uint8Array(buf, 0, Math.min(12, buf.byteLength));
  const type = h.length >= 4 && h[0] === 0x89 && h[1] === 0x50 && h[2] === 0x4e && h[3] === 0x47 ? 'png'
    : h.length >= 3 && h[0] === 0xff && h[1] === 0xd8 && h[2] === 0xff ? 'jpeg'
    : h.length >= 12 && String.fromCharCode(...h.slice(0, 4)) === 'RIFF' && String.fromCharCode(...h.slice(8, 12)) === 'WEBP' ? 'webp' : '';
  if (!type) throw new Fail('Format QRIS harus PNG, JPG, atau WebP');
  const key = `${QRIS}${crypto.randomUUID()}.${type === 'jpeg' ? 'jpg' : type}`;
  await env.R2_BUCKET.put(key, buf, { httpMetadata: { contentType: 'image/' + type } });
  return json({ url: new URL('/' + key, env.CDN_URL || req.url).href });
}

async function saveConfig(env, ctx, req, b) {
  let oldQris = '';
  const conf = await mutate(env, ctx, req, CONF, {}, d => {
    oldQris = d.qris || '';
    const spots = [...new Set(String(b.spots || '').split('\n').map(x => x.trim().slice(0, 60)).filter(Boolean))].slice(0, 50);
    // Field yang tidak dikirim (halaman admin versi lama) tidak ikut terhapus
    d.spots = spots;
    d.qris = b.qris === undefined ? d.qris || '' : httpsUrl(b.qris);
    d.supports = b.supports === undefined ? d.supports || [] : cleanSupports(b.supports);
    d.lapor = b.lapor === undefined ? d.lapor || '' : String(b.lapor).trim() ? cleanWa(b.lapor) : '';
    return { spots: d.spots, qris: d.qris, supports: d.supports, lapor: d.lapor };
  });
  if (env.DB) await d1WriteConfig(env, conf).catch(e => console.error('D1 write config:', e?.message));
  await purge(CONF);
  // Hapus gambar QRIS lama hanya bila filenya memang diganti (bukan sekadar ganti domain)
  if (oldQris) {
    try {
      const key = new URL(oldQris).pathname.slice(1);
      const kept = conf.qris ? new URL(conf.qris).pathname.slice(1) : '';
      if (key.startsWith(QRIS) && key !== kept) await env.R2_BUCKET.delete(key);
    } catch {}
  }
  return { qris: conf.qris, supports: conf.supports };
}

async function syncProfile(env, ctx, req, u) {
  for (const m of await months(env)) {
    await mutate(env, ctx, req, monthFile(m), { items: [] }, d => d.items.forEach(x => {
      if (x.owner !== u.username) return;
      Object.assign(x, { name: u.name, wa: u.wa, ig: u.ig, pinned: !!u.pinned });
      if (u.logo && x.cover?.startsWith(LOGO)) x.cover = u.logo;
    }));
  }
}

async function removeEntry(env, ctx, req, month, id, owner) {
  if (!/^\d{4}-\d{2}$/.test(month)) throw new Fail('Bulan tidak valid');
  return mutate(env, ctx, req, monthFile(month), { items: [] }, d => {
    const i = d.items.findIndex(x => x.id === id && (!owner || x.owner === owner));
    if (i < 0) throw new Fail('Sesi tidak ditemukan', 404);
    const [removed] = d.items.splice(i, 1);
    return { removed, empty: d.items.length === 0 };
  }).then(async ({ removed, empty }) => {
    // Gagal merapikan index tidak boleh menggagalkan penghapusan sesi
    if (empty) await dropMonth(env, ctx, req, month).catch(e => console.error(e));
    return removed;
  });
}

async function dropMonth(env, ctx, req, month) {
  const index = DIR + 'index.json', filled = async () => (await read(env, monthFile(month), { items: [] })).items.length > 0;
  if (await filled()) return;
  await mutate(env, ctx, req, index, { months: [] }, d => { d.months = d.months.filter(m => m !== month); });
  // Bila ada unggahan yang masuk bersamaan, kembalikan bulannya
  if (await filled()) await mutate(env, ctx, req, index, { months: [] }, d => {
    d.months = [...new Set([...d.months, month])].sort().reverse();
  });
}

async function saveSession(env, ctx, req, username, id) {
  // Ukur isi sebenarnya: Content-Length bisa tidak ada (chunked)
  const raw = await req.arrayBuffer();
  if (raw.byteLength > 300000) throw new Fail('Unggahan terlalu besar', 413);
  const f = await new Response(raw, { headers: { 'Content-Type': req.headers.get('Content-Type') || '' } }).formData();
  const date = String(f.get('date'));
  if (!/^20\d\d-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/.test(date) || new Date(date + 'T00:00Z').toISOString().slice(0, 10) !== date) throw new Fail('Tanggal tidak valid');
  const start = String(f.get('start')), end = String(f.get('end'));
  if (![start, end].every(t => /^([01]\d|2[0-3]):[0-5]\d$/.test(t))) throw new Fail('Jam tidak valid');
  let link;
  try { link = new URL(f.get('link')); } catch { throw new Fail('Link galeri tidak valid'); }
  if (link.protocol !== 'https:') throw new Fail('Link harus diawali https://');
  if (link.href.length > 500) throw new Fail('Link galeri maksimal 500 karakter');
  const spot = text(f.get('spot'), 60, 'Lokasi');
  const spots = (await read(env, CONF, {})).spots || [];
  if (!spots.length) throw new Fail('Daftar lokasi belum diatur developer');
  if (!spots.includes(spot)) throw new Fail('Pilih lokasi dari daftar');

  const u = (await read(env, USERS, { users: [] })).users.find(x => x.username === username);
  if (!u) throw new Fail('Akun tidak ditemukan', 401);

  const month = date.slice(0, 7), oldMonth = String(f.get('month') || '');
  let old = null;
  if (id) {
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(oldMonth)) throw new Fail('Bulan tidak valid');
    old = (await read(env, monthFile(oldMonth), { items: [] })).items.find(x => x.id === id && x.owner === username);
    if (!old) throw new Fail('Sesi tidak ditemukan', 404);
  }

  // Sesi lama yang punya foto sampul sendiri tetap memakainya; selain itu pakai logo FG
  const cover = old?.cover && !old.cover.startsWith(LOGO) ? old.cover : u.logo;
  if (!cover) throw new Fail('Unggah logo di tab Profil dulu');

  const item = { id: id || crypto.randomUUID(), owner: username, name: u.name, wa: u.wa, ig: u.ig,
    pinned: !!u.pinned, ...(old?.hidden && { hidden: true }), date, start, end, spot, link: link.href, cover, created: old?.created || Date.now() };
  await mutate(env, ctx, req, monthFile(month), { items: [] }, d => {
    const i = d.items.findIndex(x => x.id === item.id);
    if (i >= 0) d.items[i] = item; else d.items.push(item);
  });
  await mutate(env, ctx, req, DIR + 'index.json', { months: [] }, d => {
    d.months = [...new Set([...d.months, month])].sort().reverse();
  });
  if (old && oldMonth !== month) await removeEntry(env, ctx, req, oldMonth, id, username);
  return item;
}

async function saveLogo(env, ctx, req, username) {
  if (+req.headers.get('Content-Length') > 200000) throw new Fail('Unggahan terlalu besar', 413);
  const file = (await req.formData()).get('logo');
  if (!file?.size) throw new Fail('Pilih logo');
  if (file.size > 100000) throw new Fail('Logo terlalu besar', 413);
  const buf = await file.arrayBuffer(), h = new Uint8Array(buf);
  const webp = String.fromCharCode(...h.slice(8, 12)) === 'WEBP', jpg = h[0] === 0xff && h[1] === 0xd8;
  if (!webp && !jpg) throw new Fail('Format logo harus WebP/JPEG');
  const key = `${LOGO}${crypto.randomUUID()}.${webp ? 'webp' : 'jpg'}`;
  await env.R2_BUCKET.put(key, buf, { httpMetadata: { contentType: webp ? 'image/webp' : 'image/jpeg' } });
  let previous;
  const u = await mutate(env, ctx, req, USERS, { users: [] }, d => {
    const x = d.users.find(x => x.username === username);
    if (!x) throw new Fail('Akun tidak ditemukan', 401);
    previous = x.logo;
    x.logo = key;
    return x;
  });
  await syncProfile(env, ctx, req, u);
  // Dihapus setelah semua sesi pindah ke logo baru
  if (previous) await env.R2_BUCKET.delete(previous);
  return json({ user: profile(u) });
}

// Ganti satu gambar lama dengan versi kecil. Nama file baru, karena cache gambar berlaku setahun
async function shrinkImage(env, ctx, req) {
  if (+req.headers.get('Content-Length') > 200000) throw new Fail('Unggahan terlalu besar', 413);
  const f = await req.formData(), old = String(f.get('key')), file = f.get('image');
  if (!old.startsWith(DIR + 'covers/') || !PUBLIC_KEY.test(old) || !await env.R2_BUCKET.head(old)) throw new Fail('Gambar tidak ditemukan', 404);
  if (!file?.size || file.size > 100000) throw new Fail('Gambar tidak valid');
  const buf = await file.arrayBuffer(), h = new Uint8Array(buf);
  const webp = String.fromCharCode(...h.slice(8, 12)) === 'WEBP', jpg = h[0] === 0xff && h[1] === 0xd8;
  if (!webp && !jpg) throw new Fail('Format harus WebP/JPEG');
  const prefix = old.startsWith(LOGO) ? LOGO : DIR + 'covers/';
  const key = `${prefix}${crypto.randomUUID()}.${webp ? 'webp' : 'jpg'}`;
  await env.R2_BUCKET.put(key, buf, { httpMetadata: { contentType: webp ? 'image/webp' : 'image/jpeg' } });
  await mutate(env, ctx, req, USERS, { users: [] }, d => d.users.forEach(u => { if (u.logo === old) u.logo = key; }));
  for (const m of await months(env)) {
    if (!(await read(env, monthFile(m), { items: [] })).items.some(x => x.cover === old)) continue;
    await mutate(env, ctx, req, monthFile(m), { items: [] }, d => d.items.forEach(x => { if (x.cover === old) x.cover = key; }));
  }
  // File lama dihapus terakhir, setelah semua rujukan pindah
  await env.R2_BUCKET.delete(old);
  await purge(old);
  return json({ ok: true });
}

// URL QRIS lama (mis. *.workers.dev) diarahkan ke domain yang sedang dipakai
const qrisUrl = (v, base) => {
  if (!v) return '';
  const p = new URL(v).pathname;
  return p.startsWith('/' + QRIS) ? new URL(p, base).href : v;
};

// ---------- Nonaktifkan & hapus akun ----------
const setDisabled = (env, ctx, req, username, disabled) => mutate(env, ctx, req, USERS, { users: [] }, d => {
  const x = d.users.find(x => x.username === username && !x.pending);
  if (!x) throw new Fail('Akun tidak ditemukan', 404);
  x.disabled = disabled;
  return x;
});

async function deleteAccount(env, ctx, req, username) {
  // Dinonaktifkan dulu agar tidak ada unggahan baru; akun dihapus terakhir agar bisa diulang bila gagal
  const u = await setDisabled(env, ctx, req, username, true);
  if ((await backup(env)).left) throw new Fail('Backup foto belum lengkap. Tekan "Backup ke R2 sekarang" sampai selesai, lalu ulangi.', 409);
  for (const m of await months(env)) {
    if (!(await read(env, monthFile(m), { items: [] })).items.some(x => x.owner === username)) continue;
    const { covers, empty } = await mutate(env, ctx, req, monthFile(m), { items: [] }, d => {
      const covers = d.items.filter(x => x.owner === username).map(x => x.cover);
      d.items = d.items.filter(x => x.owner !== username);
      return { covers, empty: !d.items.length };
    });
    for (const key of covers) await delCover(env, key);
    if (empty) await dropMonth(env, ctx, req, m);
  }
  if (u.logo) await env.R2_BUCKET.delete(u.logo);
  await mutate(env, ctx, req, USERS, { users: [] }, d => { d.users = d.users.filter(x => x.username !== username); });
}

// ---------- Backup & pulihkan ----------
const bucket = env => { if (!env.BACKUP_BUCKET) throw new Fail('BACKUP_BUCKET belum dipasang di Worker', 500); return env.BACKUP_BUCKET; };
async function listKeys(b, prefix) {
  const keys = [];
  let cursor;
  do {
    const r = await b.list({ prefix, cursor });
    keys.push(...r.objects.map(o => o.key));
    cursor = r.truncated ? r.cursor : undefined;
  } while (cursor);
  return keys;
}
// Salin foto yang belum ada di tujuan (nama file unik, jadi tidak perlu disalin ulang)
async function copyImages(from, to) {
  let copied = 0, left = 0;
  for (const prefix of [DIR + 'covers/', QRIS]) {
    const have = new Set(await listKeys(to, prefix));
    for (const key of await listKeys(from, prefix)) {
      if (have.has(key)) continue;
      if (copied >= COPY_MAX) { left++; continue; }
      const o = await from.get(key);
      if (!o) continue;
      await to.put(key, await o.arrayBuffer(), { httpMetadata: o.httpMetadata });
      copied++;
    }
  }
  return { copied, left };
}
// Masa migrasi: salin file baru/berubah ke bucket publik, sedikit demi sedikit
async function syncPublic(env, max = 20) {
  if (!env.PUBLIC_BUCKET || env.CDN_URL) return 0; // setelah pindah, jangan timpa data baru dengan yang lama
  const list = async b => {
    const all = [];
    let cursor;
    do {
      const r = await b.list({ prefix: DIR, cursor });
      all.push(...r.objects);
      cursor = r.truncated ? r.cursor : undefined;
    } while (cursor);
    return all;
  };
  const have = new Map((await list(env.PUBLIC_BUCKET)).map(o => [o.key, o.etag]));
  const todo = (await list(env.R2_BUCKET)).filter(o => have.get(o.key) !== o.etag);
  for (const { key } of todo.slice(0, max)) {
    const o = await env.R2_BUCKET.get(key);
    if (o) await env.PUBLIC_BUCKET.put(key, await o.arrayBuffer(), { httpMetadata: { ...o.httpMetadata, cacheControl: cacheControl(key) } });
  }
  return Math.max(0, todo.length - max);
}
async function backup(env) {
  const b = bucket(env);
  const data = { created: new Date().toISOString(), users: (await read(env, USERS, { users: [] })).users,
    config: await read(env, CONF, {}), sessions: await allItems(env) };
  const name = data.created.slice(0, 19).replace(/:/g, '-');
  await b.put(`data/${name}.json`, JSON.stringify(data));
  const old = (await listKeys(b, 'data/')).sort().slice(0, -KEEP);
  if (old.length) await b.delete(old);
  const r = await copyImages(env.R2_BUCKET, b);
  return { name, copied: r.copied, left: r.left + await syncPublic(env) };
}
// Pulihkan hanya menambahkan yang hilang; data yang ada sekarang tidak ditimpa
async function restore(env, ctx, req, name) {
  if (!/^[\dT-]{19}$/.test(name)) throw new Fail('Nama backup tidak valid');
  const b = bucket(env), snap = await read({ R2_BUCKET: b }, `data/${name}.json`, null);
  if (!snap) throw new Fail('Backup tidak ditemukan', 404);
  const images = await copyImages(b, env.R2_BUCKET);
  const users = await mutate(env, ctx, req, USERS, { users: [] }, d => {
    const add = snap.users.filter(u => !d.users.some(x => x.username === u.username || x.wa === u.wa));
    d.users.push(...add);
    return add.length;
  });
  let sessions = 0;
  const have = new Set((await allItems(env)).map(x => x.id)), byMonth = {};
  for (const { month, ...item } of snap.sessions) if (!have.has(item.id)) (byMonth[month] ||= []).push(item);
  for (const [month, add] of Object.entries(byMonth)) {
    sessions += await mutate(env, ctx, req, monthFile(month), { items: [] }, d => {
      const fresh = add.filter(x => !d.items.some(y => y.id === x.id));
      d.items.push(...fresh);
      return fresh.length;
    });
    await mutate(env, ctx, req, DIR + 'index.json', { months: [] }, d => { d.months = [...new Set([...d.months, month])].sort().reverse(); });
  }
  if (!await env.R2_BUCKET.head(CONF)) { await env.R2_BUCKET.put(CONF, JSON.stringify(snap.config)); await purge(CONF); }
  return { users, sessions, ...images };
}

// Pembatas bawaan Cloudflare (dilewati bila binding belum dipasang)
async function throttle(limiter, req) {
  if (limiter && !(await limiter.limit({ key: req.headers.get('CF-Connecting-IP') || 'lokal' })).success)
    throw new Fail('Terlalu banyak permintaan, tunggu 1 menit', 429);
}

// Yang disimpan di cache hanya angkanya, bukan data akun
async function countPhotographers(env, ctx) {
  const hit = await caches.default.match(inner('stats'));
  if (hit) return hit.json();
  const users = (await read(env, USERS, { users: [] })).users;
  const data = { photographers: users.filter(u => !u.pending && !u.disabled).length };
  ctx.waitUntil(caches.default.put(inner('stats'), new Response(JSON.stringify(data), {
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=300' }
  })));
  return data;
}

async function api(req, env, ctx, path) {
  const method = req.method;
  const body = async () => { try { return await req.json(); } catch { throw new Fail('Data tidak valid'); } };

  if ((path === 'login' || path === 'register') && method === 'POST') await throttle(env.RL_AUTH, req);
  if (path.startsWith('admin')) await throttle(env.RL_ADMIN, req);

  if (path === 'register' && method === 'POST') {
    const b = await body();
    const username = String(b.username || '').trim().toLowerCase();
    if (/\s/.test(username)) throw new Fail('Username tidak boleh pakai spasi');
    if (!/^[a-z][a-z0-9_.]{2,23}$/.test(username)) throw new Fail('Username 3–24 karakter, diawali huruf');
    if (String(b.password || '').length < MINPW) throw new Fail(`Password minimal ${MINPW} karakter`);
    const salt = b64(crypto.getRandomValues(new Uint8Array(16)));
    const u = { username, name: text(b.name, 40, 'Nama brand'), wa: cleanWa(b.wa), ig: cleanIg(b.ig), salt, hash: await hashPw(env, String(b.password), salt), pending: true, created: Date.now() };
    await mutate(env, ctx, req, USERS, { users: [] }, d => {
      if (d.users.some(x => x.username === username || x.wa === u.wa)) throw new Fail('Username atau nomor WA sudah terdaftar');
      if (d.users.filter(x => x.pending).length >= 30) throw new Fail('Antrean pendaftaran penuh, coba lagi nanti', 429);
      d.users.push(u);
    });
    return json({ pending: true }); // token baru diberikan setelah disetujui developer
  }

  if (path === 'login' && method === 'POST') {
    const b = await body(), id = String(b.id || '').trim().toLowerCase();
    let wa = null;
    try { wa = cleanWa(id); } catch {}
    const u = (await read(env, USERS, { users: [] })).users.find(x => x.username === id || (wa && /^[\d+\s-]+$/.test(id) && x.wa === wa));
    await limit(env, req, 'login:' + (u?.username || id), async () => !!u && matchPw(env, String(b.password), u), 'Akun atau password salah');
    if (u.pending) throw new Fail('Akun menunggu persetujuan developer', 403);
    if (u.disabled) throw new Fail('Akun dinonaktifkan, hubungi admin', 403);
    if (!u.hash.startsWith('p2.')) { // perbarui penyimpanan password lama tanpa mengganggu pengguna
      const hash = await hashPw(env, String(b.password), u.salt);
      await mutate(env, ctx, req, USERS, { users: [] }, d => { const x = d.users.find(x => x.username === u.username); if (x) x.hash = hash; });
      u.hash = hash;
    }
    return json({ token: await sign(env, u), user: profile(u) });
  }

  if (path === 'spots' && method === 'GET') {
    const res = json({ spots: (await cached(env, ctx, CONF, {})).spots || [] });
    res.headers.set('Cache-Control', PUB);
    return res;
  }

  // Publik: hanya data support, tanpa data sensitif
  if (path === 'about' && method === 'GET') {
    const c = await cached(env, ctx, CONF, {});
    const res = json({ qris: qrisUrl(c.qris, env.CDN_URL || req.url), supports: c.supports || [], lapor: c.lapor || '' });
    res.headers.set('Cache-Control', PUB);
    return res;
  }

  // Publik: hanya jumlah FG terdaftar (disetujui dan aktif), tanpa data akun
  if (path === 'stats' && method === 'GET') {
    const { photographers } = await countPhotographers(env, ctx);
    const res = json({ photographers });
    res.headers.set('Cache-Control', PUB);
    return res;
  }

  // Publik: catat klik sederhana untuk evaluasi album, galeri FG, booking, dan sponsor
  if (path === 'stat' && method === 'POST') {
    await throttle(env.RL_STAT, req);
    const b = await body().catch(() => ({}));
    const type = ['album', 'gallery', 'booking', 'sponsor'].includes(b.type) ? b.type : '';
    const key = String(b.key || '').trim().slice(0, 80);
    if (!type || !key) return json({ ok: false }, 400);
    await mutate(env, ctx, req, '_private/stats.json', { album: {}, gallery: {}, booking: {}, sponsor: {} }, d => {
      d[type] ||= {};
      if (!(key in d[type]) && Object.keys(d[type]).length >= 200) return;
      d[type][key] = (d[type][key] || 0) + 1;
    });
    return json({ ok: true });
  }

  // Publik: daftar sponsor aktif + nomor WA ajukan sponsor
  if (path === 'sponsors' && method === 'GET') {
    const d = await cached(env, ctx, '_private/sponsors.json', { wa: '', items: [] });
    const res = json({ wa: d.wa || '', items: (d.items || []).filter(x => !x.hidden) });
    res.headers.set('Cache-Control', 'public, max-age=60');
    return res;
  }

  // Publik: daftar semua FG aktif (tanpa username/kontak privat)
  if (path === 'photographers' && method === 'GET') {
    const items = await cached(env, ctx, USERS, { users: [] }, FG_LIST,
      d => d.users.filter(u => !u.pending && !u.disabled).map(u => ({ name: u.name, logo: u.logo || '' })));
    const res = json({ items });
    res.headers.set('Cache-Control', 'public, max-age=120');
    return res;
  }

  // Publik: jadwal tampil yang belum lewat jam selesai (maks 2 jadwal), hanya FG aktif, tanpa username
  if (path === 'schedule' && method === 'GET') {
    const hit = await caches.default.match(inner(SCHED_PUB));
    if (hit) {
      const res = json(await hit.json());
      res.headers.set('Cache-Control', 'public, max-age=60');
      return res;
    }
    const [list, d] = await Promise.all([schedules(env), read(env, USERS, { users: [] })]);
    const active = new Map(d.users.filter(u => !u.pending && !u.disabled).map(u => [u.username, u]));
    const data = { items: list.filter(x => !x.hidden && isScheduleActive(x)).slice(0, 2).map(x => ({
      date: x.date, start: x.start, end: x.end,
      fg: x.users.filter(n => active.has(n)).map(n => { const u = active.get(n); return { name: u.name, wa: u.wa, ig: u.ig, logo: u.logo || '', foto: !u.noFoto, video: !u.noVideo }; })
    })) };
    ctx.waitUntil(caches.default.put(inner(SCHED_PUB), new Response(JSON.stringify(data), {
      headers: { 'Content-Type': 'application/json', 'Cache-Control': 'public, max-age=60' }
    })));
    const res = json(data);
    res.headers.set('Cache-Control', 'public, max-age=60');
    return res;
  }

  if (path.startsWith('admin')) {
    await requireOwner(env, req);
    if (path === 'admin/backup' && method === 'GET') {
      const d = await read(env, USERS, { users: [] });
      // Unduhan tanpa hash/salt; backup lengkap tetap ada di bucket privat
      return json({ created: new Date().toISOString(), users: d.users.map(({ hash, salt, ...u }) => u), config: await read(env, CONF, {}), sessions: await allItems(env) });
    }
    if (path === 'admin/backups' && method === 'GET') return json({ backups: (await listKeys(bucket(env), 'data/')).map(k => k.slice(5, -5)).sort().reverse() });
    if (path === 'admin/backup-now' && method === 'POST') return json(await backup(env));
    if (path === 'admin/stats' && method === 'GET') return json(await read(env, '_private/stats.json', { album: {}, gallery: {}, booking: {}, sponsor: {} }));
    if (path === 'admin/sponsors' && method === 'GET') return json(await read(env, '_private/sponsors.json', { wa: '', items: [] }));
    if (path === 'admin/sponsors' && method === 'POST') {
      const b = await body();
      if (b.setWa) {
        const wa = String(b.wa || '').replace(/\D+/g, '').replace(/^0/, '62').slice(0, 20);
        await mutate(env, ctx, req, '_private/sponsors.json', { wa: '', items: [] }, d => { d.wa = wa; });
        ctx.waitUntil(purge('_private/sponsors.json'));
        return json({ ok: true, wa });
      }
      const id = String(b.id || '').trim() || ('sp-' + Date.now().toString(36));
      await mutate(env, ctx, req, '_private/sponsors.json', { wa: '', items: [] }, d => {
        const list = d.items || [];
        if (b.remove) { d.items = list.filter(x => x.id !== id); return; }
        if (b.toggle) {
          d.items = list.map(x => x.id === id ? { ...x, hidden: !x.hidden } : x);
          return;
        }
        const name = String(b.name || '').trim().slice(0, 50);
        const promo = String(b.promo || '').trim().slice(0, 90);
        const url = httpsUrl(String(b.url || '').trim().slice(0, 240));
        const logo = httpsUrl(String(b.logo || '').trim().slice(0, 240));
        const place = ['all', 'home', 'booking'].includes(b.place) ? b.place : 'all';
        if (!name || !url) throw new Fail('Nama dan URL https:// wajib diisi');
        const next = { id, name, promo, url, logo, place, hidden: !!b.hidden };
        const idx = list.findIndex(x => x.id === id);
        d.items = idx >= 0 ? list.map((x, i) => i === idx ? next : x) : [...list, next];
      });
      ctx.waitUntil(purge('_private/sponsors.json'));
      return json({ ok: true });
    }
    if (path === 'admin/schedule' && method === 'GET') return json({ items: await schedules(env) });
    if (path === 'admin/schedule' && method === 'POST') {
      const b = await body(), date = String(b.date || ''), start = String(b.start || ''), end = String(b.end || '');
      if (!/^20\d\d-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/.test(date) || new Date(date + 'T00:00Z').toISOString().slice(0, 10) !== date) throw new Fail('Tanggal tidak valid');
      if (!b.remove && ![start, end].every(t => /^([01]\d|2[0-3]):[0-5]\d$/.test(t))) throw new Fail('Jam tidak valid');
      if (!b.remove && date < todayWib()) throw new Fail('Tanggal sudah lewat');
      await mutate(env, ctx, req, SCHED, { items: [] }, d => {
        const list = byDate(d.items), old = list.find(x => x.date === date);
        d.items = list.filter(x => x.date !== date);
        if (!b.remove) d.items.push({ date, start, end, hidden: !!b.hidden, users: old?.users || [] });
      });
      return json({ ok: true });
    }
    if (method === 'GET') {
      const d = await read(env, USERS, { users: [] });
      const conf = await read(env, CONF, {});
      // Jumlah sesi dihitung dari semua bulan, bukan hanya bulan yang sedang ditampilkan
      const list = await listSessions(env, req), all = list.month === 'all' ? list.items : await allItems(env);
      const perOwner = {};
      for (const x of all) perOwner[x.owner] = (perOwner[x.owner] || 0) + 1;
      return json({ totalSessions: all.length, perOwner, spots: conf.spots || [], qris: qrisUrl(conf.qris, env.CDN_URL || req.url), supports: conf.supports || [], lapor: conf.lapor || '', users: d.users.map(profile), ...list });
    }
    if (path === 'admin/sync-d1' && method === 'POST') return json(await d1Resync(env));
    if (path === 'admin/qris' && method === 'POST') return uploadQris(env, req);
    if (path === 'admin/shrink' && method === 'POST') return shrinkImage(env, ctx, req);
    const b = await body();
    if (path === 'admin/backup-delete') {
      const name = String(b.name), key = `data/${name}.json`;
      if (!/^[\dT-]{19}$/.test(name)) throw new Fail('Nama backup tidak valid');
      if (!await bucket(env).head(key)) throw new Fail('Backup tidak ditemukan', 404);
      await bucket(env).delete(key); // foto di bucket backup dipakai bersama, jadi tidak ikut dihapus
      return json({ ok: true });
    }
    if (path === 'admin/restore') return json(await restore(env, ctx, req, String(b.name)));
    if (path === 'admin/config') {
      return json({ ok: true, ...await saveConfig(env, ctx, req, b) });
    } else if (path === 'admin/reset') {
      if (String(b.password || '').length < MINPW) throw new Fail(`Password minimal ${MINPW} karakter`);
      await mutate(env, ctx, req, USERS, { users: [] }, async d => {
        const x = d.users.find(x => x.username === b.username);
        if (!x) throw new Fail('Akun tidak ditemukan', 404);
        x.hash = await hashPw(env, String(b.password), x.salt);
      });
    }
    else if (path === 'admin/disable' || path === 'admin/delete-account') {
      const username = String(b.username);
      if (username === OWNER_USERNAME) throw new Fail('Akun owner tidak bisa dinonaktifkan atau dihapus');
      if (path === 'admin/disable') await setDisabled(env, ctx, req, username, !!b.disabled);
      else await deleteAccount(env, ctx, req, username);
    }
    else if (path === 'admin/pin') {
      const u = await mutate(env, ctx, req, USERS, { users: [] }, d => {
        const x = d.users.find(x => x.username === b.username);
        if (!x) throw new Fail('Akun tidak ditemukan', 404);
        x.pinned = !!b.pinned;
        return x;
      });
      await syncProfile(env, ctx, req, u);
    } else if (path === 'admin/approve' || path === 'admin/reject') {
      await mutate(env, ctx, req, USERS, { users: [] }, d => {
        const i = d.users.findIndex(x => x.username === b.username && x.pending);
        if (i < 0) throw new Fail('Pendaftaran tidak ditemukan', 404);
        if (path === 'admin/approve') d.users[i].pending = false; else d.users.splice(i, 1);
      });
    } else if (path === 'admin/delete') {
      const x = await removeEntry(env, ctx, req, String(b.month), b.id);
      await delCover(env, x.cover);
    } else throw new Fail('Tidak ditemukan', 404);
    return json({ ok: true });
  }

  const session = await verify(env, req), { username } = session;
  const account = (await read(env, USERS, { users: [] })).users.find(x => x.username === username);
  if (!account || account.pending || account.disabled) throw new Fail('Akun tidak aktif', 401);
  if (session.v !== await stamp(env, account)) throw new Fail('Sesi habis, silakan login lagi', 401);
  if (path === 'me' && method === 'GET') return json({ user: profile(account) });
  if (path === 'me/logo' && method === 'POST') return saveLogo(env, ctx, req, username);
  if (path === 'me' && method === 'PUT') {
    const b = await body();
    if (b.password && String(b.password).length < MINPW) throw new Fail(`Password minimal ${MINPW} karakter`);
    const u = await mutate(env, ctx, req, USERS, { users: [] }, async d => {
      const x = d.users.find(x => x.username === username);
      if (!x) throw new Fail('Akun tidak ditemukan', 401);
      const wa = cleanWa(b.wa);
      if (d.users.some(y => y !== x && y.wa === wa)) throw new Fail('Nomor WA dipakai akun lain');
      if (b.password) {
        if (!await matchPw(env, String(b.oldPassword), x)) throw new Fail('Password lama salah');
        x.hash = await hashPw(env, String(b.password), x.salt);
      }
      Object.assign(x, { name: text(b.name, 40, 'Nama brand'), wa, ig: cleanIg(b.ig) });
      return x;
    });
    await syncProfile(env, ctx, req, u);
    return json({ user: profile(u), token: await sign(env, u, session.exp) });
  }
  // Kehadiran FG pada tanggal yang dibuat admin
  if (path === 'me/schedule' && method === 'GET') return json({ items: (await schedules(env)).filter(x => !x.hidden)
    .map(({ users, hidden, ...x }) => ({ ...x, hadir: users.includes(username) })) });
  if (path === 'me/schedule' && method === 'PUT') {
    const b = await body();
    await mutate(env, ctx, req, SCHED, { items: [] }, d => {
      d.items = byDate(d.items);
      const x = d.items.find(x => x.date === b.date && !x.hidden);
      if (!x) throw new Fail('Jadwal tidak tersedia', 404);
      x.users = x.users.filter(n => n !== username);
      if (b.hadir) x.users.push(username);
    });
    return json({ ok: true });
  }
  // Layanan booking yang dibuka FG (bawaan: foto dan video aktif)
  if (path === 'me/services' && method === 'PUT') {
    const b = await body();
    const u = await mutate(env, ctx, req, USERS, { users: [] }, d => {
      const x = d.users.find(x => x.username === username);
      if (!x) throw new Fail('Akun tidak ditemukan', 401);
      x.noFoto = !b.foto; x.noVideo = !b.video;
      return x;
    });
    return json({ user: profile(u) });
  }
  if (path === 'sessions' && method === 'GET') {
    const r = await listSessions(env, req);
    return json({ ...r, items: r.items.filter(x => x.owner === username) });
  }
  if (path === 'sessions' && method === 'POST') return json(await saveSession(env, ctx, req, username));
  const h = path.match(/^sessions\/([\w-]+)\/visibility$/);
  if (h && method === 'PUT') {
    const b = await body(), month = String(b.month || '');
    if (!/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) throw new Fail('Bulan tidak valid');
    await mutate(env, ctx, req, monthFile(month), { items: [] }, d => {
      const x = d.items.find(x => x.id === h[1] && x.owner === username);
      if (!x) throw new Fail('Sesi tidak ditemukan', 404);
      if (b.hidden) x.hidden = true; else delete x.hidden;
    });
    return json({ ok: true });
  }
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
  if (key.includes('..') || !PUBLIC_KEY.test(key)) return new Response('Not found', { status: 404, headers: CORS });
  const cacheKey = CACHE_HOST + '/' + key;
  const hit = await caches.default.match(cacheKey);
  if (hit) return hit;
  const o = await env.R2_BUCKET.get(key);
  if (!o && key !== DIR + 'index.json') return new Response('Not found', { status: 404, headers: CORS });
  // Hanya header yang relevan untuk file publik; tidak bergantung pada Origin pemanggil
  // Sesi tersembunyi tidak boleh ikut di file publik
  let content = o ? o.body : '{"months":[]}';
  if (o && /\d{4}-\d{2}\.json$/.test(key)) {
    const d = await o.json();
    content = JSON.stringify({ ...d, items: d.items.filter(x => !x.hidden) });
  }
  const res = new Response(content, { headers: {
    'Access-Control-Allow-Origin': '*',
    'Content-Type': o?.httpMetadata?.contentType || 'application/json',
    'Cache-Control': cacheControl(key)
  } });
  ctx.waitUntil(caches.default.put(cacheKey, res.clone()));
  return res;
}

// Mengembalikan null bila path bukan milik Cijapati (mudah digabung ke Worker lama)
export async function handleCijapati(req, env, ctx) {
  const res = await route(req, withPublicBucket(env), ctx);
  if (!res) return res;
  const out = new Response(res.body, res);
  // File publik (JSON, logo, QRIS): sama untuk semua Origin, jadi tanpa Vary.
  // Berlaku juga untuk hit cache lama yang masih menyimpan header CORS sebelumnya.
  if (req.method !== 'OPTIONS' && new URL(req.url).pathname.slice(1).startsWith(DIR)) {
    out.headers.set('Access-Control-Allow-Origin', '*');
    out.headers.delete('Vary');
    return out;
  }
  // API dan preflight: Vary selalu dipasang (juga tanpa Origin) agar cache tidak tertukar antar-domain
  const origin = req.headers.get('Origin');
  out.headers.append('Vary', 'Origin');
  if (ORIGINS.includes(origin)) out.headers.set('Access-Control-Allow-Origin', origin);
  return out;
}
async function route(req, env, ctx) {
  const url = new URL(req.url);
  let path = url.pathname.slice(1);
  // Awalan lama cj/ hanya diterima di *.workers.dev (untuk index.html versi lama)
  if (url.hostname.endsWith('.workers.dev')) path = path.replace(/^cj\/(?=api\/)/, '');
  if (!path.startsWith('api/') && !path.startsWith(DIR)) return null;
  if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });
  try {
    if (path.startsWith(DIR)) return await publicFile(req, env, ctx, path);
    if (!env.WORKER_SECRET) throw new Fail('WORKER_SECRET belum diatur', 500);
    return await api(req, env, ctx, path.slice(4));
  } catch (e) {
    if (!(e instanceof Fail)) console.error(e);
    return json({ error: e instanceof Fail ? e.message : 'Kesalahan server' }, e.status || 500);
  }
}

export default {
  async scheduled(event, env, ctx) {
    ctx.waitUntil(backup(withPublicBucket(env)).then(r => console.log('backup', JSON.stringify(r))));
  },
  async fetch(req, env, ctx) {
    return (await handleCijapati(req, env, ctx)) || new Response('Not found', { status: 404 });
  }
};
