const CACHE = 'fc-static-v16';
// Cache data terpisah agar tidak ikut terhapus saat versi aset dinaikkan
const DATA_CACHE = 'fc-data-v1';
const ASSETS = ['/', '/styles.css?v=kalem12', '/dashboard.css?v=kalem4', '/site.webmanifest', '/logo-160.webp'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => Promise.all(
    ASSETS.map(u => fetch(new Request(u, { cache: 'reload' })).then(r => (r.ok ? c.put(u, r) : null)).catch(() => {}))
  )).catch(() => {}));
  self.skipWaiting();
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE && k !== DATA_CACHE).map(k => caches.delete(k)))));
  self.clients.claim();
});

const isStaticAsset = url => /\.(?:css|js|webp|png|jpe?g|ico|svg|woff2?|webmanifest)$/i.test(url.pathname);

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin || url.pathname.startsWith('/api/')) return;

  // Stale-while-revalidate untuk daftar album dan sesi
  if (url.pathname.startsWith('/cijapati-dir/') && url.pathname.endsWith('.json')) {
    const cache = caches.open(DATA_CACHE);
    const network = fetch(req).then(async res => {
      const c = await cache;
      if (res.ok) await c.put(url.pathname, res.clone()).catch(() => {});
      else if (res.status === 404) await c.delete(url.pathname);
      return res;
    });
    e.waitUntil(network.catch(() => {}));
    const cached = cache.then(c => c.match(url.pathname));
    e.respondWith(
      // cache: 'reload' dipakai setelah FG/admin menyimpan: utamakan data terbaru
      req.cache === 'reload'
        ? network.catch(async () => (await cached) || Response.error())
        : cached.then(r => r || network)
    );
    return;
  }

  // Stale-while-revalidate untuk aset statis (CSS, gambar, icon, manifest)
  if (isStaticAsset(url)) {
    e.respondWith(
      caches.open(CACHE).then(async cache => {
        const cached = await cache.match(req);
        const network = fetch(req).then(res => {
          if (res.ok) cache.put(req, res.clone()).catch(() => {});
          return res;
        }).catch(() => cached);
        return cached || network;
      })
    );
    return;
  }

  // Network-first untuk halaman HTML; jika sinyal lambat (4 detik) atau putus, pakai cache
  const page = fetch(req).then(res => {
    if (res.ok) {
      const clone = res.clone();
      caches.open(CACHE).then(c => c.put(req, clone)).catch(() => {});
    }
    return res;
  });
  e.waitUntil(page.catch(() => {}));
  const saved = () => caches.match(req).then(r => r || (req.mode === 'navigate' ? caches.match('/') : undefined));
  e.respondWith(new Promise((resolve, reject) => {
    const timer = setTimeout(() => saved().then(r => r && resolve(r)), 4000);
    page.then(
      res => { clearTimeout(timer); resolve(res); },
      err => { clearTimeout(timer); saved().then(r => (r ? resolve(r) : reject(err))); }
    );
  }));
});
