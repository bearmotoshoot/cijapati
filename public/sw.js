const CACHE = 'fc-static-v4';
const ASSETS = ['/', '/index.html', '/styles.css', '/site.webmanifest', '/logo.webp'];

self.addEventListener('install', e => {
  // Ambil ulang aset dari jaringan (abaikan HTTP cache) supaya versi baru langsung masuk cache.
  e.waitUntil(caches.open(CACHE).then(c => Promise.all(
    ASSETS.map(u => fetch(new Request(u, { cache: 'reload' }))
      .then(r => (r.ok ? c.put(u, r) : null)).catch(() => {}))
  )).catch(() => {}));
  self.skipWaiting();
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k)))));
  self.clients.claim();
});

const isStaticAsset = url => /\.(?:css|js|webp|png|jpe?g|ico|svg|woff2?|webmanifest)$/i.test(url.pathname);

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin || url.pathname.startsWith('/api/')) return;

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

  // Network-first untuk halaman HTML dengan fallback cache saat offline
  e.respondWith(
    fetch(req).then(res => {
      if (res.ok) {
        const clone = res.clone();
        caches.open(CACHE).then(c => c.put(req, clone)).catch(() => {});
      }
      return res;
    }).catch(() => caches.match(req).then(r => r || caches.match('/')))
  );
});
