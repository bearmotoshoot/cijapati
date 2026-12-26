/* Service Worker Galeri Bear — Ringan, Network-First untuk katalog selalu terbaru */
const CACHE_NAME = 'galeri-bear-v1';
const OFFLINE_HTML = `<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="theme-color" content="#0B1120">
  <title>Offline — Galeri Bear</title>
  <style>
    *{box-sizing:border-box}
    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;background:#0B1120;color:#e2e8f0;font-family:system-ui,-apple-system,sans-serif;text-align:center}
    .card{max-width:360px;width:100%;padding:28px 22px;border-radius:20px;background:rgba(15,23,42,.92);border:1px solid rgba(6,182,212,.35);box-shadow:0 20px 50px rgba(0,0,0,.45)}
    .icon{width:52px;height:52px;margin:0 auto 14px;border-radius:14px;display:flex;align-items:center;justify-content:center;background:rgba(6,182,212,.15);color:#22d3ee}
    h1{margin:0 0 8px;font-size:20px;font-weight:900;color:#fff}
    p{margin:0 0 20px;font-size:13px;line-height:1.55;color:#94a3b8}
    button{appearance:none;border:1px solid rgba(34,211,238,.5);background:#06b6d4;color:#020617;font-weight:800;font-size:13px;padding:10px 20px;border-radius:12px;cursor:pointer}
    button:active{transform:scale(.97)}
  </style>
</head>
<body>
  <div class="card">
    <div class="icon" aria-hidden="true">
      <svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.55a11 11 0 0 1 14.08 0"/><path d="M1.42 9a16 16 0 0 1 21.16 0"/><path d="M8.53 16.11a6 6 0 0 1 6.95 0"/><line x1="12" y1="20" x2="12.01" y2="20"/><line x1="2" y1="2" x2="22" y2="22"/></svg>
    </div>
    <h1>Koneksi Terputus</h1>
    <p>Sinyal di jalur riding sedang lemah atau hilang. Periksa koneksi internetmu, lalu muat ulang untuk melihat katalog foto terbaru dari Galeri Bear.</p>
    <button type="button" onclick="location.reload()">Coba Lagi</button>
  </div>
</body>
</html>`;

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(['/site.webmanifest', '/assets/logo-96.webp']).catch(() => {}))
  );
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;

  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/admin')) return;

  /* Network-First untuk navigasi halaman agar katalog & tampilan selalu terbaru */
  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req)
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((c) => c.put(req, copy)).catch(() => {});
          return res;
        })
        .catch(() =>
          caches.match(req).then((cached) =>
            cached || new Response(OFFLINE_HTML, {
              status: 503,
              headers: { 'Content-Type': 'text/html; charset=utf-8' }
            })
          )
        )
    );
    return;
  }

  /* Network-First untuk API/data katalog & aset agar foto selalu update */
  event.respondWith(
    fetch(req)
      .then((res) => {
        if (res && res.ok && !url.pathname.startsWith('/api/')) {
          const copy = res.clone();
          caches.open(CACHE_NAME).then((c) => c.put(req, copy)).catch(() => {});
        }
        return res;
      })
      .catch(() => caches.match(req))
  );
});
