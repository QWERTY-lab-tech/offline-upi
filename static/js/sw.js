const CACHE_NAME = 'airupi-static-v21';
const ASSETS = [
  '/',
  '/manifest.json',
  '/static/css/app.css',
  '/static/js/theme-init.js',
  '/static/js/i18n.js',
  '/static/js/app.js',
  '/static/js/qrcode.min.js',
  '/static/js/jsQR.min.js',
  '/static/js/nacl-fast.min.js',
  '/static/icons/gold-paper-airplane-mark.svg',
  '/static/icons/icon-192.png',
  '/static/icons/icon-512.png'
];

function isCacheableStaticResponse(response) {
  if (!response || !response.ok || response.type !== 'basic') return false;
  const cc = (response.headers.get('Cache-Control') || '').toLowerCase();
  if (cc.includes('no-store') || cc.includes('private')) return false;
  if (response.headers.has('Set-Cookie')) return false;
  return true;
}

// Install: pre-cache immutable static shell and local scripts
self.addEventListener('install', (e) => {
  e.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(ASSETS))
      .then(() => self.skipWaiting())
  );
});

// Activate: remove only obsolete Air-UPI static caches; never touch IndexedDB or localStorage
self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((k) => k.startsWith('airupi-') && k !== CACHE_NAME)
          .map((k) => caches.delete(k))
      )
    ).then(() => self.clients.claim())
  );
});

// Fetch: strict same-origin GET isolation; never cache /api/* or authenticated data
self.addEventListener('fetch', (e) => {
  if (e.request.method !== 'GET') return;
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin) return;

  // Never cache API endpoints, dynamic user endpoints, or service worker updates
  if (url.pathname.startsWith('/api/') || url.pathname === '/sw.js') {
    return;
  }

  // Network-first for static app shell navigation (/) with offline fallback
  if (e.request.mode === 'navigate' || url.pathname === '/') {
    e.respondWith(
      fetch(e.request)
        .then((response) => {
          if (isCacheableStaticResponse(response)) {
            const clone = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put('/', clone));
          }
          return response;
        })
        .catch(() => caches.match('/'))
    );
    return;
  }

  // Cache-first only for explicit same-origin static assets & manifest
  const isStaticAsset = url.pathname.startsWith('/static/') || url.pathname === '/manifest.json';
  if (!isStaticAsset) return;

  e.respondWith(
    caches.open(CACHE_NAME).then((cache) =>
      cache.match(url.pathname).then((cached) => {
        if (cached) return cached;
        return fetch(e.request).then((response) => {
          if (isCacheableStaticResponse(response)) {
            const clone = response.clone();
            cache.put(url.pathname, clone);
          }
          return response;
        });
      })
    )
  );
});
