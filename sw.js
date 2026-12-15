const CACHE_VERSION = 'docuscan-offline-v6';
const APP_SHELL = ['/', '/index.html', '/manifest.json', '/logo.png'];

self.addEventListener('install', event => {
  event.waitUntil((async () => {
    const cache = await caches.open(CACHE_VERSION);
    await Promise.all(APP_SHELL.map(async path => {
      try { await cache.add(path); } catch (e) { /* root may be unavailable on some hosts */ }
    }));
    await self.skipWaiting();
  })());
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    const keys = await caches.keys();
    await Promise.all(keys.filter(key => key.startsWith('docuscan-offline-') && key !== CACHE_VERSION).map(key => caches.delete(key)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', event => {
  const request = event.request;
  if (request.method !== 'GET') return;
  const url = new URL(request.url);
  const isAppNavigation = request.mode === 'navigate' && url.origin === self.location.origin;
  const isStaticAsset = ['script', 'style', 'worker', 'font', 'image'].includes(request.destination) || /\.(?:js|mjs|css|wasm)(?:$|\?)/i.test(url.href);
  const isSameOrigin = url.origin === self.location.origin;

  // Never cache API responses (including authenticated GET routes).
  if (isSameOrigin && url.pathname.startsWith('/api/')) return;

  if (isAppNavigation) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_VERSION);
      try {
        const response = await fetch(request);
        if (response && response.ok) cache.put('/index.html', response.clone());
        return response;
      } catch (error) {
        return (await cache.match(request)) || (await cache.match('/index.html')) || Response.error();
      }
    })());
    return;
  }

  // Cache the app's own assets and third-party JS libraries after the first online load.
  // This also caches PDF.js worker and other browser-loaded static modules.
  if (isSameOrigin || isStaticAsset) {
    event.respondWith((async () => {
      const cache = await caches.open(CACHE_VERSION);
      const cached = await cache.match(request);
      if (cached) {
        fetch(request).then(response => {
          if (response && (response.ok || response.type === 'opaque')) cache.put(request, response.clone());
        }).catch(() => {});
        return cached;
      }
      try {
        const response = await fetch(request);
        if (response && (response.ok || response.type === 'opaque')) await cache.put(request, response.clone());
        return response;
      } catch (error) {
        return cached || Response.error();
      }
    })());
  }
});
