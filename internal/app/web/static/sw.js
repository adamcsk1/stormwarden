'use strict';
const CACHE = 'stormwarden-public-__CACHE_VERSION__';
const ASSETS = __PRECACHE_ASSETS__;

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(ASSETS)));
});

self.addEventListener('activate', event => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) {
      if (name.startsWith('stormwarden-public-') && name !== CACHE) await caches.delete(name);
    }
    await self.clients.claim();
  })());
});

self.addEventListener('message', event => {
  if (event.data?.type === 'ACTIVATE_UPDATE') event.waitUntil(self.skipWaiting());
});

self.addEventListener('fetch', event => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (request.mode === 'navigate') {
    // Never save authenticated HTML or use old telemetry as an offline dashboard.
    event.respondWith(fetch(request).then(response => {
      if (response.status >= 500) throw new Error('Server unavailable');
      return response;
    }).catch(async () => {
      const cache = await caches.open(CACHE);
      return cache.match('/offline.html');
    }));
    return;
  }
  if (!url.search && ASSETS.includes(url.pathname)) {
    event.respondWith(caches.open(CACHE).then(async cache => (await cache.match(url.pathname)) || fetch(request)));
  }
  // API, export and action requests remain network-only and are never queued.
});
