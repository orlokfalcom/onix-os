// Onix OS Spatial Web Shell - Zero-Trust PWA Service Worker (static shell cache only)
const CACHE = 'onix-spatial-v7.0';
const ASSETS = ['/styles.css', '/app.js', '/manifest.webmanifest'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((c) => c.addAll(ASSETS)).catch(() => {}));
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
  );
  self.clients.claim();
});

self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') {
    return;
  }
  const url = new URL(event.request.url);
  if (
    url.pathname.startsWith('/api/') ||
    url.pathname.startsWith('/.well-known/') ||
    url.pathname === '/mcp' ||
    url.pathname === '/metrics' ||
    url.pathname === '/'
  ) {
    return; // Never cache authenticated HTML token, MCP JSON-RPC, /metrics, or Zero-Trust API responses
  }
  event.respondWith(caches.match(event.request).then((cached) => cached || fetch(event.request)));
});
