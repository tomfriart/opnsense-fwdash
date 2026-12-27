// Keeps the page itself available when fwdash cannot be reached; live data
// always comes from the network and is never stored.
const CACHE = 'fwdash-shell-opn12';
const SHELL = ['./', 'app.css', 'manifest.json', 'icons/icon.svg', 'icons/icon-192.png', 'geo/iso.json', 'geo/world.json',
  ...['theme', 'main', 'dom', 'state', 'grid', 'charts', 'map', 'sheet', 'panels', 'cards', 'panels-traffic', 'panels-security', 'drawers', 'actions', 'settings', 'full', 'replay', 'why', 'held', 'changes'].map((m) => `js/${m}.js`)];
self.addEventListener('install', (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener('activate', (e) => e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || u.pathname.startsWith('/api/')) return;
  e.respondWith(fetch(e.request).then((r) => {
    if (r.ok) { const copy = r.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); }
    return r;
  }).catch(() => caches.match(e.request)));
});
