// Keeps the page shell available offline; live data always comes from the network.
const CACHE = 'fwdash-shell-v10';
const SHELL = ['./', 'index.html', 'app.css', 'js/devices.js', 'js/header.js', 'js/ipinfo.js', 'js/layout.js', 'js/log.js', 'js/main.js', 'js/map.js', 'js/maxview.js', 'js/reports.js', 'js/month.js', 'js/notify.js', 'js/opnsense.js', 'js/security.js', 'js/state.js', 'js/threats.js', 'js/traffic.js', 'js/ui.js', 'js/util.js', 'js/wireguard.js', 'manifest.json', 'icons/icon-192.png', 'geo/iso.json', 'geo/countries-50m.json'];
self.addEventListener('install', (e) => e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting())));
self.addEventListener('activate', (e) => e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())));
self.addEventListener('fetch', (e) => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin || u.pathname.startsWith('/api/')) return;
  e.respondWith(fetch(e.request).then((r) => { const copy = r.clone(); caches.open(CACHE).then((c) => c.put(e.request, copy)); return r; }).catch(() => caches.match(e.request)));
});
