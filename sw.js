/* Service Worker — يخزّن واجهة التطبيق على الجهاز ليعمل كتطبيق مثبّت ويفتح بلا إنترنت.
   Cache-first: بعد أول زيارة لا تُطلب الملفات من الخادم مجدداً، فيكاد استهلاك الاستضافة ينعدم.
   لنشر تحديث: غيّر رقم VERSION فيحمّل المتصفح النسخة الجديدة مرة واحدة.
   لا يخزّن أي رسائل؛ الرسائل محفوظة مشفّرة في IndexedDB فقط. */
'use strict';
const VERSION = 'sirr-v1.2.0';
const SHELL = [
  './', './index.html', './styles.css', './app.js', './config.js',
  './vendor/peerjs.min.js', './vendor/qrcode.js', './vendor/jsQR.js', './manifest.webmanifest',
  './fonts/plex-ar-400.woff2', './fonts/plex-ar-500.woff2', './fonts/plex-ar-700.woff2',
  './fonts/plex-la-400.woff2', './fonts/plex-la-500.woff2', './fonts/plex-la-700.woff2',
  './icons/icon-192.png', './icons/icon-512.png', './icons/apple-180.png', './icons/favicon-64.png'
];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(VERSION).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', (e) => {
  e.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== VERSION).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

// Same-origin GET: serve from cache, fall back to network (and cache what we fetch).
self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== self.location.origin) return;
  e.respondWith((async () => {
    const cache = await caches.open(VERSION);
    const key = req.mode === 'navigate' ? './index.html' : req;
    const hit = await cache.match(key, { ignoreSearch: true });
    if (hit) return hit;
    const res = await fetch(req);
    if (res && res.ok && res.type === 'basic') cache.put(req, res.clone());
    return res;
  })());
});

self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of all) { if ('focus' in c) return c.focus(); }
    return self.clients.openWindow('./');
  })());
});
