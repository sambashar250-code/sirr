/*
 * إعدادات سِرّ — Sirr configuration
 * ------------------------------------------------------------
 * signaling: خادم الإشارة. يمرّر فقط "عناوين" الاتصال بين الأجهزة،
 *            ولا يرى محتوى الرسائل أو المكالمات (كلها مشفّرة طرفياً).
 *            الافتراضي: خادم PeerJS العام المجاني.
 *            للإنتاج: شغّل خادمك الخاص (npx peer --port 9000) وغيّر القيم هنا،
 *            ثم أضف عنوانه إلى connect-src في Content-Security-Policy داخل index.html.
 *
 * iceServers: خوادم STUN/TURN لعبور الشبكات (NAT).
 *            أضف خادم TURN (مثل coturn أو Cloudflare Calls) لضمان نجاح
 *            المكالمات على شبكات الجوال والشبكات المؤسسية المقيّدة.
 */
window.SIRR_CONFIG = Object.freeze({
  signaling: {
    host: '0.peerjs.com',
    port: 443,
    path: '/',
    secure: true,
    key: 'peerjs'
  },
  iceServers: [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' }
    // { urls: 'turn:turn.example.com:3478', username: 'user', credential: 'pass' }
  ],
  // TURN relay (needed when the two networks block direct connections — very common on
  // mobile carriers and home routers). Paste the credentials URL from a free Metered /
  // Open Relay account here, e.g. 'https://YOURAPP.metered.live/api/v1/turn/credentials?apiKey=KEY'
  turn: {
    credentialsUrl: ''
  },
  limits: {
    textChars: 4000,
    fileBytes: 5 * 1024 * 1024,
    ringSeconds: 45
  }
});
