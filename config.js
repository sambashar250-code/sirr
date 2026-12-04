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
    { urls: 'stun:stun.relay.metered.ca:80' },
    // TURN relay (Metered / Open Relay). Used only when a direct connection fails.
    // Everything relayed stays end-to-end encrypted: the relay cannot read messages or calls.
    {
      urls: [
        'turn:global.relay.metered.ca:80',
        'turn:global.relay.metered.ca:80?transport=tcp',
        'turn:global.relay.metered.ca:443',
        'turns:global.relay.metered.ca:443?transport=tcp'
      ],
      username: '26deffcfc9aa743314d0af80',
      credential: '02EERo53TBMD3AJY'
    },
    {
      urls: [
        'turn:standard.relay.metered.ca:80',
        'turn:standard.relay.metered.ca:443',
        'turns:standard.relay.metered.ca:443?transport=tcp'
      ],
      username: '26deffcfc9aa743314d0af80',
      credential: '02EERo53TBMD3AJY'
    }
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
