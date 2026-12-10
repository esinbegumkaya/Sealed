// Interface strings (English / Turkish). Protocol errors stay in English, as both clients print them.
const S = {
  en: {
    tagline: 'Security Lab',
    navLab: 'Lab', navCrack: 'Case study', navProtocol: 'Protocol', navApp: 'Real client',
    heroTitle: 'End-to-end encryption, seen by the attacker',
    heroText: 'Alice and Bob talk through a relay that you control. Read the wire, flip a bit, replay a packet or sit in the middle: every attack is caught, and the panel says by what.',
    composer: 'Write a message…', send: 'Send',
    noSession: 'No session yet: the first message starts the handshake.',
    session: sid => `Encrypted session · ${sid}`,
    verify: 'Safety number', verified: 'Numbers match', notVerified: 'Numbers differ',
    network: 'Network', relaySees: 'What the relay sees',
    attacker: 'You are the relay', modes: { passive: 'Eavesdrop', tamper: 'Flip a bit', mitmKey: 'Swap keys', mitmId: 'Full MITM' },
    modeHelp: {
      passive: 'Pass packets through and read them. You get metadata and ciphertext only.',
      tamper: 'The next message gets one ciphertext bit flipped on its way.',
      mitmKey: 'The next handshake gets your own X25519 key instead of the sender’s.',
      mitmId: 'Lie in the directory: hand both sides your own identity key and relay re-encrypted messages.'
    },
    replay: 'Replay last message', rekey: 'New session', reset: 'Reset',
    whatHappened: 'What happened',
    idle: 'Send a message from either side to start. The first one runs the handshake.',
    packets: 'Packets', noPackets: 'Nothing on the wire yet.',
    ratchet: 'Key ratchet', ratchetHelp: 'Every message is sealed with a new key derived from the chain; earlier keys cannot be recomputed from later state.',
    aToB: 'Alice → Bob', bToA: 'Bob → Alice',
    explain: {
      handshake: (from, to) => `${from} started a session: an ephemeral X25519 key signed with ${from}'s Ed25519 identity. ${to} checks the signature, answers with its own signed key, and both derive the same chain keys with HKDF. The relay saw two public keys and two signatures.`,
      delivered: (from, to, n) => `Message #${n} from ${from} to ${to}: AES-256-GCM with a fresh ratchet key. The relay saw ${'{bytes}'} bytes of ciphertext and nothing else.`,
      tampered: (to, n) => `You flipped one bit of message #${n}. ${to}'s AES-GCM tag check failed, so the message was dropped and the session state did not move.`,
      replayed: (to, n) => `You sent message #${n} again. ${to} already used that counter, so the replay was rejected.`,
      mitmKey: to => `You swapped in your own ephemeral key. The handshake signature covers the key, so ${to} rejected it: no session, nothing to read.`,
      mitmId: 'You handed both sides your identity key and re-encrypted every message, so you can read them. The handshake looks fine. Now open the safety numbers: Alice and Bob each see a different number, and comparing them reveals you.',
      mitmRead: (from, text) => `You read ${from}: “${text}”`,
      rekey: 'Both sides threw their keys away and ran a new handshake. Old messages stay unreadable even if today’s keys leak.',
      reset: 'Fresh identities, fresh relay.'
    },
    rejected: code => ({ auth_failed: 'Rejected: failed authentication (tampered)', replay: 'Rejected: replay', bad_signature: 'Handshake rejected: bad signature', unknown_session: 'Rejected: unknown session' }[code] || `Rejected: ${code}`),
    step: ['Identities', 'hs1', 'hs2', 'Key derivation', 'Messages'],
    stepText: [
      'Each side has a long-term Ed25519 identity key. The relay only accepts a username with a signed challenge.',
      'The initiator sends a fresh X25519 public key, signed together with both identities.',
      'The responder checks it and answers with its own signed ephemeral key.',
      'X25519 shared secret → HKDF-SHA256 with the transcript hash as salt → two chain keys, one per direction.',
      'HMAC ratchet: each message key is used once. AES-256-GCM; the session id, counter and both identities are authenticated data.'
    ],
    modalTitle: 'Compare safety numbers',
    modalText: 'Read these out to each other on a call or in person. If they are identical, nobody is in the middle.',
    match: 'Identical: the session is end to end.', mismatch: 'Different: someone is in the middle.',
    close: 'Close',
    caseEyebrow: 'Case study', crackTitle: 'Break a homemade key exchange',
    crackText: 'A common mistake: a hand-rolled "Diffie-Hellman" that uses XOR instead of exponentiation and reduces the key mod 23. This is a conversation from such a protocol, captured on the wire.',
    crackBtn: 'Crack it', crackAgain: 'Capture a new conversation', trying: k => `trying key ${k}`,
    cracked: (k, n, ms) => `Key ${k}, found after ${n} attempts in ${ms} ms`,
    facts: ['23 possible keys', 'peers disagree on the key in {rate} of cases', 'all-zero HMAC key: messages can be forged', 'no authentication: trivial MITM'],
    wire: 'On the wire', initPub: 'client sends key', respPub: 'server answers', cipher: 'encrypted message',
    protoTitle: 'Why it holds', protoText: 'The homemade protocol next to Sealed, property by property.',
    table: [
      ['', 'Homemade protocol', 'Sealed'],
      ['Key exchange', 'XOR "DH" mod 23 (23 keys)', 'X25519, ephemeral per session'],
      ['Authentication', 'none', 'Ed25519 signatures, safety numbers, TOFU'],
      ['Encryption', 'Fernet, all-zero MAC key', 'AES-256-GCM, new key per message'],
      ['Forward secrecy', 'no', 'per session and per message'],
      ['Replay / reorder', 'not detected', 'counters, 64-message window'],
      ['Transport', 'one recv(1024) per message', 'WebSocket frames, size limits, rate limits'],
      ['Discovery', 'none (peers typed by hand)', 'relay beacon on UDP 255.255.255.255:6000'],
      ['Server', 'single-threaded, blocks on input()', 'asyncio relay, offline queue, never sees plaintext'],
      ['Tests', 'none', 'pytest, Hypothesis fuzzing, Python ↔ browser vectors, Playwright']
    ],
    footer: 'Runs entirely in your browser with WebCrypto. Nothing leaves this page.',
    you: 'you', online: 'online', offline: 'offline'
  },
  tr: {
    tagline: 'Güvenlik Laboratuvarı',
    navLab: 'Laboratuvar', navCrack: 'Vaka çalışması', navProtocol: 'Protokol', navApp: 'Gerçek istemci',
    heroTitle: 'Uçtan uca şifreleme, saldırgan gözüyle',
    heroText: "Alice ve Bob, senin kontrol ettiğin bir relay üzerinden konuşuyor. Hattı oku, bir bit değiştir, bir paketi tekrar gönder ya da araya gir: her saldırı yakalanıyor ve panel neyle yakalandığını söylüyor.",
    composer: 'Mesaj yaz…', send: 'Gönder',
    noSession: 'Henüz oturum yok: ilk mesaj el sıkışmayı başlatır.',
    session: sid => `Şifreli oturum · ${sid}`,
    verify: 'Güvenlik numarası', verified: 'Numaralar aynı', notVerified: 'Numaralar farklı',
    network: 'Ağ', relaySees: "Relay'in gördüğü",
    attacker: 'Relay sensin', modes: { passive: 'Dinle', tamper: 'Bit değiştir', mitmKey: 'Anahtar değiştir', mitmId: 'Tam MITM' },
    modeHelp: {
      passive: 'Paketleri geçir ve oku. Elinde yalnızca üst veri ve şifreli metin olur.',
      tamper: 'Sıradaki mesajın şifreli metninde yolda bir bit değişir.',
      mitmKey: 'Sıradaki el sıkışmada gönderenin X25519 anahtarı yerine seninki gider.',
      mitmId: 'Dizinde yalan söyle: iki tarafa da kendi kimlik anahtarını ver ve mesajları yeniden şifreleyerek ilet.'
    },
    replay: 'Son mesajı tekrar gönder', rekey: 'Yeni oturum', reset: 'Sıfırla',
    whatHappened: 'Ne oldu',
    idle: 'Başlamak için herhangi bir taraftan mesaj gönder. İlk mesaj el sıkışmayı çalıştırır.',
    packets: 'Paketler', noPackets: 'Hatta henüz bir şey yok.',
    ratchet: 'Anahtar zinciri', ratchetHelp: 'Her mesaj zincirden türetilen yeni bir anahtarla şifreleniyor; sonraki durumdan önceki anahtarlar hesaplanamaz.',
    aToB: 'Alice → Bob', bToA: 'Bob → Alice',
    explain: {
      handshake: (from, to) => `${from} bir oturum başlattı: ${from}'in Ed25519 kimliğiyle imzalanmış geçici bir X25519 anahtarı. ${to} imzayı doğruluyor, kendi imzalı anahtarıyla yanıt veriyor ve iki taraf HKDF ile aynı zincir anahtarlarını türetiyor. Relay iki açık anahtar ve iki imza gördü.`,
      delivered: (from, to, n) => `${from} → ${to}, mesaj #${n}: yeni bir zincir anahtarıyla AES-256-GCM. Relay ${'{bytes}'} bayt şifreli metin gördü, başka bir şey değil.`,
      tampered: (to, n) => `Mesaj #${n}'in bir bitini değiştirdin. ${to} tarafında AES-GCM etiket kontrolü başarısız oldu; mesaj atıldı, oturum durumu ilerlemedi.`,
      replayed: (to, n) => `Mesaj #${n}'i tekrar gönderdin. ${to} bu sayacı zaten kullanmıştı, tekrar reddedildi.`,
      mitmKey: to => `Kendi geçici anahtarını koydun. El sıkışma imzası anahtarı da kapsadığı için ${to} reddetti: oturum yok, okunacak bir şey yok.`,
      mitmId: "İki tarafa da kendi kimlik anahtarını verdin ve her mesajı yeniden şifreledin; böylece okuyabiliyorsun. El sıkışma sorunsuz görünüyor. Şimdi güvenlik numaralarını aç: Alice ve Bob farklı numara görüyor ve karşılaştırınca araya girdiğin ortaya çıkıyor.",
      mitmRead: (from, text) => `${from} mesajını okudun: “${text}”`,
      rekey: 'İki taraf anahtarlarını atıp yeni bir el sıkışma yaptı. Bugünün anahtarları sızsa bile eski mesajlar okunamaz.',
      reset: 'Yeni kimlikler, yeni relay.'
    },
    rejected: code => ({ auth_failed: 'Reddedildi: doğrulama başarısız (değiştirilmiş)', replay: 'Reddedildi: tekrar (replay)', bad_signature: 'El sıkışma reddedildi: geçersiz imza', unknown_session: 'Reddedildi: bilinmeyen oturum' }[code] || `Reddedildi: ${code}`),
    step: ['Kimlikler', 'hs1', 'hs2', 'Anahtar türetme', 'Mesajlar'],
    stepText: [
      "Her tarafın uzun ömürlü bir Ed25519 kimlik anahtarı var. Relay bir kullanıcı adını yalnızca imzalı bir challenge ile kabul ediyor.",
      'Başlatan taraf yeni bir X25519 açık anahtarı gönderir; iki kimlikle birlikte imzalanmış olarak.',
      'Yanıt veren taraf imzayı doğrular ve kendi imzalı geçici anahtarıyla cevap verir.',
      "X25519 ortak sırrı → transcript hash'i salt olarak kullanan HKDF-SHA256 → her yön için bir zincir anahtarı.",
      'HMAC zinciri: her mesaj anahtarı bir kez kullanılır. AES-256-GCM; oturum kimliği, sayaç ve iki kimlik doğrulanan ek veri.'
    ],
    modalTitle: 'Güvenlik numaralarını karşılaştır',
    modalText: 'Bunları birbirinize telefonda ya da yüz yüze okuyun. Aynıysa arada kimse yok.',
    match: 'Aynı: oturum uçtan uca.', mismatch: 'Farklı: arada biri var.',
    close: 'Kapat',
    caseEyebrow: 'Vaka çalışması', crackTitle: 'Ev yapımı bir anahtar değişimini kır',
    crackText: "Sık yapılan bir hata: üs alma yerine XOR kullanan ve anahtarı mod 23'e indiren elle yazılmış bir “Diffie-Hellman”. Bu, böyle bir protokolden hattan yakalanmış bir konuşma.",
    crackBtn: 'Kır', crackAgain: 'Yeni bir konuşma yakala', trying: k => `anahtar ${k} deneniyor`,
    cracked: (k, n, ms) => `Anahtar ${k}, ${n} denemede, ${ms} ms içinde bulundu`,
    facts: ['23 olası anahtar', 'tarafların {rate} oranında farklı anahtar türetmesi', 'sıfır HMAC anahtarı: mesajlar sahtelenebilir', 'kimlik doğrulama yok: basit MITM'],
    wire: 'Hatta görünen', initPub: 'istemcinin gönderdiği anahtar', respPub: 'sunucunun cevabı', cipher: 'şifreli mesaj',
    protoTitle: 'Neden dayanıyor', protoText: 'Ev yapımı protokol ile Sealed, özellik özellik.',
    table: [
      ['', 'Homemade protocol', 'Sealed'],
      ['Anahtar değişimi', 'XOR “DH” mod 23 (23 anahtar)', 'X25519, her oturumda geçici'],
      ['Kimlik doğrulama', 'yok', 'Ed25519 imzaları, güvenlik numarası, TOFU'],
      ['Şifreleme', 'Fernet, sıfır MAC anahtarı', 'AES-256-GCM, her mesaja yeni anahtar'],
      ['Forward secrecy', 'yok', 'oturum ve mesaj bazında'],
      ['Replay / sıra', 'fark edilmiyor', 'sayaçlar, 64 mesajlık pencere'],
      ['Taşıma', 'mesaj başına tek recv(1024)', 'WebSocket çerçeveleri, boyut ve hız sınırı'],
      ['Keşif', 'yok (adresler elle girilir)', 'UDP 255.255.255.255:6000 üzerinden relay işareti'],
      ['Sunucu', 'tek iş parçacıklı, input() ile bloklanıyor', 'asyncio relay, çevrimdışı kuyruk, düz metni hiç görmez'],
      ['Testler', 'yok', 'pytest, Hypothesis fuzz, Python ↔ tarayıcı vektörleri, Playwright']
    ],
    footer: 'Tamamen tarayıcında, WebCrypto ile çalışır. Bu sayfadan dışarı hiçbir şey çıkmaz.',
    you: 'sen', online: 'çevrimiçi', offline: 'çevrimdışı'
  }
};

let lang = 'en';
export function initLanguage() {
  const q = new URLSearchParams(location.search).get('lang');
  let stored = null;
  try { stored = localStorage.getItem('sealed-lang'); } catch { /* unavailable */ }
  lang = q === 'tr' || q === 'en' ? q : stored === 'tr' || stored === 'en' ? stored : (navigator.language || '').toLowerCase().startsWith('tr') ? 'tr' : 'en';
  document.documentElement.lang = lang;
  return lang;
}
export function setLanguage(l) {
  lang = l;
  document.documentElement.lang = l;
  try { localStorage.setItem('sealed-lang', l); } catch { /* unavailable */ }
}
export const getLanguage = () => lang;
export const t = () => S[lang];
export function applyStatic(root = document) {
  root.querySelectorAll('[data-t]').forEach(el => {
    const v = el.dataset.t.split('.').reduce((o, k) => o?.[k], S[lang]);
    if (typeof v === 'string') el.textContent = v;
  });
  root.querySelectorAll('[data-t-placeholder]').forEach(el => { el.placeholder = S[lang][el.dataset.tPlaceholder]; });
}
