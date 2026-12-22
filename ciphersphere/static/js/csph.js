/* The same CSPH v1 AES envelope that ciphersphere/encryption.py writes,
   produced in the browser: "CSPH" | version | algorithm | salt | nonce | ciphertext+tag */
window.CSPH = (() => {
  'use strict';
  const enc = new TextEncoder(), HEAD = Uint8Array.of(67, 83, 80, 72, 1, 1);
  const b64 = (u) => btoa(Array.from(u, (c) => String.fromCharCode(c)).join(''));
  const un64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const newKey = () => b64(crypto.getRandomValues(new Uint8Array(32))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const derive = async (key, salt) => crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: 600000 },
    await crypto.subtle.importKey('raw', enc.encode(key), 'PBKDF2', false, ['deriveKey']),
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  async function seal(text) {
    const key = newKey(), top = new Uint8Array(34);
    top.set(HEAD); crypto.getRandomValues(top.subarray(6));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: top.slice(22), additionalData: top }, await derive(key, top.slice(6, 22)), enc.encode(text)));
    const all = new Uint8Array(34 + ct.length); all.set(top); all.set(ct, 34);
    return { key, data: b64(all) };
  }
  async function open(data, key) {
    const all = un64(data), top = all.slice(0, 34);
    return new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: top.slice(22), additionalData: top }, await derive(key, top.slice(6, 22)), all.slice(34)));
  }
  return { seal, open, newKey };
})();
