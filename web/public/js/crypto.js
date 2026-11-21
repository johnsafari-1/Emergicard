// Cryptography for EmergiCard. Uses only the Web Crypto API: no custom algorithms.
//   Data key: random AES-256-GCM key that encrypts the profile. It is stored only "wrapped":
//   Passphrase   --PBKDF2-SHA256--> master --HKDF--> wrapping key (wraps the data key: passWrap)
//                                             \--> auth key (sent to the server, which stores only a hash of it)
//   Recovery key --HKDF--> wrapping key (wraps the same data key: recWrap) + recovery auth key
//   So a forgotten passphrase can be replaced with the recovery key without losing data.
//   Emergency code --PBKDF2-SHA256--> AES-256-GCM key (encrypts the essential summary only)

const enc = new TextEncoder();
const dec = new TextDecoder();

export const PASS_ITER = 600000;
export const CODE_ITER = 200000;

export function b64(buf) {
  const u = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s);
}
export const ub = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
export const randomBytes = (n) => crypto.getRandomValues(new Uint8Array(n));

async function pbkdf2(secret, salt, iterations) {
  const k = await crypto.subtle.importKey('raw', enc.encode(secret), 'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, k, 256);
}

const hkdfParams = (info) => ({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode(info) });

async function splitKeys(master, kekInfo, authInfo) {
  const kek = await crypto.subtle.deriveKey(hkdfParams(kekInfo), master, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const auth = await crypto.subtle.deriveBits(hkdfParams(authInfo), master, 256);
  return { kek, authKey: b64(auth) };
}

/** Derives the wrapping key and the server auth key from the passphrase. */
export async function deriveAccountKeys(passphrase, salt, iterations = PASS_ITER) {
  const master = await crypto.subtle.importKey('raw', await pbkdf2(passphrase, salt, iterations), 'HKDF', false, ['deriveKey', 'deriveBits']);
  return splitKeys(master, 'emergicard/passphrase-kek/v2', 'emergicard/server-auth/v2');
}

/** Derives the wrapping key and the recovery auth key from a recovery key (already high-entropy). */
export async function deriveRecoveryKeys(recoveryKey) {
  const master = await crypto.subtle.importKey('raw', enc.encode(normalizeRecoveryKey(recoveryKey)), 'HKDF', false, ['deriveKey', 'deriveBits']);
  return splitKeys(master, 'emergicard/recovery-kek/v2', 'emergicard/recovery-auth/v2');
}

/** A new random data key, as raw bytes (kept in memory only while wrapping it). */
export const newDataKey = () => randomBytes(32);
export const importDataKey = (bytes) => crypto.subtle.importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
export const wrapDataKey = (kek, bytes) => seal(kek, b64(bytes));
/** Throws if the wrapping key is wrong (wrong passphrase or recovery key). */
export const unwrapDataKey = async (kek, wrap) => ub(await open(kek, wrap));

/** Derives the key that protects the emergency summary from an emergency code. */
export async function deriveCodeKey(code, salt, iterations = CODE_ITER) {
  const bits = await pbkdf2(code, salt, iterations);
  return crypto.subtle.importKey('raw', bits, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/** AES-256-GCM encrypt a JSON value. Returns { iv, ct } in base64. */
export async function seal(key, value) {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(value)));
  return { iv: b64(iv), ct: b64(ct) };
}

/** Decrypts { iv, ct }. Throws if the key is wrong or the data was altered. */
export async function open(key, box) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub(box.iv) }, key, ub(box.ct));
  return JSON.parse(dec.decode(pt));
}

// 32 symbols without look-alikes (no I, O, 0, 1). 256 is a multiple of 32, so x % 32 has no bias.
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

/** Random 8-character emergency code (40 bits). */
export function generateCode() {
  return Array.from(randomBytes(8), (x) => ALPHABET[x % 32]).join('');
}

export const normalizeCode = (s) => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

/** Random recovery key: 32 symbols (160 bits), shown as 8 groups of 4. */
export function generateRecoveryKey() {
  const k = Array.from(randomBytes(32), (x) => ALPHABET[x % 32]).join('');
  return k.match(/.{4}/g).join('-');
}
export const normalizeRecoveryKey = (s) => normalizeCode(s);
export const isRecoveryKey = (s) => /^[A-HJ-NP-Z2-9]{32}$/.test(normalizeRecoveryKey(s));
