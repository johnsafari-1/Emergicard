import express from 'express';
import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { dominates, isValidVector } from './vv.js';

const scrypt = promisify(crypto.scrypt);

export const DEFAULT_ITER = 600000;
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const MAX_CT_LEN = 300_000; // base64 characters of ciphertext
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,190}$/;

const b64Bytes = (s, n) => {
  if (typeof s !== 'string' || !/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return false;
  return n === undefined || Buffer.from(s, 'base64').length === n;
};
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const isBox = (b) => !!b && typeof b === 'object' && b64Bytes(b.iv, 12) && b64Bytes(b.ct) && b.ct.length <= 2000;
const box = (b) => ({ iv: b.iv, ct: b.ct });
const normEmail = (e) => (typeof e === 'string' ? e.trim().toLowerCase() : '');

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

/** Fixed-window limiter kept in memory: enough for a single API instance. */
function limiter({ max, windowMs }) {
  const hits = new Map();
  return {
    hit(key) {
      const now = Date.now();
      let h = hits.get(key);
      if (!h || h.reset < now) {
        h = { n: 0, reset: now + windowMs };
        hits.set(key, h);
      }
      h.n += 1;
      if (hits.size > 10_000) {
        for (const [k, v] of hits) if (v.reset < now) hits.delete(k);
      }
      return h.n <= max;
    },
    clear(key) {
      hits.delete(key);
    },
  };
}

async function hashAuthKey(authKey, salt = crypto.randomBytes(16)) {
  const h = await scrypt(Buffer.from(authKey, 'base64'), salt, 32);
  return { hash: h.toString('base64'), salt: salt.toString('base64') };
}

/**
 * The server never receives the passphrase, the encryption key or an
 * emergency code. Clients derive a separate "auth key" from the passphrase
 * and the server stores only an scrypt hash of it, plus encrypted blobs.
 */
export function createApp({ store, secret, sessionTtlMs = SESSION_TTL_MS }) {
  if (!secret || secret.length < 16) throw new Error('SERVER_SECRET must be at least 16 characters');
  const app = express();
  app.disable('x-powered-by');
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '512kb' }));

  const loginLimit = limiter({ max: 10, windowMs: 15 * 60 * 1000 });
  const registerLimit = limiter({ max: 20, windowMs: 60 * 60 * 1000 });
  const recoverLimit = limiter({ max: 5, windowMs: 15 * 60 * 1000 });

  const fakeSalt = (email) =>
    crypto.createHmac('sha256', secret).update('salt:' + email).digest().subarray(0, 16).toString('base64');

  async function newSession(accountId) {
    const token = crypto.randomBytes(32).toString('base64url');
    await store.createSession(sha256(token), accountId, new Date(Date.now() + sessionTtlMs));
    return token;
  }

  /** Checks a key against a stored scrypt hash; hashes anyway when there is none, so timing does not reveal accounts. */
  async function verify(key, hash, salt, email) {
    const h = await hashAuthKey(key, Buffer.from(hash ? salt : fakeSalt(email), 'base64'));
    return !!hash && crypto.timingSafeEqual(Buffer.from(h.hash, 'base64'), Buffer.from(hash, 'base64'));
  }

  /** Validates new passphrase credentials sent by the client. */
  function credentials(body) {
    const { salt, iter, authKey, passWrap } = body || {};
    if (!b64Bytes(salt, 16)) throw new HttpError(400, 'Invalid salt');
    if (!Number.isSafeInteger(iter) || iter < 100_000 || iter > 10_000_000) throw new HttpError(400, 'Invalid iteration count');
    if (!b64Bytes(authKey, 32)) throw new HttpError(400, 'Invalid auth key');
    if (!isBox(passWrap)) throw new HttpError(400, 'Invalid wrapped key');
    return { salt, iter, authKey, passWrap: box(passWrap) };
  }
  function recovery(body) {
    const { recWrap, recAuth } = body || {};
    if (!isBox(recWrap) || !b64Bytes(recAuth, 32)) throw new HttpError(400, 'Invalid recovery data');
    return { recWrap: box(recWrap), recAuth };
  }

  async function auth(req, _res, next) {
    const m = /^Bearer ([A-Za-z0-9_-]{20,100})$/.exec(req.get('authorization') || '');
    if (!m) throw new HttpError(401, 'Not signed in');
    const s = await store.getSession(sha256(m[1]));
    if (!s || s.expiresAt < new Date()) throw new HttpError(401, 'Session expired');
    req.accountId = s.accountId;
    req.tokenHash = sha256(m[1]);
    next();
  }

  app.get('/api/health', async (_req, res) => {
    await store.ping();
    res.json({ ok: true });
  });

  // Returns the key-derivation parameters for an email. Unknown emails get a
  // stable fake salt so the endpoint does not reveal who has an account.
  app.post('/api/auth/params', async (req, res) => {
    const email = normEmail(req.body?.email);
    if (!EMAIL.test(email)) throw new HttpError(400, 'Enter a valid email');
    const acct = await store.getAccount(email);
    res.json(acct ? { salt: acct.kdfSalt, iter: acct.kdfIter } : { salt: fakeSalt(email), iter: DEFAULT_ITER });
  });

  // The client sends its data key twice, each copy already encrypted: once
  // under the passphrase (passWrap) and once under the recovery key (recWrap).
  app.post('/api/auth/register', async (req, res) => {
    const email = normEmail(req.body?.email);
    if (!EMAIL.test(email)) throw new HttpError(400, 'Enter a valid email');
    const c = credentials(req.body);
    const r = recovery(req.body);
    if (!registerLimit.hit(req.ip)) throw new HttpError(429, 'Too many registrations. Try again later.');
    const h = await hashAuthKey(c.authKey);
    const rh = await hashAuthKey(r.recAuth);
    const id = await store.createAccount({
      email,
      kdfSalt: c.salt,
      kdfIter: c.iter,
      authHash: h.hash,
      authSalt: h.salt,
      passWrap: c.passWrap,
      recWrap: r.recWrap,
      recHash: rh.hash,
      recSalt: rh.salt,
    });
    if (!id) throw new HttpError(409, 'An account with this email already exists on the server');
    res.status(201).json({ token: await newSession(id) });
  });

  app.post('/api/auth/login', async (req, res) => {
    const email = normEmail(req.body?.email);
    const { authKey } = req.body || {};
    if (!EMAIL.test(email) || !b64Bytes(authKey, 32)) throw new HttpError(400, 'Invalid request');
    const key = req.ip + '|' + email;
    if (!loginLimit.hit(key)) throw new HttpError(429, 'Too many attempts. Try again in 15 minutes.');
    const acct = await store.getAccount(email);
    if (!(await verify(authKey, acct?.authHash, acct?.authSalt, email))) throw new HttpError(401, 'Wrong email or passphrase');
    loginLimit.clear(key);
    res.json({ token: await newSession(acct.id), passWrap: acct.passWrap, recWrap: acct.recWrap });
  });

  // Forgotten passphrase, step 1: prove the recovery key and get the data key
  // wrapped under it. The server cannot unwrap it.
  app.post('/api/auth/recover/start', async (req, res) => {
    const email = normEmail(req.body?.email);
    const { recAuth } = req.body || {};
    if (!EMAIL.test(email) || !b64Bytes(recAuth, 32)) throw new HttpError(400, 'Invalid request');
    if (!recoverLimit.hit(req.ip + '|' + email)) throw new HttpError(429, 'Too many recovery attempts. Try again in 15 minutes.');
    const acct = await store.getAccount(email);
    if (!(await verify(recAuth, acct?.recHash, acct?.recSalt, email))) throw new HttpError(401, 'This recovery key does not match this email');
    res.json({ recWrap: acct.recWrap });
  });

  // Step 2: set the new passphrase. Every existing session is signed out.
  app.post('/api/auth/recover/finish', async (req, res) => {
    const email = normEmail(req.body?.email);
    const { recAuth } = req.body || {};
    if (!EMAIL.test(email) || !b64Bytes(recAuth, 32)) throw new HttpError(400, 'Invalid request');
    const c = credentials(req.body);
    const key = req.ip + '|' + email;
    if (!recoverLimit.hit(key)) throw new HttpError(429, 'Too many recovery attempts. Try again in 15 minutes.');
    const acct = await store.getAccount(email);
    if (!(await verify(recAuth, acct?.recHash, acct?.recSalt, email))) throw new HttpError(401, 'This recovery key does not match this email');
    const h = await hashAuthKey(c.authKey);
    await store.updateCredentials(acct.id, { kdfSalt: c.salt, kdfIter: c.iter, authHash: h.hash, authSalt: h.salt, passWrap: c.passWrap });
    await store.deleteSessionsFor(acct.id);
    recoverLimit.clear(key);
    loginLimit.clear(key);
    res.json({ token: await newSession(acct.id) });
  });

  // Replaces the recovery key (for example after the old one was lost).
  app.put('/api/account/recovery', auth, async (req, res) => {
    const r = recovery(req.body);
    const rh = await hashAuthKey(r.recAuth);
    await store.updateRecovery(req.accountId, { recWrap: r.recWrap, recHash: rh.hash, recSalt: rh.salt });
    res.status(204).end();
  });

  app.post('/api/auth/logout', auth, async (req, res) => {
    await store.deleteSession(req.tokenHash);
    res.status(204).end();
  });

  app.get('/api/backup', auth, async (req, res) => {
    const b = await store.getBackup(req.accountId);
    if (!b) throw new HttpError(404, 'No backup yet');
    res.json(b);
  });

  // Accepts a new encrypted copy only if its version vector has seen every
  // update the stored copy has. Anything else is a stale or concurrent write
  // and is refused with 409 so the client can pull and resolve it.
  app.put('/api/backup', auth, async (req, res) => {
    const { vv, box } = req.body || {};
    if (!isValidVector(vv)) throw new HttpError(400, 'Invalid version vector');
    if (!box || !b64Bytes(box.iv, 12) || !b64Bytes(box.ct) || box.ct.length > MAX_CT_LEN) {
      throw new HttpError(400, 'Invalid encrypted payload');
    }
    const r = await store.putBackup(req.accountId, { vv, box: { iv: box.iv, ct: box.ct } }, (cur) => dominates(vv, cur.vv));
    if (!r.ok) return res.status(409).json({ error: 'Server copy has changes this device has not seen', vv: r.current.vv });
    res.json({ vv, updatedAt: r.updatedAt });
  });

  // Right to erasure (Data Protection Act, 2019): remove the account and backup.
  app.delete('/api/account', auth, async (req, res) => {
    await store.deleteAccount(req.accountId);
    res.status(204).end();
  });

  app.use('/api', (_req, _res) => {
    throw new HttpError(404, 'Not found');
  });

  app.use((err, _req, res, _next) => {
    if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON' });
    if (err.type === 'entity.too.large') return res.status(413).json({ error: 'Payload too large' });
    const status = err.status || 500;
    if (status >= 500) console.error(err);
    res.status(status).json({ error: status >= 500 ? 'Server error' : err.message });
  });

  return app;
}
