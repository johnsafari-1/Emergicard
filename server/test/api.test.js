import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createApp } from '../src/app.js';
import { createMemoryStore } from '../src/store-memory.js';
import { dominates, isValidVector } from '../src/vv.js';

let server, base;
before(async () => {
  const app = createApp({ store: createMemoryStore(), secret: 'test-secret-0123456789' });
  server = app.listen(0);
  await new Promise((r) => server.once('listening', r));
  base = `http://127.0.0.1:${server.address().port}`;
});
after(() => server.close());

const rnd = (n) => crypto.randomBytes(n).toString('base64');
async function call(method, path, body, token) {
  const res = await fetch(base + path, {
    method,
    headers: { 'content-type': 'application/json', ...(token ? { authorization: 'Bearer ' + token } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}
const box = () => ({ iv: rnd(12), ct: rnd(64) });
const account = (email, authKey, recAuth) => ({ email, salt: rnd(16), iter: 600000, authKey, passWrap: box(), recWrap: box(), recAuth });

test('version vector helpers', () => {
  assert.equal(dominates({ a: 2, b: 1 }, { a: 1 }), true);
  assert.equal(dominates({ a: 1 }, { a: 1, b: 1 }), false);
  assert.equal(isValidVector({ 'dev-1': 3 }), true);
  assert.equal(isValidVector({}), false);
  assert.equal(isValidVector({ a: -1 }), false);
  assert.equal(isValidVector({ 'a b': 1 }), false);
});

test('register, login, push, pull, conflict and delete', async () => {
  const email = 'Jane@Example.com';
  const authKey = rnd(32);
  const acct = account(email, authKey, rnd(32));
  const salt = acct.salt;

  const unknown1 = await call('POST', '/api/auth/params', { email });
  const unknown2 = await call('POST', '/api/auth/params', { email });
  assert.equal(unknown1.status, 200);
  assert.equal(unknown1.body.salt, unknown2.body.salt, 'fake salt is stable');

  assert.equal((await call('POST', '/api/auth/register', { ...acct, recWrap: undefined })).status, 400);
  const reg = await call('POST', '/api/auth/register', acct);
  assert.equal(reg.status, 201);
  const dup = await call('POST', '/api/auth/register', { ...acct, email: 'jane@example.com' });
  assert.equal(dup.status, 409);

  const params = await call('POST', '/api/auth/params', { email: 'jane@example.com' });
  assert.deepEqual(params.body, { salt, iter: 600000 });

  assert.equal((await call('POST', '/api/auth/login', { email, authKey: rnd(32) })).status, 401);
  const login = await call('POST', '/api/auth/login', { email, authKey });
  assert.equal(login.status, 200);
  assert.deepEqual(login.body.passWrap, acct.passWrap, 'login returns the wrapped data key');
  const t = login.body.token;

  assert.equal((await call('GET', '/api/backup')).status, 401);
  assert.equal((await call('GET', '/api/backup', null, t)).status, 404);

  // TC8: push
  assert.equal((await call('PUT', '/api/backup', { vv: { phone: 1 }, box: box() }, t)).status, 200);
  assert.equal((await call('PUT', '/api/backup', { vv: { phone: 2 }, box: box() }, t)).status, 200);
  // Stale write refused
  const stale = await call('PUT', '/api/backup', { vv: { phone: 1 }, box: box() }, t);
  assert.equal(stale.status, 409);
  assert.deepEqual(stale.body.vv, { phone: 2 });
  // TC10: concurrent write from another device refused
  const conc = await call('PUT', '/api/backup', { vv: { tablet: 1 }, box: box() }, t);
  assert.equal(conc.status, 409);
  // Merged copy accepted
  assert.equal((await call('PUT', '/api/backup', { vv: { phone: 3, tablet: 1 }, box: box() }, t)).status, 200);
  const got = await call('GET', '/api/backup', null, t);
  assert.deepEqual(got.body.vv, { phone: 3, tablet: 1 });

  // Validation
  assert.equal((await call('PUT', '/api/backup', { vv: { phone: 4 }, box: { iv: 'x', ct: 'y' } }, t)).status, 400);

  assert.equal((await call('DELETE', '/api/account', null, t)).status, 204);
  assert.equal((await call('GET', '/api/backup', null, t)).status, 401);
  assert.equal((await call('POST', '/api/auth/login', { email, authKey })).status, 401);
});

test('login is rate limited', async () => {
  const email = 'limit@example.com';
  let last;
  for (let i = 0; i < 11; i++) last = await call('POST', '/api/auth/login', { email, authKey: rnd(32) });
  assert.equal(last.status, 429);
});

test('forgotten passphrase: recovery key resets it and signs out old sessions', async () => {
  const email = 'forgot@example.com';
  const oldKey = rnd(32);
  const recAuth = rnd(32);
  const acct = account(email, oldKey, recAuth);
  const old = (await call('POST', '/api/auth/register', acct)).body.token;

  assert.equal((await call('POST', '/api/auth/recover/start', { email, recAuth: rnd(32) })).status, 401);
  assert.equal((await call('POST', '/api/auth/recover/start', { email: 'nobody@example.com', recAuth })).status, 401);
  const start = await call('POST', '/api/auth/recover/start', { email, recAuth });
  assert.equal(start.status, 200);
  assert.deepEqual(start.body.recWrap, acct.recWrap);

  const newKey = rnd(32);
  const newWrap = box();
  const creds = { email, salt: rnd(16), iter: 600000, authKey: newKey, passWrap: newWrap };
  assert.equal((await call('POST', '/api/auth/recover/finish', { ...creds, recAuth: rnd(32) })).status, 401);
  const fin = await call('POST', '/api/auth/recover/finish', { ...creds, recAuth });
  assert.equal(fin.status, 200);

  assert.equal((await call('GET', '/api/backup', null, old)).status, 401, 'old session signed out');
  assert.equal((await call('POST', '/api/auth/login', { email, authKey: oldKey })).status, 401);
  const login = await call('POST', '/api/auth/login', { email, authKey: newKey });
  assert.equal(login.status, 200);
  assert.deepEqual(login.body.passWrap, newWrap);
  assert.equal((await call('POST', '/api/auth/params', { email })).body.salt, creds.salt);

  // Replace the recovery key; the old one stops working.
  const recAuth2 = rnd(32);
  assert.equal((await call('PUT', '/api/account/recovery', { recWrap: box(), recAuth: recAuth2 }, login.body.token)).status, 204);
  assert.equal((await call('POST', '/api/auth/recover/start', { email, recAuth })).status, 401);
  assert.equal((await call('POST', '/api/auth/recover/start', { email, recAuth: recAuth2 })).status, 200);
});
