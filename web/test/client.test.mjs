// Unit tests for the client crypto and version-vector modules (run with Node 22+).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../public/js/crypto.js';
import { compare, merge } from '../public/js/vv.js';

test('profile opens with the passphrase, not without it (TC7)', async () => {
  const salt = C.randomBytes(16);
  const { kek, authKey } = await C.deriveAccountKeys('correct horse battery', salt, 100000);
  const dek = C.newDataKey();
  const passWrap = await C.wrapDataKey(kek, dek);
  const box = await C.seal(await C.importDataKey(dek), { allergies: ['Penicillin'] });
  assert.ok(!box.ct.includes('Penicillin'));
  const key = await C.importDataKey(await C.unwrapDataKey(kek, passWrap));
  assert.deepEqual(await C.open(key, box), { allergies: ['Penicillin'] });
  assert.equal(C.ub(authKey).length, 32);

  const wrong = await C.deriveAccountKeys('wrong passphrase', salt, 100000);
  await assert.rejects(C.unwrapDataKey(wrong.kek, passWrap));
  assert.notEqual(wrong.authKey, authKey);
});

test('forgotten passphrase: recovery key re-wraps the same data key', async () => {
  const dek = C.newDataKey();
  const box = await C.seal(await C.importDataKey(dek), { meds: ['Insulin'] });
  const rk = C.generateRecoveryKey();
  assert.match(rk, /^([A-HJ-NP-Z2-9]{4}-){7}[A-HJ-NP-Z2-9]{4}$/);
  const rkeys = await C.deriveRecoveryKeys(rk);
  const recWrap = await C.wrapDataKey(rkeys.kek, dek);

  // Typed back in lower case without dashes still works.
  const again = await C.deriveRecoveryKeys(rk.toLowerCase().replace(/-/g, ' '));
  assert.equal(again.authKey, rkeys.authKey);
  const recovered = await C.unwrapDataKey(again.kek, recWrap);

  const fresh = await C.deriveAccountKeys('a new passphrase', C.randomBytes(16), 100000);
  const passWrap = await C.wrapDataKey(fresh.kek, recovered);
  const key = await C.importDataKey(await C.unwrapDataKey(fresh.kek, passWrap));
  assert.deepEqual(await C.open(key, box), { meds: ['Insulin'] });

  const other = await C.deriveRecoveryKeys(C.generateRecoveryKey());
  await assert.rejects(C.unwrapDataKey(other.kek, recWrap));
  assert.equal(C.isRecoveryKey('ABCD-1234'), false);
});

test('tampered ciphertext is rejected', async () => {
  const key = await C.importDataKey(C.newDataKey());
  const box = await C.seal(key, { a: 1 });
  const ct = C.ub(box.ct);
  ct[0] ^= 1;
  await assert.rejects(C.open(key, { iv: box.iv, ct: C.b64(ct) }));
});

test('emergency code opens the summary; a wrong code does not (TC3)', async () => {
  const code = C.generateCode();
  assert.match(code, /^[A-HJ-NP-Z2-9]{8}$/);
  const salt = C.randomBytes(16);
  const box = await C.seal(await C.deriveCodeKey(code, salt), { name: 'Test' });
  assert.equal((await C.open(await C.deriveCodeKey(C.normalizeCode(code.slice(0, 4) + '-' + code.slice(4).toLowerCase()), salt), box)).name, 'Test');
  await assert.rejects(C.open(await C.deriveCodeKey('AAAAAAAA', salt), box));
});

test('version vector comparison (TC8-TC10)', () => {
  assert.equal(compare({ a: 1 }, { a: 1 }), 'equal');
  assert.equal(compare({ a: 2 }, { a: 1 }), 'ahead');
  assert.equal(compare({ a: 1 }, { a: 1, b: 1 }), 'behind');
  assert.equal(compare({ a: 2 }, { a: 1, b: 1 }), 'conflict');
  assert.deepEqual(merge({ a: 2 }, { a: 1, b: 1 }), { a: 2, b: 1 });
});
