import * as C from './crypto.js';
import { compare, merge } from './vv.js';
import { ls } from './storage.js';
import { api, ApiError, NetError } from './api.js';

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
const $ = (s) => document.querySelector(s);
const E = (s) =>
  String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

let dev = ls.get('ec:dev');
if (!dev) {
  dev = 'dev-' + Array.from(C.randomBytes(4), (b) => b.toString(16).padStart(2, '0')).join('');
  ls.set('ec:dev', dev);
}

const S = {
  view: 'home',
  tab: 'profile',
  user: null, // email
  key: null, // data key that encrypts the profile (memory only)
  kek: null, // passphrase wrapping key (memory only)
  authKey: null, // server auth key (memory only)
  recoveryKey: null, // shown once after it is created
  token: null, // server session (memory only)
  profile: null,
  conflict: null,
  res: null, // responder result
  msg: '',
  busy: false,
  netOnline: navigator.onLine !== false,
  forcedOffline: ls.get('ec:offline', false),
};
const online = () => S.netOnline && !S.forcedOffline;

const K = {
  acct: (e) => 'ec:acct:' + e,
  emg: (e) => 'ec:emg:' + e,
  log: (e) => 'ec:log:' + e,
  sync: (e) => 'ec:sync:' + e,
};
const BLOOD = ['', 'A+', 'A-', 'B+', 'B-', 'AB+', 'AB-', 'O+', 'O-'];
const LISTS = { allergies: 'Allergies', meds: 'Medications', conditions: 'Medical conditions' };

const newProfile = (name) => ({
  name,
  blood: '',
  contacts: [],
  allergies: [],
  meds: [],
  conditions: [],
  notes: '',
  vv: { [dev]: 1 },
  updated: Date.now(),
});
// The emergency code stays on this device; it is never part of the server copy.
const strip = (p) => {
  const q = { ...p };
  delete q.emg;
  return q;
};

class UserError extends Error {}

// ---------------------------------------------------------------------------
// Local storage of the encrypted profile and the emergency summary
// ---------------------------------------------------------------------------
async function persist() {
  const a = ls.get(K.acct(S.user));
  a.box = await C.seal(S.key, S.profile);
  ls.set(K.acct(S.user), a);
  await refreshEmergencySummary();
}

/** Re-encrypts the essential summary under the emergency code, or removes it. */
async function refreshEmergencySummary() {
  const p = S.profile;
  const k = K.emg(S.user);
  if (!p.emg || p.emg.exp < Date.now()) {
    ls.del(k);
    return;
  }
  const salt = C.randomBytes(16);
  const summary = {
    name: p.name,
    blood: p.blood,
    contacts: p.contacts,
    allergies: p.allergies,
    meds: p.meds,
    conditions: p.conditions,
    notes: p.notes,
    updated: p.updated,
    exp: p.emg.exp,
  };
  const key = await C.deriveCodeKey(p.emg.code, salt);
  ls.set(k, { salt: C.b64(salt), iter: C.CODE_ITER, exp: p.emg.exp, box: await C.seal(key, summary) });
}

/** Records a local change: bumps this device's counter, encrypts, then syncs. */
async function save() {
  const p = S.profile;
  p.vv = { ...p.vv, [dev]: (p.vv[dev] || 0) + 1 };
  p.updated = Date.now();
  await persist();
  renderStatus();
  sync({ quiet: true });
}

function logAccess(email, who, role, result) {
  const k = K.log(email);
  const a = ls.get(k, []);
  a.push({ t: Date.now(), who, role, res: result });
  ls.set(k, a.slice(-200));
}

// ---------------------------------------------------------------------------
// Synchronization (version vectors, encrypted backup)
// ---------------------------------------------------------------------------
const syncInfo = () => (S.user ? ls.get(K.sync(S.user), { vv: null, at: null }) : { vv: null, at: null });
function markSynced(vv) {
  ls.set(K.sync(S.user), { vv, at: Date.now() });
}
const hasUnsynced = () => {
  const i = syncInfo();
  return !i.vv || compare(S.profile.vv, i.vv) !== 'equal';
};

async function ensureSession() {
  if (S.token) return;
  const a = ls.get(K.acct(S.user));
  if (!a.registered) {
    try {
      const { recAuth } = await C.open(S.key, a.recAuthBox);
      const r = await api('POST', '/api/auth/register', {
        body: { email: S.user, salt: a.salt, iter: a.iter, authKey: S.authKey, passWrap: a.passWrap, recWrap: a.recWrap, recAuth },
      });
      S.token = r.token;
      a.registered = true;
      delete a.recAuthBox;
      ls.set(K.acct(S.user), a);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        throw new UserError(
          'This email already has an account on the server, created on another device. Your data is safe on this device, but it cannot sync under this email.',
        );
      }
      throw e;
    }
  } else {
    try {
      S.token = (await api('POST', '/api/auth/login', { body: { email: S.user, authKey: S.authKey } })).token;
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        throw new UserError('The server did not accept this passphrase. The account may have been deleted from the server.');
      }
      throw e;
    }
  }
}

/** Calls the API with the session token, signing in again once if it expired. */
async function authed(method, path, body) {
  await ensureSession();
  try {
    return await api(method, path, { body, token: S.token });
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      S.token = null;
      await ensureSession();
      return api(method, path, { body, token: S.token });
    }
    throw e;
  }
}

async function getBackup() {
  try {
    return await authed('GET', '/api/backup');
  } catch (e) {
    if (e instanceof ApiError && e.status === 404) return null;
    throw e;
  }
}

let syncing = false;
let syncAgain = false;

async function sync({ quiet = false } = {}) {
  if (!S.user) return;
  if (!online()) {
    if (!quiet) flash('Offline: changes are saved on this device and will sync when you are back online.');
    renderStatus();
    return;
  }
  if (syncing) {
    syncAgain = true;
    return;
  }
  syncing = true;
  renderStatus();
  let full = false;
  try {
    for (let attempt = 0; attempt < 3; attempt++) {
      const s = await getBackup();
      const p = S.profile;
      const c = s ? compare(p.vv, s.vv) : 'ahead';
      if (c === 'equal') {
        markSynced(s.vv);
        if (!quiet) flash('Already up to date.');
      } else if (c === 'ahead') {
        try {
          const r = await authed('PUT', '/api/backup', { vv: p.vv, box: await C.seal(S.key, strip(p)) });
          markSynced(r.vv);
          if (!quiet) flash('Synced: encrypted backup updated.');
        } catch (e) {
          // Another device wrote first: compare again with the new server copy.
          if (e instanceof ApiError && e.status === 409) continue;
          throw e;
        }
      } else if (c === 'behind') {
        const r = await C.open(S.key, s.box);
        S.profile = { ...r, emg: p.emg };
        await persist();
        markSynced(s.vv);
        flash('Newer data was pulled from the server.');
        full = true;
      } else {
        S.conflict = { l: p, r: await C.open(S.key, s.box), rvv: s.vv };
        S.tab = 'sync';
        flash('Conflict detected: your profile was changed on two devices. Both versions were kept. Choose how to resolve it.');
        full = true;
      }
      break;
    }
  } catch (e) {
    if (e instanceof NetError) {
      if (!quiet) flash('Could not reach the sync server. Your changes are kept on this device.');
    } else if (e instanceof UserError || e instanceof ApiError) {
      flash(e.message);
    } else {
      console.error(e);
      flash('Sync failed: ' + e.message);
    }
  } finally {
    syncing = false;
  }
  if (full) render();
  else renderStatus();
  if (syncAgain) {
    syncAgain = false;
    sync({ quiet: true });
  }
}

async function resolve(choice) {
  const { l, r, rvv } = S.conflict;
  let m;
  if (choice === 'l') m = { ...l };
  else if (choice === 'r') m = { ...r };
  else {
    m = { ...l };
    for (const k of Object.keys(LISTS)) m[k] = [...new Set([...l[k], ...r[k]])];
    const seen = new Set(l.contacts.map((x) => x.phone));
    m.contacts = [...l.contacts, ...r.contacts.filter((x) => !seen.has(x.phone))];
    m.blood = l.blood || r.blood;
    m.notes = l.notes === r.notes ? l.notes : [l.notes, r.notes].filter(Boolean).join(' | ');
  }
  // The resolved copy has seen both histories; save() then adds this device's update.
  m.vv = merge(l.vv, rvv);
  m.emg = l.emg;
  S.profile = m;
  S.conflict = null;
  await save();
  render();
}

/** Demo helper: writes an edit to the server copy as if from a second device. */
async function simulateOtherDevice() {
  // This stands for a different device, so "Go offline" on this one does not apply.
  if (!S.netOnline) return flash('This needs a network connection: the other device edits the server copy.');
  try {
    const s = await getBackup();
    const base = s ? await C.open(S.key, s.box) : strip(S.profile);
    const vv = { ...(s ? s.vv : S.profile.vv) };
    vv['dev-tablet'] = (vv['dev-tablet'] || 0) + 1;
    const r = { ...base, allergies: [...base.allergies, 'Latex (added on tablet)'], vv, updated: Date.now() };
    await authed('PUT', '/api/backup', { vv, box: await C.seal(S.key, r) });
    flash('The server copy was edited from another device ("dev-tablet").');
  } catch (e) {
    flash(e instanceof NetError ? 'Could not reach the sync server.' : e.message);
  }
}

// ---------------------------------------------------------------------------
// Accounts
// A random data key encrypts the profile. It is stored wrapped twice: under the
// passphrase (passWrap) and under the recovery key (recWrap). Forgetting the
// passphrase therefore loses nothing as long as the recovery key was kept.
// ---------------------------------------------------------------------------

/** The local account record, or null if there is none in the current format. */
function localAccount(email) {
  const a = ls.get(K.acct(email));
  return a && a.passWrap ? a : null;
}

function startSession(email, { key, kek, authKey }, profile) {
  Object.assign(S, {
    user: email,
    key,
    kek,
    authKey,
    profile,
    view: 'dash',
    tab: 'profile',
    msg: '',
    conflict: null,
  });
}

/** Shows a freshly made recovery key once, then continues to the dashboard. */
function showRecoveryKey(rk) {
  S.recoveryKey = rk;
  S.view = 'reckey';
}

async function register(f) {
  const email = f.email.value.trim().toLowerCase();
  const name = f.name.value.trim();
  const pw = f.pw.value;
  if (!name || !email || pw.length < 8) throw new UserError('Enter your name, an email and a passphrase of at least 8 characters.');
  if (pw !== f.pw2.value) throw new UserError('The two passphrases do not match.');
  if (localAccount(email)) throw new UserError('An account with this email already exists on this device. Sign in instead.');

  const salt = C.randomBytes(16);
  const keys = await C.deriveAccountKeys(pw, salt, C.PASS_ITER);
  const rk = C.generateRecoveryKey();
  const rkeys = await C.deriveRecoveryKeys(rk);
  const dek = C.newDataKey();
  const key = await C.importDataKey(dek);
  const acct = {
    salt: C.b64(salt),
    iter: C.PASS_ITER,
    passWrap: await C.wrapDataKey(keys.kek, dek),
    recWrap: await C.wrapDataKey(rkeys.kek, dek),
    registered: false,
  };
  let token = null;
  if (online()) {
    try {
      token = (
        await api('POST', '/api/auth/register', {
          body: { email, salt: acct.salt, iter: acct.iter, authKey: keys.authKey, passWrap: acct.passWrap, recWrap: acct.recWrap, recAuth: rkeys.authKey },
        })
      ).token;
      acct.registered = true;
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) throw new UserError('An account with this email already exists. Sign in instead.');
      if (!(e instanceof NetError)) throw e;
      // Server unreachable: create the account offline and register it on the next sync.
    }
  }
  // Kept (encrypted) only until the account reaches the server.
  if (!acct.registered) acct.recAuthBox = await C.seal(key, { recAuth: rkeys.authKey });
  const p = newProfile(name);
  acct.box = await C.seal(key, p);
  ls.set(K.acct(email), acct);
  startSession(email, { key, kek: keys.kek, authKey: keys.authKey }, p);
  S.token = token;
  showRecoveryKey(rk);
  render();
  sync({ quiet: true });
}

async function login(f) {
  const email = f.email.value.trim().toLowerCase();
  const pw = f.pw.value;
  const a = localAccount(email);
  if (a) {
    // Account on this device: works fully offline.
    const keys = await C.deriveAccountKeys(pw, C.ub(a.salt), a.iter || C.PASS_ITER);
    let dek;
    try {
      dek = await C.unwrapDataKey(keys.kek, a.passWrap);
    } catch {
      // The passphrase may have been reset on another device: ask the server.
      if (a.registered && online()) return loginWithServer(email, pw, a);
      throw new UserError('Wrong email or passphrase.');
    }
    const key = await C.importDataKey(dek);
    startSession(email, { key, kek: keys.kek, authKey: keys.authKey }, await C.open(key, a.box));
    render();
    sync({ quiet: true });
    return;
  }
  if (!online()) {
    throw new UserError('There is no account for this email on this device. Connect to the internet to restore an account created on another device.');
  }
  return loginWithServer(email, pw, null);
}

/** Signs in against the server and restores (or refreshes) the account on this device. */
async function loginWithServer(email, pw, local) {
  const prm = await api('POST', '/api/auth/params', { body: { email } });
  const keys = await C.deriveAccountKeys(pw, C.ub(prm.salt), prm.iter);
  let r;
  try {
    r = await api('POST', '/api/auth/login', { body: { email, authKey: keys.authKey } });
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) throw new UserError('Wrong email or passphrase.');
    throw e;
  }
  const key = await C.importDataKey(await C.unwrapDataKey(keys.kek, r.passWrap));
  const session = { key, kek: keys.kek, authKey: keys.authKey };
  if (local) {
    // Same data key, new passphrase: only the wrapping changes.
    Object.assign(local, { salt: prm.salt, iter: prm.iter, passWrap: r.passWrap, recWrap: r.recWrap });
    ls.set(K.acct(email), local);
    startSession(email, session, await C.open(key, local.box));
    S.token = r.token;
    flash('Your passphrase was changed on another device. This device now uses the new one.');
    render();
    sync({ quiet: true });
    return;
  }
  let b = null;
  try {
    b = await api('GET', '/api/backup', { token: r.token });
  } catch (e) {
    if (!(e instanceof ApiError && e.status === 404)) throw e;
  }
  const p = b ? await C.open(key, b.box) : newProfile('');
  ls.set(K.acct(email), { salt: prm.salt, iter: prm.iter, passWrap: r.passWrap, recWrap: r.recWrap, registered: true, box: await C.seal(key, p) });
  startSession(email, session, p);
  S.token = r.token;
  if (b) markSynced(b.vv);
  flash('Your encrypted profile was restored from the server onto this device.');
  render();
}

/** Forgotten passphrase: the recovery key unlocks the data key, which is re-wrapped under a new passphrase. */
async function resetPassphrase(f) {
  const email = f.email.value.trim().toLowerCase();
  const rk = f.rk.value;
  const pw = f.pw.value;
  if (!email) throw new UserError('Enter the email of your account.');
  if (!C.isRecoveryKey(rk)) throw new UserError('A recovery key has 32 letters and numbers, like ABCD-EFGH-… Check it and try again.');
  if (pw.length < 8) throw new UserError('Choose a new passphrase of at least 8 characters.');
  if (pw !== f.pw2.value) throw new UserError('The two passphrases do not match.');

  const rkeys = await C.deriveRecoveryKeys(rk);
  const local = localAccount(email);
  const salt = C.randomBytes(16);
  const keys = await C.deriveAccountKeys(pw, salt, C.PASS_ITER);
  const creds = { salt: C.b64(salt), iter: C.PASS_ITER };

  if (local && !local.registered) {
    // Account never reached the server: reset it on this device only.
    let dek;
    try {
      dek = await C.unwrapDataKey(rkeys.kek, local.recWrap);
    } catch {
      throw new UserError('This recovery key does not match this account.');
    }
    const key = await C.importDataKey(dek);
    Object.assign(local, creds, { passWrap: await C.wrapDataKey(keys.kek, dek) });
    ls.set(K.acct(email), local);
    startSession(email, { key, kek: keys.kek, authKey: keys.authKey }, await C.open(key, local.box));
  } else {
    if (!online()) throw new UserError('Connect to the internet to reset your passphrase. The server must learn the new one so your other devices keep syncing.');
    let start;
    try {
      start = await api('POST', '/api/auth/recover/start', { body: { email, recAuth: rkeys.authKey } });
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) throw new UserError('This recovery key does not match this email.');
      throw e;
    }
    const dek = await C.unwrapDataKey(rkeys.kek, start.recWrap);
    const key = await C.importDataKey(dek);
    const passWrap = await C.wrapDataKey(keys.kek, dek);
    const { token } = await api('POST', '/api/auth/recover/finish', {
      body: { email, recAuth: rkeys.authKey, ...creds, authKey: keys.authKey, passWrap },
    });
    let p;
    if (local) {
      Object.assign(local, creds, { passWrap, recWrap: start.recWrap });
      ls.set(K.acct(email), local);
      p = await C.open(key, local.box);
    } else {
      let b = null;
      try {
        b = await api('GET', '/api/backup', { token });
      } catch (e) {
        if (!(e instanceof ApiError && e.status === 404)) throw e;
      }
      p = b ? await C.open(key, b.box) : newProfile('');
      ls.set(K.acct(email), { ...creds, passWrap, recWrap: start.recWrap, registered: true, box: await C.seal(key, p) });
      if (b) markSynced(b.vv);
    }
    startSession(email, { key, kek: keys.kek, authKey: keys.authKey }, p);
    S.token = token;
    sync({ quiet: true });
  }
  flash('Your passphrase was changed. Your recovery key still works, so keep it safe.');
  render();
}

/** Replaces the recovery key, for example if the old one was lost or seen by someone else. */
async function newRecoveryKey() {
  const a = localAccount(S.user);
  if (a.registered && !online()) throw new UserError('Connect to the internet to create a new recovery key.');
  if (!confirm('Create a new recovery key? The old one will stop working.')) return;
  const dek = await C.unwrapDataKey(S.kek, a.passWrap);
  const rk = C.generateRecoveryKey();
  const rkeys = await C.deriveRecoveryKeys(rk);
  const recWrap = await C.wrapDataKey(rkeys.kek, dek);
  if (a.registered) await authed('PUT', '/api/account/recovery', { recWrap, recAuth: rkeys.authKey });
  else a.recAuthBox = await C.seal(S.key, { recAuth: rkeys.authKey });
  a.recWrap = recWrap;
  ls.set(K.acct(S.user), a);
  showRecoveryKey(rk);
  render();
}

function logout() {
  if (S.token) api('POST', '/api/auth/logout', { token: S.token }).catch(() => {});
  Object.assign(S, {
    user: null,
    key: null,
    kek: null,
    authKey: null,
    token: null,
    profile: null,
    recoveryKey: null,
    view: 'home',
    msg: '',
    conflict: null,
    res: null,
  });
  render();
}

async function deleteAccount() {
  if (!confirm('Delete this account from this device and from the server? Your profile, emergency code and access log will be erased. This cannot be undone.')) return;
  if (localAccount(S.user).registered) {
    if (!online()) throw new UserError('Go online to delete the server copy too.');
    await authed('DELETE', '/api/account');
  }
  for (const k of Object.values(K)) ls.del(k(S.user));
  S.token = null;
  logout();
  flash('Account deleted from this device and the server.');
  render();
}

// ---------------------------------------------------------------------------
// Emergency access (works with no network)
// ---------------------------------------------------------------------------
const LOCK_AFTER = 5;
const LOCK_MS = 60000;

async function responderLookup(f) {
  const code = C.normalizeCode(f.code.value);
  const who = f.who.value.trim() || 'Unnamed';
  const role = f.role.value;
  const lock = ls.get('ec:lock', { fails: 0, until: 0 });
  if (Date.now() < lock.until) {
    S.res = { err: `Too many attempts. Wait ${Math.ceil((lock.until - Date.now()) / 1000)} seconds and try again.` };
    return render();
  }
  let hit = null;
  let expired = false;
  if (code.length === 8) {
    for (const k of ls.keys('ec:emg:')) {
      const rec = ls.get(k);
      try {
        const d = await C.open(await C.deriveCodeKey(code, C.ub(rec.salt), rec.iter || C.CODE_ITER), rec.box);
        if (d.exp < Date.now()) {
          expired = true;
          logAccess(k.slice(7), who, role, 'expired code');
          continue;
        }
        hit = d;
        logAccess(k.slice(7), who, role, 'granted');
        break;
      } catch {
        /* not this account's code */
      }
    }
  }
  if (hit) {
    ls.set('ec:lock', { fails: 0, until: 0 });
    S.res = { d: hit };
  } else {
    lock.fails += 1;
    if (lock.fails >= LOCK_AFTER) {
      lock.fails = 0;
      lock.until = Date.now() + LOCK_MS;
    }
    ls.set('ec:lock', lock);
    if (!expired) for (const k of ls.keys('ec:emg:')) logAccess(k.slice(7), who, role, 'denied');
    S.res = { err: expired ? 'This code has expired.' : 'Invalid code.' };
  }
  render();
}

// ---------------------------------------------------------------------------
// Rendering
// ---------------------------------------------------------------------------
function flash(m) {
  S.msg = m;
  const el = $('#msg');
  if (el) el.outerHTML = msgBox();
}
const msgBox = () =>
  `<div id="msg" role="status" aria-live="polite">${S.msg ? `<div class="alert">${ic('info')}<span>${E(S.msg)}</span></div>` : ''}</div>`;
const fmt = (t) => new Date(t).toLocaleString();
const initials = (n) =>
  (n || '?')
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((w) => w[0].toUpperCase())
    .join('') || '?';

// Line icons (24px grid, drawn with currentColor).
const path = (...d) => d.map((x) => `<path d="${x}"/>`).join('');
const P = {
  heartPlus: path('M19 14c1.5-1.5 3-3.2 3-5.5A5.5 5.5 0 0 0 16.5 3c-1.8 0-3 .5-4.5 2-1.5-1.5-2.7-2-4.5-2A5.5 5.5 0 0 0 2 8.5c0 2.3 1.5 4 3 5.5l7 7Z', 'M12 9v6', 'M9 12h6'),
  lock: '<rect x="3" y="11" width="18" height="11" rx="2"/>' + path('M7 11V7a5 5 0 0 1 10 0v4'),
  mail: '<rect x="2" y="4" width="20" height="16" rx="2"/>' + path('m22 7-10 6L2 7'),
  user: '<circle cx="12" cy="8" r="4"/>' + path('M4 21a8 8 0 0 1 16 0'),
  eye: path('M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z') + '<circle cx="12" cy="12" r="3"/>',
  shield: path('M20 13c0 5-3.5 7.5-7.7 9a1 1 0 0 1-.6 0C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.2-2.7a1.2 1.2 0 0 1 1.6 0C14.5 3.8 17 5 19 5a1 1 0 0 1 1 1Z', 'm9 12 2 2 4-4'),
  siren: path('M7 18v-6a5 5 0 1 1 10 0v6', 'M5 21a1 1 0 0 1-1-1v-1a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v1a1 1 0 0 1-1 1Z', 'M21 12h1', 'M18.5 4.5 18 5', 'M2 12h1', 'M12 2v1', 'm4.9 4.9.7.7', 'M12 12v6'),
  wifiOff: path('M12 20h.01', 'M8.5 16.4a5 5 0 0 1 7 0', 'M2 8.8a15 15 0 0 1 4.2-2.6', 'M22 8.8a15 15 0 0 0-11.3-3.8', 'M16.9 11.3a10 10 0 0 1 2.2 1.6', 'M5 12.9a10 10 0 0 1 5.2-2.7', 'm2 2 20 20'),
  clock: '<circle cx="12" cy="12" r="10"/>' + path('M12 6v6l4 2'),
  refresh: path('M3 12a9 9 0 0 1 9-9 9.8 9.8 0 0 1 6.7 2.7L21 8', 'M21 3v5h-5', 'M21 12a9 9 0 0 1-9 9 9.8 9.8 0 0 1-6.7-2.7L3 16', 'M8 16H3v5'),
  list: path('M8 6h13', 'M8 12h13', 'M8 18h13', 'M3 6h.01', 'M3 12h.01', 'M3 18h.01'),
  idCard: '<rect x="2" y="5" width="20" height="14" rx="2"/><circle cx="8" cy="12" r="2"/>' + path('M14 10h4', 'M14 14h4'),
  key: '<circle cx="7.5" cy="15.5" r="5.5"/>' + path('m21 2-9.6 9.6', 'm15.5 7.5 3 3L22 7l-3-3'),
  arrowRight: path('M5 12h14', 'm12 5 7 7-7 7'),
  arrowLeft: path('M19 12H5', 'm12 19-7-7 7-7'),
  logout: path('M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4', 'm16 17 5-5-5-5', 'M21 12H9'),
  info: '<circle cx="12" cy="12" r="10"/>' + path('M12 16v-4', 'M12 8h.01'),
  alert: path('m21.7 18-8-14a2 2 0 0 0-3.5 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.7-3', 'M12 9v4', 'M12 17h.01'),
  phone: path('M22 16.9v3a2 2 0 0 1-2.2 2 19.8 19.8 0 0 1-8.6-3.1 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.1 4.2 2 2 0 0 1 4.1 2h3a2 2 0 0 1 2 1.7c.1 1 .4 1.9.7 2.8a2 2 0 0 1-.5 2.1L8.1 9.9a16 16 0 0 0 6 6l1.3-1.3a2 2 0 0 1 2.1-.4c.9.3 1.8.6 2.8.7a2 2 0 0 1 1.7 2Z'),
  pill: path('m10.5 20.5 10-10a5 5 0 1 0-7-7l-10 10a5 5 0 1 0 7 7Z', 'm8.5 8.5 7 7'),
  droplet: path('M12 22a7 7 0 0 0 7-7c0-2-1-3.9-3-5.5s-3.5-4-4-6.5c-.5 2.5-2 4.9-4 6.5C6 11.1 5 13 5 15a7 7 0 0 0 7 7Z'),
  activity: path('M22 12h-4l-3 9L9 3l-3 9H2'),
  users: '<circle cx="9" cy="7" r="4"/>' + path('M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2', 'M22 21v-2a4 4 0 0 0-3-3.9', 'M16 3.1a4 4 0 0 1 0 7.8'),
  note: path('M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z', 'M14 2v4a2 2 0 0 0 2 2h4', 'M16 13H8', 'M16 17H8', 'M10 9H8'),
  x: path('M18 6 6 18', 'm6 6 12 12'),
  plus: path('M5 12h14', 'M12 5v14'),
  trash: path('M3 6h18', 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6', 'M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2'),
  check: path('M20 6 9 17l-5-5'),
  laptop: '<rect x="3" y="4" width="18" height="12" rx="2"/>' + path('M2 20h20'),
};
const ic = (name, cls = '') => `<svg class="ic ${cls}" viewBox="0 0 24 24" aria-hidden="true">${P[name] || ''}</svg>`;

function statusPill() {
  if (!S.user) return '';
  let cls = 'ok';
  let txt = 'Online';
  if (!online()) {
    cls = 'bad';
    txt = 'Offline';
  } else if (syncing) {
    cls = 'info';
    txt = 'Syncing…';
  } else if (S.conflict) {
    cls = 'bad';
    txt = 'Conflict';
  }
  const pending = hasUnsynced() ? '<span class="badge warn"><i></i>Unsynced changes</span>' : '';
  return `<span class="badge ${cls}"><i></i>${txt}</span>${pending}`;
}
function renderStatus() {
  const el = $('#status');
  if (el) el.innerHTML = statusPill();
  if (S.view === 'dash' && S.tab === 'sync' && !S.conflict) {
    const t = $('#lastsync');
    if (t) t.textContent = syncInfo().at ? fmt(syncInfo().at) : 'Never';
  }
}

const dis = () => (S.busy ? ' disabled' : '');
const btn = (label, act, cls = '', arg = '') =>
  `<button type="button" class="btn ${cls}" data-act="${act}"${arg !== '' ? ` data-arg="${E(arg)}"` : ''}${dis()}>${label}</button>`;
const submit = (label, cls = 'pri') =>
  `<button class="btn ${cls} full" type="submit"${dis()}>${S.busy ? '<span class="spin"></span>Working…' : label + ic('arrowRight')}</button>`;
const field = ({ label, name, type = 'text', icon, auto = 'off', ph = '', req = true, min = 0, eye = false, extra = '' }) =>
  `<div class="field"><label for="f-${name}">${label}</label><div class="input">${ic(icon)}<input id="f-${name}" name="${name}" type="${type}" placeholder="${E(
    ph,
  )}" autocomplete="${auto}"${req ? ' required' : ''}${min ? ` minlength="${min}"` : ''}${extra}>${
    eye ? `<button type="button" class="eye" data-act="togglePw" aria-label="Show or hide passphrase">${ic('eye')}</button>` : ''
  }</div></div>`;

// --- Sign-in screens: brand panel on the left, form card on the right -------
const brand = (small = false) =>
  `<div class="brand${small ? ' brand--sm' : ''}"><span class="logo">${ic('heartPlus')}</span><span><b>EmergiCard</b><small>Emergency medical ID</small></span></div>`;

function authShell(card, tag = 'Account portal', tagCls = '') {
  const tile = (icon, label) => `<div class="tile">${ic(icon)}<span>${label}</span></div>`;
  return `<div class="auth">
<section class="auth__brand">
  ${brand()}
  <div class="auth__hero">
    <p class="eyebrow">Offline-first emergency care</p>
    <h1>Your medical info.<br><span>Ready when it matters.</span></h1>
    <p class="lead">Encrypted on your device, shared with responders only through a time-limited code, and synced safely when you are online.</p>
    <div class="tiles-head"><span>How it protects you</span><span>5 safeguards</span></div>
    <div class="tiles">
      ${tile('wifiOff', 'Works offline')}${tile('lock', 'AES-256 encrypted')}${tile('clock', 'Time-limited codes')}${tile('list', 'Every access logged')}${tile('refresh', 'Conflict-safe sync')}
      <button type="button" class="tile tile--sos" data-act="go" data-arg="responder">${ic('siren')}<span>Emergency access</span>${ic('arrowRight', 'end')}</button>
    </div>
  </div>
  <p class="auth__foot">${ic('shield')}Essential information only. It does not replace hospital records.</p>
</section>
<section class="auth__main">
  <div class="auth__card"><div class="card-tag ${tagCls}"><i></i>${tag}</div>${card}</div>
  <p class="legal">© 2026 EmergiCard <span>|</span> Kabarak University <span>|</span> Academic project</p>
</section></div>`;
}

const V = {
  login: () =>
    authShell(`<span class="icon-box">${ic('lock')}</span>
<h2>Welcome back</h2><p class="sub">Sign in to your EmergiCard account to continue.</p>${msgBox()}
<form data-form="login" novalidate>
${field({ label: 'Email', name: 'email', type: 'email', icon: 'mail', auto: 'email', ph: 'Enter your email' })}
${field({ label: 'Passphrase', name: 'pw', type: 'password', icon: 'lock', auto: 'current-password', ph: 'Enter your passphrase', eye: true })}
<div class="forgot"><button type="button" class="link" data-act="go" data-arg="forgot">Forgot passphrase?</button></div>
${submit('Sign in')}</form>
<p class="help">New to EmergiCard? <button type="button" class="link" data-act="go" data-arg="register">Create an account</button></p>
<div class="note">${ic('info')}<div><b>Works without internet</b><span>On a device you have used before, sign-in is offline. On a new device, your encrypted profile is restored from the server.</span></div></div>`),

  register: () =>
    authShell(`<span class="icon-box">${ic('user')}</span>
<h2>Create your account</h2><p class="sub">Set up your encrypted emergency profile in a minute.</p>${msgBox()}
<form data-form="register" novalidate>
${field({ label: 'Full name', name: 'name', icon: 'user', auto: 'name', ph: 'Enter your full name' })}
${field({ label: 'Email', name: 'email', type: 'email', icon: 'mail', auto: 'email', ph: 'Enter your email' })}
${field({ label: 'Passphrase', name: 'pw', type: 'password', icon: 'lock', auto: 'new-password', ph: 'At least 8 characters', min: 8, eye: true })}
${field({ label: 'Repeat passphrase', name: 'pw2', type: 'password', icon: 'lock', auto: 'new-password', ph: 'Repeat your passphrase', min: 8 })}
${submit('Create account')}</form>
<p class="help">Already registered? <button type="button" class="link" data-act="go" data-arg="login">Sign in</button></p>
<div class="note">${ic('key')}<div><b>You will get a recovery key</b><span>Your passphrase encrypts your data. If you forget it, the recovery key shown after sign-up is the only way back in.</span></div></div>`),

  forgot: () =>
    authShell(`<span class="icon-box">${ic('key')}</span>
<h2>Reset your passphrase</h2><p class="sub">Use the recovery key you saved when you created your account. Your data stays as it is.</p>${msgBox()}
<form data-form="forgot" novalidate>
${field({ label: 'Email', name: 'email', type: 'email', icon: 'mail', auto: 'email', ph: 'Enter your email' })}
${field({ label: 'Recovery key', name: 'rk', icon: 'key', ph: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX', extra: ' autocapitalize="characters" spellcheck="false" class="mono rk"' })}
${field({ label: 'New passphrase', name: 'pw', type: 'password', icon: 'lock', auto: 'new-password', ph: 'At least 8 characters', min: 8, eye: true })}
${field({ label: 'Repeat new passphrase', name: 'pw2', type: 'password', icon: 'lock', auto: 'new-password', ph: 'Repeat your new passphrase', min: 8 })}
${submit('Reset passphrase')}</form>
<p class="help"><button type="button" class="link" data-act="go" data-arg="login">${ic('arrowLeft')}Back to sign in</button></p>
<div class="note warn">${ic('alert')}<div><b>Lost your recovery key too?</b><span>Then your data cannot be decrypted, by you or by us. That is what keeps it private. You can delete the account and start again.</span></div></div>`),

  reckey: () =>
    authShell(
      `<span class="icon-box">${ic('shield')}</span>
<h2>Save your recovery key</h2><p class="sub">If you forget your passphrase, this key is the only way to unlock your data. Nobody can reset it for you.</p>${msgBox()}
<div class="reckey mono" aria-label="Recovery key">${(S.recoveryKey || '')
        .split('-')
        .map((g) => `<span>${E(g)}</span>`)
        .join('')}</div>
<div class="btn-row three">${btn(ic('note') + 'Copy', 'copyRec', 'soft')}${btn(ic('arrowRight') + 'Download', 'downloadRec', 'soft')}${btn(ic('idCard') + 'Print', 'printRec', 'soft')}</div>
<form data-form="reckeyDone" novalidate><label class="check"><input type="checkbox" name="ok"><span>I have saved my recovery key somewhere safe</span></label>
${submit('Continue to my dashboard')}</form>
<div class="note warn">${ic('alert')}<div><b>Keep it private and offline</b><span>Anyone with this key and your email can reset your passphrase. Store it away from your phone, for example printed at home.</span></div></div>`,
      'Recovery key',
    ),

  responder: () => {
    const r = S.res;
    if (r && r.d) return emergencySheet(r.d);
    return authShell(
      `<span class="icon-box sos">${ic('siren')}</span>
<h2>Emergency access</h2><p class="sub">For paramedics, clinicians and bystanders helping the patient. Works without internet.</p>
${r && r.err ? `<div class="alert bad" role="alert">${ic('alert')}<span>${E(r.err)}</span></div>` : ''}
<form data-form="responder" novalidate>
${field({ label: 'Emergency code', name: 'code', icon: 'key', ph: 'XXXX-XXXX', extra: ' autocapitalize="characters" spellcheck="false" class="mono"' })}
${field({ label: 'Your name', name: 'who', icon: 'user', auto: 'name', ph: 'Enter your name', req: false })}
<div class="field"><label for="f-role">Your role</label><div class="input">${ic('shield')}<select id="f-role" name="role"><option>Paramedic</option><option>Doctor or nurse</option><option>Police or fire</option><option>Bystander</option></select></div></div>
${submit('View emergency information', 'sos')}</form>
<p class="help"><button type="button" class="link" data-act="go" data-arg="${S.user ? 'dash' : 'login'}">${ic('arrowLeft')}${S.user ? 'Back to my dashboard' : 'Back to sign in'}</button></p>
<div class="note">${ic('info')}<div><b>This access is recorded</b><span>Your name, role and the time are logged and shown to the patient. Five wrong codes lock this screen for one minute.</span></div></div>`,
      'Responder access',
      'sos',
    );
  },

  dash: () => {
    const nav = [
      ['profile', 'Emergency profile', 'idCard'],
      ['access', 'Emergency code', 'key'],
      ['log', 'Access log', 'list'],
      ['sync', 'Sync & backup', 'refresh'],
    ];
    const head = {
      profile: ['Emergency profile', 'What responders see when you cannot speak for yourself.'],
      access: ['Emergency code', 'Give responders time-limited access to your essential information.'],
      log: ['Access log', 'Every attempt to open your information, granted or denied.'],
      sync: ['Sync & backup', 'Keep this device and your encrypted server backup in step.'],
    }[S.tab];
    const p = S.profile;
    return `<div class="shell">
<aside class="side">
  ${brand(true)}
  <p class="side__label">Menu</p>
  <nav class="side__nav">${nav
    .map(
      ([k, l, i]) =>
        `<button type="button" class="nav${S.tab === k ? ' on' : ''}" data-act="tab" data-arg="${k}"${S.tab === k ? ' aria-current="page"' : ''}>${ic(i)}<span>${l}</span></button>`,
    )
    .join('')}</nav>
  <button type="button" class="nav nav--sos" data-act="go" data-arg="responder">${ic('siren')}<span>Responder screen</span></button>
  <div class="side__me"><span class="avatar">${E(initials(p.name))}</span><span class="me"><b>${E(p.name || 'Account holder')}</b><small>${E(S.user)}</small></span>
  <button type="button" class="icon-btn" data-act="logout" aria-label="Log out" title="Log out">${ic('logout')}</button></div>
</aside>
<main class="main">
  <header class="topbar"><div><p class="eyebrow dark">Account holder</p><h1>${head[0]}</h1><p class="sub">${head[1]}</p></div>
  <div id="status" class="status">${statusPill()}</div></header>
  ${msgBox()}
  ${T[S.tab]()}
</main></div>`;
  },
};
V.home = V.login;

function emergencySheet(d) {
  const items = (a, cls = '') => (a.length ? a.map((x) => `<span class="chip ${cls}">${E(x)}</span>`).join('') : '<span class="muted">None recorded</span>');
  return `<div class="sheet">
<header class="sheet__bar">${brand(true)}<span class="card-tag sos on-dark"><i></i>Emergency information</span>
<button type="button" class="btn ghost-dark" data-act="closeResult">${ic('x')}Close</button></header>
<div class="sheet__body">
  <div class="sheet__head"><span class="avatar lg">${E(initials(d.name))}</span><div><p class="eyebrow dark">Patient</p><h1>${E(d.name || 'Name not recorded')}</h1>
  <p class="sub">Information entered by the patient and not verified.${d.updated ? ' Last updated ' + E(fmt(d.updated)) + '.' : ''}</p></div></div>
  <section class="danger-card">${ic('alert')}<div><p class="eyebrow">Allergies</p><div class="chips">${items(d.allergies, 'chip--red')}</div></div></section>
  <div class="grid-3">
    <section class="card stat"><div class="card__title">${ic('droplet')}Blood group</div><p class="big">${E(d.blood || '—')}</p>${d.blood ? '' : '<p class="muted">Not recorded</p>'}</section>
    <section class="card"><div class="card__title">${ic('activity')}Medical conditions</div><div class="chips">${items(d.conditions)}</div></section>
    <section class="card"><div class="card__title">${ic('pill')}Medications</div><div class="chips">${items(d.meds)}</div></section>
  </div>
  <section class="card"><div class="card__title">${ic('users')}Emergency contacts</div>${
    d.contacts.length
      ? `<div class="contacts">${d.contacts
          .map(
            (c) =>
              `<div class="contact"><span class="avatar">${E(initials(c.name))}</span><span class="me"><b>${E(c.name)}</b><small>${E(c.rel || 'Contact')}</small></span><a class="btn pri" href="tel:${E(
                c.phone,
              )}">${ic('phone')}${E(c.phone)}</a></div>`,
          )
          .join('')}</div>`
      : '<p class="muted">None recorded</p>'
  }</section>
  ${d.notes ? `<section class="card"><div class="card__title">${ic('note')}Notes for responders</div><p>${E(d.notes)}</p></section>` : ''}
</div></div>`;
}

const T = {
  profile: () => {
    const p = S.profile;
    const e = p.emg && p.emg.exp > Date.now();
    const stat = (icon, label, value, cls = '') =>
      `<div class="card stat ${cls}"><span class="stat__icon">${ic(icon)}</span><div><p class="stat__label">${label}</p><p class="stat__value">${value}</p></div></div>`;
    const list = (k, icon, ph, chipCls = '') =>
      `<section class="card"><div class="card__title">${ic(icon)}${LISTS[k]}<span class="count">${p[k].length}</span></div>
<div class="chips">${
        p[k].length
          ? p[k]
              .map(
                (x, i) =>
                  `<span class="chip ${chipCls}">${E(x)}<button type="button" class="x" aria-label="Remove ${E(x)}" data-act="del" data-arg="${k}:${i}">${ic('x')}</button></span>`,
              )
              .join('')
          : '<span class="muted">None added yet</span>'
      }</div>
<form class="add" data-form="add" data-arg="${k}"><input name="v" placeholder="${ph}" aria-label="Add to ${LISTS[k].toLowerCase()}"><button type="submit" class="btn soft">${ic('plus')}Add</button></form></section>`;
    return `<div class="stats">
${stat('alert', 'Allergies', p.allergies.length, 'red')}${stat('pill', 'Medications', p.meds.length)}${stat('users', 'Contacts', p.contacts.length)}${stat(
      'key',
      'Emergency code',
      e ? 'Active' : 'None',
      e ? 'green' : '',
    )}</div>
<div class="grid-2">
<section class="card"><div class="card__title">${ic('idCard')}Personal details</div>
<div class="field"><label for="f_name">Full name</label><input id="f_name" class="plain" value="${E(p.name)}" data-field="name"></div>
<div class="field"><label for="f_blood">Blood group (optional)</label><select id="f_blood" class="plain" data-field="blood">${BLOOD.map(
      (b) => `<option ${p.blood === b ? 'selected' : ''} value="${b}">${b || 'Not set'}</option>`,
    ).join('')}</select></div>
<div class="field"><label for="f_notes">Notes for responders</label><textarea id="f_notes" class="plain" rows="3" data-field="notes" placeholder="e.g. Carries an inhaler in the left pocket">${E(
      p.notes,
    )}</textarea></div></section>
<section class="card"><div class="card__title">${ic('users')}Emergency contacts<span class="count">${p.contacts.length}</span></div>
${
  p.contacts.length
    ? `<div class="contacts">${p.contacts
        .map(
          (c, i) =>
            `<div class="contact"><span class="avatar">${E(initials(c.name))}</span><span class="me"><b>${E(c.name)}</b><small>${E(c.rel || 'Contact')} · ${E(
              c.phone,
            )}</small></span><button type="button" class="icon-btn" aria-label="Remove ${E(c.name)}" data-act="del" data-arg="contacts:${i}">${ic('trash')}</button></div>`,
        )
        .join('')}</div>`
    : '<p class="muted">No contacts yet. Add someone responders can call.</p>'
}
<form data-form="contact" class="contact-form"><input name="name" placeholder="Name" aria-label="Contact name" required><input name="phone" placeholder="Phone" inputmode="tel" aria-label="Contact phone" required><input name="rel" placeholder="Relationship" aria-label="Relationship"><button type="submit" class="btn soft">${ic(
      'plus',
    )}Add contact</button></form></section>
</div>
<div class="grid-3">${list('allergies', 'alert', 'e.g. Penicillin', 'chip--red')}${list('meds', 'pill', 'e.g. Insulin')}${list('conditions', 'activity', 'e.g. Asthma')}</div>
<p class="foot-note">${ic('lock')}Changes are encrypted and saved on this device immediately.</p>`;
  },

  access: () => {
    const e = S.profile.emg;
    const on = e && e.exp > Date.now();
    const step = (n, t, s) => `<li><span class="step">${n}</span><div><b>${t}</b><p class="muted">${s}</p></div></li>`;
    return `<div class="grid-2">
<section class="card"><div class="card__title">${ic('key')}Current code${on ? '<span class="badge ok"><i></i>Active</span>' : '<span class="badge"><i></i>None</span>'}</div>
${
  on
    ? `<div class="code">${e.code.slice(0, 4)}<span>-</span>${e.code.slice(4)}</div><p class="muted center">${ic('clock')}Expires ${E(fmt(e.exp))}</p>${btn(ic('x') + 'Revoke code', 'revoke', 'danger full')}`
    : `<div class="empty">${ic('key')}<p>No active code</p><span class="muted">Create one below and share it with someone you trust or keep it with your phone.</span></div>`
}
<div class="divider"></div>
<div class="field"><label for="dur">${on ? 'Replace with a new code' : 'Create a code'}</label><select id="dur" class="plain"><option value="1">Valid for 1 hour</option><option value="24">Valid for 24 hours</option><option value="168">Valid for 7 days</option></select></div>
${btn('Generate code' + ic('arrowRight'), 'genEmg', 'pri full')}</section>
<section class="card"><div class="card__title">${ic('info')}How emergency access works</div>
<ol class="steps">${step(1, 'Generate a code', 'Choose how long it stays valid. Only one code is active at a time.')}${step(
      2,
      'A responder enters it on this device',
      'On the Responder screen, with their name and role. No internet needed.',
    )}${step(3, 'Only essentials are shown', 'Allergies, blood group, conditions, medications, contacts and notes.')}${step(
      4,
      'Every attempt is logged',
      'See who opened your information in the Access log. Revoke the code at any time.',
    )}</ol>
${btn(ic('siren') + 'Open responder screen', 'go', 'sos-soft full', 'responder')}</section></div>`;
  },

  log: () => {
    const a = ls.get(K.log(S.user), []).slice().reverse();
    const n = (r) => a.filter((x) => x.res === r).length;
    const badge = (r) => `<span class="badge ${r === 'granted' ? 'ok' : r === 'denied' ? 'bad' : 'warn'}"><i></i>${E(r)}</span>`;
    return `<div class="stats three">
<div class="card stat"><span class="stat__icon">${ic('list')}</span><div><p class="stat__label">Total attempts</p><p class="stat__value">${a.length}</p></div></div>
<div class="card stat green"><span class="stat__icon">${ic('check')}</span><div><p class="stat__label">Granted</p><p class="stat__value">${n('granted')}</p></div></div>
<div class="card stat red"><span class="stat__icon">${ic('x')}</span><div><p class="stat__label">Denied or expired</p><p class="stat__value">${a.length - n('granted')}</p></div></div></div>
<section class="card"><div class="card__title">${ic('list')}Who accessed your information</div>${
      a.length
        ? `<div class="table-wrap"><table><thead><tr><th>Responder</th><th>Role</th><th>Result</th><th>Time</th></tr></thead><tbody>${a
            .map(
              (x) =>
                `<tr><td><span class="who"><span class="avatar sm">${E(initials(x.who))}</span>${E(x.who)}</span></td><td>${E(x.role)}</td><td>${badge(x.res)}</td><td class="muted">${E(
                  fmt(x.t),
                )}</td></tr>`,
            )
            .join('')}</tbody></table></div>`
        : `<div class="empty">${ic('list')}<p>No access attempts yet</p><span class="muted">When someone uses your code, it appears here.</span></div>`
    }</section>`;
  },

  sync: () => {
    const c = S.conflict;
    const i = syncInfo();
    const side = (title, icon, p) => `<div class="version"><div class="card__title">${ic(icon)}${title}</div><dl>
<dt>Allergies</dt><dd>${E(p.allergies.join(', ') || 'None')}</dd><dt>Medications</dt><dd>${E(p.meds.join(', ') || 'None')}</dd>
<dt>Conditions</dt><dd>${E(p.conditions.join(', ') || 'None')}</dd><dt>Contacts</dt><dd>${E(p.contacts.map((x) => x.name).join(', ') || 'None')}</dd>
<dt>Blood group</dt><dd>${E(p.blood || 'Not set')}</dd><dt>Notes</dt><dd>${E(p.notes || 'None')}</dd></dl></div>`;
    return `${
      c
        ? `<section class="card conflict"><div class="card__title">${ic('alert')}Conflict: choose a version</div>
<p class="muted">Your profile was changed on two devices while they were apart. Both versions were kept. Nothing has been overwritten.</p>
<div class="grid-2">${side('This device', 'laptop', c.l)}${side('Other device', 'refresh', c.r)}</div>
<div class="btn-row">${btn('Keep both (merge)', 'resolve', 'pri', 'b')}${btn('Keep this device', 'resolve', 'soft', 'l')}${btn('Keep other device', 'resolve', 'soft', 'r')}</div></section>`
        : ''
    }
<div class="grid-2">
<section class="card"><div class="card__title">${ic('refresh')}Synchronization</div>
<dl class="kv"><dt>Last sync</dt><dd id="lastsync">${i.at ? E(fmt(i.at)) : 'Never'}</dd><dt>This device</dt><dd class="mono">${E(dev)}</dd>
<dt>Connection</dt><dd>${S.netOnline ? (S.forcedOffline ? 'Offline mode (by you)' : 'Online') : 'No network'}</dd></dl>
<div class="btn-row">${btn(ic('refresh') + 'Sync now', 'sync', 'pri')}${btn(ic('wifiOff') + (S.forcedOffline ? 'Go online' : 'Go offline'), 'toggleOffline', 'soft')}</div></section>
<section class="card"><div class="card__title">${ic('shield')}How your backup is protected</div>
<ul class="ticks"><li>${ic('check')}The server stores only an encrypted copy. It cannot read it.</li><li>${ic('check')}Version vectors detect edits made on two devices.</li><li>${ic(
      'check',
    )}Conflicts are never overwritten silently. You choose.</li></ul></section></div>
<div class="grid-2">
<section class="card"><div class="card__title">${ic('key')}Recovery key</div>
<p class="muted">Lets you reset a forgotten passphrase without losing data. Create a new one if you lost it or someone else may have seen it. The old key then stops working.</p>
<div class="btn-row">${btn(ic('refresh') + 'Create a new recovery key', 'newRecKey', 'soft')}</div></section>
<details class="card"><summary>${ic('laptop')}Demo tools</summary>
<p class="muted">Try a conflict: go offline, edit your profile, press “Simulate edit on another device”, then go online. You can also sign in from a second browser profile to use a real second device.</p>
${btn('Simulate edit on another device', 'simOther', 'soft full')}</details></div>
<div class="grid-2">
<details class="card danger-zone"><summary>${ic('trash')}Delete account</summary>
<p class="muted">Erases your profile, emergency code and access log from this device, and your encrypted backup from the server. This cannot be undone.</p>
${btn('Delete my account', 'deleteAccount', 'danger full')}</details></div>`;
  },
};

function render() {
  $('#app').innerHTML = (V[S.view] || V.home)();
}

// ---------------------------------------------------------------------------
// Events
// ---------------------------------------------------------------------------
async function busy(fn) {
  S.busy = true;
  render();
  try {
    await fn();
  } catch (e) {
    S.msg = e instanceof UserError || e instanceof ApiError ? e.message : e instanceof NetError ? e.message : 'Something went wrong: ' + e.message;
    if (!(e instanceof UserError)) console.error(e);
  } finally {
    S.busy = false;
    render();
  }
}

const actions = {
  go(v) {
    S.view = v;
    S.msg = '';
    S.res = null;
    render();
    scrollTo(0, 0);
  },
  tab(t) {
    S.tab = t;
    S.msg = '';
    render();
  },
  async del(arg) {
    const [k, i] = arg.split(':');
    S.profile[k].splice(Number(i), 1);
    await save();
    render();
  },
  async genEmg() {
    const hours = Number($('#dur').value);
    S.profile.emg = { code: C.generateCode(), exp: Date.now() + hours * 3600000 };
    await save();
    render();
  },
  async revoke() {
    delete S.profile.emg;
    await save();
    flash('Code revoked. It no longer opens your information.');
    render();
  },
  toggleOffline() {
    S.forcedOffline = !S.forcedOffline;
    ls.set('ec:offline', S.forcedOffline);
    if (online()) sync();
    else flash('You are offline. Everything on this device still works.');
    render();
  },
  sync: () => sync(),
  resolve: (c) => resolve(c),
  simOther: () => simulateOtherDevice(),
  logout,
  deleteAccount: () => busy(deleteAccount),
  closeResult() {
    S.res = null;
    actions.go(S.user ? 'dash' : 'home');
  },
  newRecKey: () => busy(newRecoveryKey),
  async copyRec() {
    try {
      await navigator.clipboard.writeText(S.recoveryKey);
      flash('Recovery key copied. Paste it somewhere safe, then clear your clipboard.');
    } catch {
      flash('Copying is blocked here. Select the key and copy it by hand, or use Download.');
    }
  },
  downloadRec() {
    const text = `EmergiCard recovery key

Account: ${S.user}
Recovery key: ${S.recoveryKey}
Created: ${new Date().toLocaleString()}

Use it on the sign-in screen under "Forgot passphrase?".
Keep it private: anyone with this key and your email can reset your passphrase.
`;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: 'text/plain' }));
    a.download = 'emergicard-recovery-key.txt';
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  },
  printRec: () => print(),
  togglePw(_arg, el) {
    const input = el.parentElement.querySelector('input');
    input.type = input.type === 'password' ? 'text' : 'password';
    el.classList.toggle('on', input.type === 'text');
  },
};

const forms = {
  register: (f) => busy(() => register(f)),
  login: (f) => busy(() => login(f)),
  responder: (f) => busy(() => responderLookup(f)),
  forgot: (f) => busy(() => resetPassphrase(f)),
  reckeyDone(f) {
    if (!f.ok.checked) return flash('Tick the box once you have saved the key.');
    S.recoveryKey = null;
    S.view = 'dash';
    S.msg = '';
    render();
  },
  async add(f) {
    const v = f.v.value.trim();
    if (!v) return;
    S.profile[f.dataset.arg].push(v);
    await save();
    render();
    $(`form[data-arg="${f.dataset.arg}"] input`)?.focus();
  },
  async contact(f) {
    const c = { name: f.name.value.trim(), phone: f.phone.value.trim(), rel: f.rel.value.trim() };
    if (!c.name || !c.phone) return;
    S.profile.contacts.push(c);
    await save();
    render();
  },
};

document.addEventListener('click', (ev) => {
  const el = ev.target.closest('[data-act]');
  if (!el || el.disabled) return;
  Promise.resolve(actions[el.dataset.act]?.(el.dataset.arg, el)).catch((e) => {
    console.error(e);
    flash(e.message);
  });
});
document.addEventListener('submit', (ev) => {
  const f = ev.target.closest('form[data-form]');
  if (!f) return;
  ev.preventDefault();
  Promise.resolve(forms[f.dataset.form]?.(f)).catch((e) => {
    console.error(e);
    flash(e.message);
  });
});
document.addEventListener('change', (ev) => {
  const el = ev.target.closest('[data-field]');
  if (!el || !S.profile) return;
  S.profile[el.dataset.field] = el.dataset.field === 'name' ? el.value.trim() : el.value;
  save().catch((e) => flash(e.message));
});

addEventListener('online', () => {
  S.netOnline = true;
  if (S.user) sync({ quiet: true });
  renderStatus();
});
addEventListener('offline', () => {
  S.netOnline = false;
  renderStatus();
});
// Sync when the app comes back to the foreground.
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && S.user) sync({ quiet: true });
});

if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').catch((e) => console.warn('Service worker not registered:', e));
}

render();
