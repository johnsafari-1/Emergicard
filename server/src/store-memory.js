// In-memory store with the same interface as store-pg.js. Used by the tests.
export function createMemoryStore() {
  const accounts = new Map(); // email -> account
  const sessions = new Map();
  const backups = new Map();
  let nextId = 1;

  return {
    async ping() {},
    async getAccount(email) {
      return accounts.get(email) || null;
    },
    async createAccount(a) {
      if (accounts.has(a.email)) return null;
      const id = nextId++;
      accounts.set(a.email, { ...a, id });
      return id;
    },
    async updateCredentials(id, c) {
      for (const a of accounts.values()) if (a.id === id) Object.assign(a, c);
    },
    async updateRecovery(id, r) {
      for (const a of accounts.values()) if (a.id === id) Object.assign(a, r);
    },
    async deleteSessionsFor(id) {
      for (const [t, s] of sessions) if (s.accountId === id) sessions.delete(t);
    },
    async deleteAccount(id) {
      for (const [e, a] of accounts) if (a.id === id) accounts.delete(e);
      for (const [t, s] of sessions) if (s.accountId === id) sessions.delete(t);
      backups.delete(id);
    },
    async createSession(tokenHash, accountId, expiresAt) {
      sessions.set(tokenHash, { accountId, expiresAt });
    },
    async getSession(tokenHash) {
      return sessions.get(tokenHash) || null;
    },
    async deleteSession(tokenHash) {
      sessions.delete(tokenHash);
    },
    async getBackup(accountId) {
      return backups.get(accountId) || null;
    },
    async putBackup(accountId, { vv, box }, accept) {
      const cur = backups.get(accountId);
      if (cur && !accept(cur)) return { ok: false, current: { vv: cur.vv } };
      const updatedAt = new Date();
      backups.set(accountId, { vv, box, updatedAt });
      return { ok: true, updatedAt };
    },
    async close() {},
  };
}
