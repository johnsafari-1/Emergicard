import pg from 'pg';

const SCHEMA = `
CREATE TABLE IF NOT EXISTS accounts (
  id          BIGSERIAL PRIMARY KEY,
  email       TEXT NOT NULL UNIQUE,
  kdf_salt    TEXT NOT NULL,
  kdf_iter    INTEGER NOT NULL,
  auth_hash   TEXT NOT NULL,
  auth_salt   TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash  TEXT PRIMARY KEY,
  account_id  BIGINT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  expires_at  TIMESTAMPTZ NOT NULL
);
-- Data key wrapped under the passphrase and under the recovery key (both
-- ciphertext), plus an scrypt hash of the recovery auth key.
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS pass_wrap JSONB;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS rec_wrap  JSONB;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS rec_hash  TEXT;
ALTER TABLE accounts ADD COLUMN IF NOT EXISTS rec_salt  TEXT;
CREATE INDEX IF NOT EXISTS sessions_expires_idx ON sessions (expires_at);
-- Encrypted profile copy. The server cannot read box; vv is plaintext so the
-- server can refuse stale writes.
CREATE TABLE IF NOT EXISTS backups (
  account_id  BIGINT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
  vv          JSONB NOT NULL,
  box         JSONB NOT NULL,
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
`;

/**
 * @param {string} connectionString
 * @param {{ max?: number, retries?: number }} [opts] Serverless hosts (Vercel) use a
 *   small pool and few retries; a long-running server can wait for the database.
 */
export async function createPgStore(connectionString, { max = 10, retries = 30 } = {}) {
  const pool = new pg.Pool({ connectionString, max });

  for (let i = 1; ; i++) {
    try {
      await pool.query(SCHEMA);
      break;
    } catch (e) {
      if (i >= retries) throw e;
      console.log(`Waiting for database (${e.code || e.message})...`);
      await new Promise((r) => setTimeout(r, 1000));
    }
  }

  const acct = (r) =>
    r && {
      id: r.id,
      email: r.email,
      kdfSalt: r.kdf_salt,
      kdfIter: r.kdf_iter,
      authHash: r.auth_hash,
      authSalt: r.auth_salt,
      passWrap: r.pass_wrap,
      recWrap: r.rec_wrap,
      recHash: r.rec_hash,
      recSalt: r.rec_salt,
    };

  setInterval(() => pool.query('DELETE FROM sessions WHERE expires_at < now()').catch(() => {}), 60 * 60 * 1000).unref();

  return {
    async ping() {
      await pool.query('SELECT 1');
    },
    async getAccount(email) {
      const { rows } = await pool.query('SELECT * FROM accounts WHERE email = $1', [email]);
      return acct(rows[0]);
    },
    async createAccount(a) {
      const { rows } = await pool.query(
        `INSERT INTO accounts (email, kdf_salt, kdf_iter, auth_hash, auth_salt, pass_wrap, rec_wrap, rec_hash, rec_salt)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (email) DO NOTHING RETURNING id`,
        [a.email, a.kdfSalt, a.kdfIter, a.authHash, a.authSalt, JSON.stringify(a.passWrap), JSON.stringify(a.recWrap), a.recHash, a.recSalt],
      );
      return rows[0]?.id ?? null;
    },
    async updateCredentials(id, c) {
      await pool.query(
        'UPDATE accounts SET kdf_salt = $2, kdf_iter = $3, auth_hash = $4, auth_salt = $5, pass_wrap = $6 WHERE id = $1',
        [id, c.kdfSalt, c.kdfIter, c.authHash, c.authSalt, JSON.stringify(c.passWrap)],
      );
    },
    async updateRecovery(id, r) {
      await pool.query('UPDATE accounts SET rec_wrap = $2, rec_hash = $3, rec_salt = $4 WHERE id = $1', [id, JSON.stringify(r.recWrap), r.recHash, r.recSalt]);
    },
    async deleteSessionsFor(id) {
      await pool.query('DELETE FROM sessions WHERE account_id = $1', [id]);
    },
    async deleteAccount(id) {
      await pool.query('DELETE FROM accounts WHERE id = $1', [id]);
    },
    async createSession(tokenHash, accountId, expiresAt) {
      // Serverless functions do not keep timers running, so also clean up on sign-in.
      if (Math.random() < 0.05) pool.query('DELETE FROM sessions WHERE expires_at < now()').catch(() => {});
      await pool.query('INSERT INTO sessions (token_hash, account_id, expires_at) VALUES ($1, $2, $3)', [tokenHash, accountId, expiresAt]);
    },
    async getSession(tokenHash) {
      const { rows } = await pool.query('SELECT account_id, expires_at FROM sessions WHERE token_hash = $1', [tokenHash]);
      return rows[0] && { accountId: rows[0].account_id, expiresAt: rows[0].expires_at };
    },
    async deleteSession(tokenHash) {
      await pool.query('DELETE FROM sessions WHERE token_hash = $1', [tokenHash]);
    },
    async getBackup(accountId) {
      const { rows } = await pool.query('SELECT vv, box, updated_at FROM backups WHERE account_id = $1', [accountId]);
      return rows[0] && { vv: rows[0].vv, box: rows[0].box, updatedAt: rows[0].updated_at };
    },
    /** Compare-and-set inside a transaction so two devices cannot race. */
    async putBackup(accountId, { vv, box }, accept) {
      const c = await pool.connect();
      try {
        await c.query('BEGIN');
        const { rows } = await c.query('SELECT vv FROM backups WHERE account_id = $1 FOR UPDATE', [accountId]);
        if (rows[0] && !accept({ vv: rows[0].vv })) {
          await c.query('ROLLBACK');
          return { ok: false, current: { vv: rows[0].vv } };
        }
        const r = await c.query(
          `INSERT INTO backups (account_id, vv, box, updated_at) VALUES ($1, $2, $3, now())
           ON CONFLICT (account_id) DO UPDATE SET vv = EXCLUDED.vv, box = EXCLUDED.box, updated_at = now()
           RETURNING updated_at`,
          [accountId, JSON.stringify(vv), JSON.stringify(box)],
        );
        await c.query('COMMIT');
        return { ok: true, updatedAt: r.rows[0].updated_at };
      } catch (e) {
        await c.query('ROLLBACK').catch(() => {});
        throw e;
      } finally {
        c.release();
      }
    },
    async close() {
      await pool.end();
    },
  };
}
