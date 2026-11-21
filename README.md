# EmergiCard

An offline-first emergency medical information system (Kabarak University team project).
Essential medical information is kept **encrypted on the user's own device**, released to responders only
through a **time-limited, logged emergency code**, and **synchronized safely** with a server that stores
only encrypted copies.

## Run it locally

Requirements: Docker with Docker Compose (on Windows, Docker inside WSL Ubuntu works).

```bash
cd Emergicard
docker compose up -d --build
```

Open <http://localhost:8080>. Stop with `docker compose down` (add `-v` to also erase the database).

Optional: copy `.env.example` to `.env` to change the database password, server secret or port.

**WSL note:** Windows stops the Ubuntu VM when no Ubuntu window or command is running, and Docker and
EmergiCard stop with it. Keep an Ubuntu terminal open while you use the app. The containers start again by
themselves (`restart: unless-stopped`) the next time Ubuntu runs.

## Deploy on Vercel

The static app in `web/public` is served by Vercel's CDN, and the sync API runs as one serverless
function (`api/index.js`, which wraps the same Express app). `vercel.json` sets the rewrites and the
security headers that nginx sets locally.

1. Add a Postgres database to the Vercel project (Storage → Marketplace → **Neon**). It sets
   `DATABASE_URL` for you. Tables are created automatically on the first request.
2. Add an environment variable `SERVER_SECRET`: any long random string.
3. Deploy: `vercel --prod` (or connect the GitHub repository in the Vercel dashboard).

Vercel serves over HTTPS, so Web Crypto and the service worker also work on phones.
Note: the login and recovery rate limits are kept in memory per function instance, so on Vercel they are
looser than on a single server.

### Tests

```bash
# Server API (register, login, push/pull, stale and concurrent writes, deletion, rate limit)
docker run --rm -v "$PWD/server":/app -w /app node:22-alpine sh -c "npm ci && npm test"
# Client crypto and version vectors
docker run --rm -v "$PWD/web":/app -w /app node:22-alpine node --test
```

## Architecture

| Layer | What it does | Where |
|---|---|---|
| Interface | Registration/login, profile, emergency access, access log, sync screens | `web/public/js/app.js` |
| Storage | Encrypted profile, encrypted emergency summary, access log, on the device (localStorage) | `web/public/js/storage.js` |
| Crypto | AES-256-GCM, PBKDF2-SHA256, HKDF via the Web Crypto API | `web/public/js/crypto.js` |
| Sync | Version-vector comparison, push/pull, conflict detection and resolution | `web/public/js/app.js`, `web/public/js/vv.js` |
| Offline shell | Service worker caches the app so it opens with no network | `web/public/sw.js` |
| Sync server | Node.js + Express API, PostgreSQL; stores only ciphertext | `server/` |
| Web server | nginx serves the app and proxies `/api` | `web/nginx.conf` |

```
browser (PWA) ──HTTP──> nginx :8080 ──/api──> api (Node) ──> postgres
   └─ localStorage: encrypted profile, emergency summary, access log
```

### Security design

- **Data key.** A random AES-256-GCM key encrypts the profile. It is never stored as is, only *wrapped*
  (encrypted) twice: under the passphrase and under the recovery key.
- **Passphrase → keys.** PBKDF2-SHA256 (600,000 iterations, random salt) gives a master secret. HKDF splits
  it into a **wrapping key** (never leaves the device) and a separate **auth key**, which is sent to the server.
  The server stores only an scrypt hash of the auth key, so it can authenticate the user but cannot decrypt anything.
- **Forgotten passphrase.** At sign-up the user gets a **recovery key** (32 characters, 160 bits) to copy,
  download or print. *Forgot passphrase?* on the sign-in screen takes the email, the recovery key and a new
  passphrase: the recovery key unwraps the data key, which is wrapped again under the new passphrase. No data is
  lost and the server never sees the key. All other sessions are signed out. A new recovery key can be created
  from *Sync & backup*. If both the passphrase and the recovery key are lost, the data cannot be decrypted by
  anyone. That is the price of the server never being able to read it.
- **Emergency code.** An 8-character random code (40 bits). A key derived from it (PBKDF2, 200,000 iterations)
  encrypts only the essential summary. The code expires at a time the user chooses (1 hour, 24 hours, 7 days),
  can be revoked, and never leaves the device. Five wrong codes lock the responder screen for one minute;
  the lock survives a page reload.
- **Access log.** Every attempt (granted, denied, expired) is recorded with responder name, role and time.
- **Server.** Holds email, key-derivation salt, auth-key hash, the version vector and the encrypted profile.
  Unknown emails get a stable fake salt so the server does not reveal who has an account. Login is
  rate-limited. `DELETE /api/account` erases the account (right to erasure, Data Protection Act, 2019).
- **Headers.** Strict Content-Security-Policy (no inline scripts or styles), `nosniff`, no referrer.

### Synchronization

Each copy of the profile carries a version vector (`{deviceId: updates}`). On sync the client compares its
vector with the server's:

- **ahead** → push; **behind** → pull; **equal** → nothing to do;
- **conflict** (each has edits the other hasn't seen) → both versions are kept and the user chooses
  *this device*, *other device* or *merge both*.

The server enforces this too: a `PUT /api/backup` is accepted only if its vector has seen every update
in the stored copy (compare-and-set in a transaction), so a stale device can never overwrite newer data.

### API

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/auth/params` | Salt and iteration count for an email |
| POST | `/api/auth/register` | Create account (email, salt, iterations, auth key) |
| POST | `/api/auth/login` | Get a session token and the wrapped data keys |
| POST | `/api/auth/recover/start` | Prove the recovery key; get the data key wrapped under it |
| POST | `/api/auth/recover/finish` | Set a new passphrase with the recovery key |
| PUT | `/api/account/recovery` | Replace the recovery key |
| POST | `/api/auth/logout` | End session |
| GET | `/api/backup` | Encrypted profile and version vector |
| PUT | `/api/backup` | Store a newer encrypted profile (409 if stale or concurrent) |
| DELETE | `/api/account` | Delete account and backup |
| GET | `/api/health` | Health check |

## Test cases from the report

| ID | How to run it |
|---|---|
| TC1, TC2 | Log in, Sync tab → **Go offline** (or DevTools → Network → Offline), edit the profile, reload, open the responder screen |
| TC3, TC4, TC5 | Responder screen with a wrong / expired / revoked code |
| TC6 | Enter five wrong codes |
| TC7 | DevTools → Application → Local Storage: only ciphertext; `docker compose exec db psql -U emergicard -c "select * from backups"` |
| TC8, TC9 | Edit and sync; log in on a second browser profile to pull |
| TC10 | Sync tab → Go offline, edit, *Demo tools → Simulate edit on another device*, Go online |
| TC11 | Give a first-time user the code and time them |

## Limitations

- The emergency code is entered on the patient's own device; the server never sees it (by design).
- A forgotten passphrase cannot be recovered: the data is encrypted with it.
- Browsers only allow Web Crypto and service workers on secure origins. `localhost` counts as secure; to test
  from a phone on your network you need HTTPS (for example a reverse proxy with a local certificate).
- Data is entered by the user and is not verified. EmergiCard does not replace hospital records.
