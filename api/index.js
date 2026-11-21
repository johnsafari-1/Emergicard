// Vercel serverless entry point for the EmergiCard sync API.
// vercel.json rewrites every /api/* request here; Express routes on the original path.
import { createApp } from '../server/src/app.js';
import { createPgStore } from '../server/src/store-pg.js';

let appPromise = null;

function getApp() {
  if (!appPromise) {
    const url = process.env.DATABASE_URL || process.env.POSTGRES_URL;
    if (!url) throw new Error('DATABASE_URL (or POSTGRES_URL) is not set');
    appPromise = createPgStore(url, { max: 3, retries: 3 })
      .then((store) => createApp({ store, secret: process.env.SERVER_SECRET }))
      .catch((e) => {
        appPromise = null; // try again on the next request
        throw e;
      });
  }
  return appPromise;
}

export default async function handler(req, res) {
  try {
    const app = await getApp();
    return app(req, res);
  } catch (e) {
    console.error('API start-up failed:', e);
    res.statusCode = 503;
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ error: 'Server is starting or misconfigured' }));
  }
}
