import { createApp } from './app.js';
import { createPgStore } from './store-pg.js';

const { DATABASE_URL, SERVER_SECRET, PORT = '3000' } = process.env;
if (!DATABASE_URL) throw new Error('DATABASE_URL is required');

const store = await createPgStore(DATABASE_URL);
const app = createApp({ store, secret: SERVER_SECRET });
const server = app.listen(Number(PORT), () => console.log(`EmergiCard API listening on :${PORT}`));

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => {
    server.close(async () => {
      await store.close();
      process.exit(0);
    });
  });
}
