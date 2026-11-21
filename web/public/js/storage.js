// Device storage. Uses localStorage, or memory only when localStorage is
// unavailable (for example in some private browsing modes).
function available() {
  try {
    const k = '__ec_probe__';
    localStorage.setItem(k, '1');
    localStorage.removeItem(k);
    return true;
  } catch {
    return false;
  }
}

const mem = new Map();
const backend = available()
  ? {
      get: (k) => localStorage.getItem(k),
      set: (k, v) => localStorage.setItem(k, v),
      del: (k) => localStorage.removeItem(k),
      keys: () => Array.from({ length: localStorage.length }, (_, i) => localStorage.key(i)),
    }
  : {
      get: (k) => (mem.has(k) ? mem.get(k) : null),
      set: (k, v) => mem.set(k, v),
      del: (k) => mem.delete(k),
      keys: () => [...mem.keys()],
    };

export const ls = {
  get(k, d) {
    const v = backend.get(k);
    if (v === null) return d;
    try {
      return JSON.parse(v);
    } catch {
      return d;
    }
  },
  set(k, v) {
    backend.set(k, JSON.stringify(v));
  },
  del(k) {
    backend.del(k);
  },
  keys(prefix) {
    return backend.keys().filter((k) => k && k.startsWith(prefix));
  },
};
