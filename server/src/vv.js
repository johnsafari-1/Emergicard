// Version vectors (Parker et al., 1983): one counter per device.

/** True when vector a has seen every update that b has (a >= b entry by entry). */
export function dominates(a, b) {
  for (const k of Object.keys(b)) {
    if ((a[k] || 0) < b[k]) return false;
  }
  return true;
}

const DEVICE_ID = /^[A-Za-z0-9_-]{1,64}$/;

/** A valid vector is a small object of device id -> non-negative integer. */
export function isValidVector(v) {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const keys = Object.keys(v);
  if (keys.length === 0 || keys.length > 64) return false;
  return keys.every(
    (k) => DEVICE_ID.test(k) && Number.isSafeInteger(v[k]) && v[k] >= 0,
  );
}
