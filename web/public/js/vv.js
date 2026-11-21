// Version vectors: { deviceId: number of updates made on that device }.

const keys = (a, b) => new Set([...Object.keys(a), ...Object.keys(b)]);

/** Entry-by-entry maximum: the vector of a copy that has seen both. */
export function merge(a, b) {
  const r = {};
  for (const k of keys(a, b)) r[k] = Math.max(a[k] || 0, b[k] || 0);
  return r;
}

/**
 * Compares two vectors.
 *  'equal'    same updates
 *  'ahead'    a has seen everything in b and more
 *  'behind'   b has seen everything in a and more
 *  'conflict' each has updates the other has not seen (concurrent edits)
 */
export function compare(a, b) {
  let aMore = false;
  let bMore = false;
  for (const k of keys(a, b)) {
    const x = a[k] || 0;
    const y = b[k] || 0;
    if (x > y) aMore = true;
    if (y > x) bMore = true;
  }
  if (aMore && bMore) return 'conflict';
  if (aMore) return 'ahead';
  if (bMore) return 'behind';
  return 'equal';
}
