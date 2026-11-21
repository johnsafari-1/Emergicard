// Client for the EmergiCard sync server. Everything sent is already encrypted,
// except the email, the key-derivation salt and the version vector.

export class NetError extends Error {}
export class ApiError extends Error {
  constructor(status, message, body) {
    super(message);
    this.status = status;
    this.body = body;
  }
}

export async function api(method, path, { body, token, timeoutMs = 10000 } = {}) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), timeoutMs);
  let res;
  try {
    res = await fetch(path, {
      method,
      signal: ctl.signal,
      cache: 'no-store',
      headers: {
        ...(body ? { 'content-type': 'application/json' } : {}),
        ...(token ? { authorization: 'Bearer ' + token } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new NetError('The sync server could not be reached.');
  } finally {
    clearTimeout(timer);
  }
  // nginx answers 502/504 when the API container is down: treat it as unreachable.
  if (res.status === 502 || res.status === 503 || res.status === 504) throw new NetError('The sync server is not available.');
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    /* not JSON */
  }
  if (!res.ok) throw new ApiError(res.status, (data && data.error) || `Request failed (${res.status})`, data);
  return data;
}
