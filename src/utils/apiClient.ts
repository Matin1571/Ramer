let cachedSessionToken: string | null = null;
let inflightSessionPromise: Promise<string | null> | null = null;

async function fetchSessionToken(forceRefresh = false): Promise<string | null> {
  if (!forceRefresh && cachedSessionToken) return cachedSessionToken;
  if (inflightSessionPromise && !forceRefresh) return inflightSessionPromise;

  inflightSessionPromise = (async () => {
    try {
      const res = await fetch('/api/session', {
        method: 'GET',
        cache: 'no-store',
        credentials: 'same-origin',
      });
      if (!res.ok) return null;
      const data = (await res.json()) as { token?: string };
      if (typeof data.token === 'string' && data.token.length > 10) {
        cachedSessionToken = data.token;
        return data.token;
      }
      return null;
    } catch {
      return null;
    } finally {
      inflightSessionPromise = null;
    }
  })();

  return inflightSessionPromise;
}

export async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const token = await fetchSessionToken(false);
  const headers = new Headers(init.headers || undefined);
  if (token) {
    headers.set('X-Ramer-Token', token);
  }

  let res = await fetch(input, {
    ...init,
    headers,
    credentials: 'same-origin',
  });

  if (res.status === 401) {
    const refreshed = await fetchSessionToken(true);
    if (refreshed) {
      const retryHeaders = new Headers(init.headers || undefined);
      retryHeaders.set('X-Ramer-Token', refreshed);
      res = await fetch(input, {
        ...init,
        headers: retryHeaders,
        credentials: 'same-origin',
      });
    }
  }

  return res;
}
