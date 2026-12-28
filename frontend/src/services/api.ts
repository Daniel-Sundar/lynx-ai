import type { TokenResponse } from '@/types/api';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '';
const ACCESS_KEY = 'lynx_access_token';
const REFRESH_KEY = 'lynx_refresh_token';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export function getStoredTokens() {
  return {
    access: sessionStorage.getItem(ACCESS_KEY),
    refresh: sessionStorage.getItem(REFRESH_KEY),
  };
}

export function setStoredTokens(access: string, refresh: string) {
  sessionStorage.setItem(ACCESS_KEY, access);
  sessionStorage.setItem(REFRESH_KEY, refresh);
}

export function clearStoredTokens() {
  sessionStorage.removeItem(ACCESS_KEY);
  sessionStorage.removeItem(REFRESH_KEY);
}

let refreshPromise: Promise<string | null> | null = null;

async function attemptRefresh(): Promise<string | null> {
  if (refreshPromise) return refreshPromise;
  const { refresh } = getStoredTokens();
  if (!refresh) return null;

  refreshPromise = (async () => {
    try {
      const resp = await fetch(`${API_BASE}/api/v1/auth/refresh`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ refresh_token: refresh }),
      });
      if (!resp.ok) {
        // Only a real refusal ends the session; a busy or restarting server does not.
        if (resp.status === 401 || resp.status === 403) clearStoredTokens();
        return null;
      }
      const data = (await resp.json()) as TokenResponse;
      setStoredTokens(data.access_token, data.refresh_token);
      return data.access_token;
    } catch {
      return null;
    } finally {
      refreshPromise = null;
    }
  })();

  return refreshPromise;
}

export async function apiRequest<T>(
  path: string,
  options: RequestInit & { timeoutMs?: number; skipAuth?: boolean } = {},
): Promise<T> {
  const { timeoutMs = 25000, skipAuth = false, headers: customHeaders, ...rest } = options;
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);

  const buildHeaders = (token?: string | null): HeadersInit => {
    const h: Record<string, string> = {};
    if (!(rest.body instanceof FormData)) {
      h['Content-Type'] = 'application/json';
    }
    if (token && !skipAuth) {
      h['Authorization'] = `Bearer ${token}`;
    }
    return { ...h, ...(customHeaders as Record<string, string>) };
  };

  try {
    const { access } = getStoredTokens();
    let resp = await fetch(`${API_BASE}${path}`, {
      ...rest,
      headers: buildHeaders(access),
      signal: controller.signal,
    });

    if (resp.status === 401 && !skipAuth) {
      const newAccess = await attemptRefresh();
      if (newAccess) {
        resp = await fetch(`${API_BASE}${path}`, {
          ...rest,
          headers: buildHeaders(newAccess),
          signal: controller.signal,
        });
      }
    }

    if (!resp.ok) {
      let message = `Request failed (${resp.status})`;
      try {
        const errBody = await resp.json();
        // Validation errors arrive as a list of { msg }.
        message = Array.isArray(errBody.detail)
          ? errBody.detail.map((d: { msg?: string }) => (d.msg ?? '').replace(/^Value error, /, '')).join(' ')
          : errBody.detail || errBody.message || message;
      } catch {
        // Keep status message
      }
      throw new ApiError(message, resp.status);
    }

    const contentType = resp.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      return (await resp.json()) as T;
    }
    return (await resp.blob()) as unknown as T;
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new ApiError('This is taking too long. Please try again.', 408);
    }
    if (err instanceof TypeError) throw new ApiError('Could not reach LYNX AI. Check your internet connection and try again.', 0);
    throw err;
  } finally {
    window.clearTimeout(timer);
  }
}

export async function downloadProtectedFile(path: string, fallbackName: string) {
  const get = (token: string | null) =>
    fetch(`${API_BASE}${path}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  let resp = await get(getStoredTokens().access);
  if (resp.status === 401) resp = await get(await attemptRefresh());
  if (!resp.ok) {
    throw new ApiError(`Download failed (${resp.status})`, resp.status);
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fallbackName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
