import axios, { isAxiosError } from "axios";

// Every call to the issuer API goes through this client, never through the global axios instance: the client adds
// the API token, which must not reach other hosts (the UI also downloads JSON schemas and JSON-LD contexts from IPFS
// and arbitrary URLs with axios).
export const apiClient = axios.create();

// The authorization is "Bearer <API token>" (see createApiToken in src/adapters/api/auth.ts), never the API password.
// It is kept in sessionStorage: it survives a page reload and is gone when the user logs out or closes the tab. Logging
// out also revokes the token on the API (see revokeApiToken). The token expires after ISSUER_API_AUTH_TOKEN_TTL; then
// the API rejects it and the UI asks for the login again.
const AUTHORIZATION_STORAGE_KEY = "apiAuthorization";

function readStoredAuthorization(): string | null {
  try {
    return sessionStorage.getItem(AUTHORIZATION_STORAGE_KEY);
  } catch (_) {
    return null;
  }
}

let authorization = readStoredAuthorization();

const unauthorizedListeners = new Set<() => void>();

export function getAuthorization() {
  return authorization;
}

export function hasAuthorization() {
  return authorization !== null;
}

export function setAuthorization(value: string | null) {
  authorization = value;

  try {
    if (value === null) {
      sessionStorage.removeItem(AUTHORIZATION_STORAGE_KEY);
    } else {
      sessionStorage.setItem(AUTHORIZATION_STORAGE_KEY, value);
    }
  } catch (_) {
    // Storage can be unavailable (e.g. blocked site data). The login then lasts until the page is reloaded.
  }
}

// Notifies when the API rejects the API token in use: it expired, or the API login or ISSUER_API_AUTH_JWT_SECRET
// changed.
export function onUnauthorized(listener: () => void) {
  unauthorizedListeners.add(listener);

  return () => {
    unauthorizedListeners.delete(listener);
  };
}

apiClient.interceptors.request.use((config) => {
  if (authorization !== null && !config.headers.has("Authorization")) {
    config.headers.set("Authorization", authorization);
  }

  return config;
});

apiClient.interceptors.response.use(undefined, (error: unknown) => {
  if (isAxiosError(error) && error.response?.status === 401) {
    // Only when the rejected authorization is the one in use: not for a login attempt (createApiToken), nor for a
    // request sent with a token that has been replaced since.
    const sentAuthorization = error.config?.headers.get("Authorization") ?? null;

    if (sentAuthorization === authorization) {
      setAuthorization(null);
      unauthorizedListeners.forEach((listener) => listener());
    }
  }

  return Promise.reject(error);
});
