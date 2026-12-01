import axios, { isAxiosError } from "axios";

// Every call to the issuer API goes through this client, never through the global axios instance: the client adds
// the API login, which must not reach other hosts (the UI also downloads JSON schemas and JSON-LD contexts from IPFS
// and arbitrary URLs with axios).
export const apiClient = axios.create();

// The login is the API password itself, not a token that could be revoked, so it is kept only in sessionStorage: it
// survives a page reload and is gone when the user logs out or closes the tab.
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

export function buildBasicAuthorization({
  password,
  username,
}: {
  password: string;
  username: string;
}) {
  // UTF-8, as the API compares raw bytes. window.btoa alone only accepts Latin-1 characters.
  const bytes = new TextEncoder().encode(`${username}:${password}`);

  return `Basic ${window.btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))}`;
}

// Notifies when the API rejects the login in use, e.g. after the password was changed.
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
    // Only when the rejected login is the one in use: not for a login attempt with new credentials, nor for a request
    // sent with a login that has been replaced since.
    const sentAuthorization = error.config?.headers.get("Authorization") ?? null;

    if (sentAuthorization === authorization) {
      setAuthorization(null);
      unauthorizedListeners.forEach((listener) => listener());
    }
  }

  return Promise.reject(error);
});
