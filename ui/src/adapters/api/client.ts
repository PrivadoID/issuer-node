import axios, { CanceledError, InternalAxiosRequestConfig, isAxiosError } from "axios";

// Every call to the issuer API goes through this client, never through the global axios instance: the client adds
// the API token, which must not reach other hosts (the UI also downloads JSON schemas and JSON-LD contexts from IPFS
// and arbitrary URLs with axios).
export const apiClient = axios.create();

// The authorization is "Bearer <API token>" (see createApiToken in src/adapters/api/auth.ts), never the API password.
// It is kept in sessionStorage: it survives a page reload and is gone when the user logs out or closes the tab. Logging
// out also revokes the token on the API (see revokeApiToken). The token expires after ISSUER_API_AUTH_TOKEN_TTL; then
// the API rejects it and the UI asks for the login again, over the page the user is on. Meanwhile the requests that need
// the token wait for that login and then go with the new token, so that the page does not fail and keeps its state:
// see the interceptors below.
const AUTHORIZATION_STORAGE_KEY = "apiAuthorization";

function readStoredAuthorization(): string | null {
  try {
    return sessionStorage.getItem(AUTHORIZATION_STORAGE_KEY);
  } catch (_) {
    return null;
  }
}

let authorization = readStoredAuthorization();

// Whether the API rejected the token in use and the user has not logged in again, nor out, since.
let isSessionExpired = false;

let loginWaiters: Array<{ reject: (reason: unknown) => void; resolve: () => void }> = [];

// The requests sent with the token in use, as opposed to those that bring their own authorization: a login attempt
// (createApiToken) and the revocation of the token on logout (revokeApiToken).
const tokenRequests = new WeakSet<InternalAxiosRequestConfig>();

const unauthorizedListeners = new Set<() => void>();

export function getAuthorization() {
  return authorization;
}

export function hasAuthorization() {
  return authorization !== null;
}

// Logs in with value, the authorization of a new API token, or out with null. A login sends the requests waiting for
// it; a logout cancels them.
export function setAuthorization(value: string | null) {
  storeAuthorization(value);
  isSessionExpired = false;

  const waiters = loginWaiters;

  loginWaiters = [];
  waiters.forEach((waiter) =>
    value === null ? waiter.reject(new CanceledError("Logged out")) : waiter.resolve()
  );
}

function storeAuthorization(value: string | null) {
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

function waitForLogin() {
  return new Promise<void>((resolve, reject) => {
    loginWaiters.push({ reject, resolve });
  });
}

// Notifies when the API rejects the API token in use: it expired, or the API login or ISSUER_API_AUTH_JWT_SECRET
// changed. Also when the API asks for a login and the UI has no token.
export function onUnauthorized(listener: () => void) {
  unauthorizedListeners.add(listener);

  return () => {
    unauthorizedListeners.delete(listener);
  };
}

function notifyUnauthorized() {
  unauthorizedListeners.forEach((listener) => listener());
}

apiClient.interceptors.request.use(async (config) => {
  if (config.headers.has("Authorization")) {
    return config;
  }
  if (isSessionExpired) {
    await waitForLogin();
  }
  if (authorization !== null) {
    config.headers.set("Authorization", authorization);
    tokenRequests.add(config);
  }

  return config;
});

apiClient.interceptors.response.use(undefined, async (error: unknown) => {
  if (!isAxiosError(error) || error.response?.status !== 401 || error.config === undefined) {
    throw error;
  }

  const { config } = error;

  if (!tokenRequests.has(config)) {
    // A login attempt or a revocation fails as it is. So does a request without a token: the UI is logged out, or the
    // API needed no login until now.
    if (!config.headers.has("Authorization")) {
      notifyUnauthorized();
    }
    throw error;
  }

  if (config.headers.get("Authorization") === authorization) {
    // The API rejected the token in use, typically because it expired.
    storeAuthorization(null);
    isSessionExpired = true;
    notifyUnauthorized();
  } else if (!isSessionExpired && authorization === null) {
    throw new CanceledError("Logged out");
  }
  // The request goes again with the token of the next login or, if the user has logged in since it was sent, of that
  // login. The API rejected it before acting on it, so sending it again is safe.
  if (isSessionExpired) {
    await waitForLogin();
  }
  config.headers.delete("Authorization");

  return apiClient.request(config);
});
