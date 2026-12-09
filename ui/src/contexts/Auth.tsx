import { Space } from "antd";
import {
  PropsWithChildren,
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
} from "react";

import { checkApiAccess, isUnauthorizedError, revokeApiToken } from "src/adapters/api/auth";
import {
  getAuthorization,
  hasAuthorization,
  onUnauthorized,
  setAuthorization,
} from "src/adapters/api/client";
import { ErrorResult } from "src/components/shared/ErrorResult";
import { LoadingResult } from "src/components/shared/LoadingResult";
import { Login, LoginModal } from "src/components/shared/Login";
import { useEnvContext } from "src/contexts/Env";
import { AppError } from "src/domain";
import { isAbortedError, makeRequestAbortable } from "src/utils/browser";

type AuthStatus =
  | { status: "checking" }
  | { status: "login-required" }
  | { status: "logged-in" }
  // The API rejected the API token while the user was logged in, typically because it expired: the app stays mounted
  // and the login is asked for over it.
  | { status: "session-expired" }
  // The API runs with ISSUER_INSECURE_MODE=true: it needs no login.
  | { status: "no-login" }
  | { error: AppError; status: "failed" };

type AuthState = {
  isLoggedIn: boolean;
  logout: () => void;
};

const defaultAuthState: AuthState = {
  isLoggedIn: false,
  logout: () => void {},
};

const AuthContext = createContext(defaultAuthState);

// Renders the app only once the API accepts the UI's requests. Until then it shows the login page. The login is the
// API's basic auth login (ISSUER_API_AUTH_USER / ISSUER_API_AUTH_PASSWORD), which the UI exchanges for an API token;
// the UI adds the token to its API requests itself (see src/adapters/api/client.ts). When the API rejects the token
// later, typically because it expired, the login is asked for again over the app, which stays as it was.
export function AuthProvider(props: PropsWithChildren) {
  const env = useEnvContext();
  const [authStatus, setAuthStatus] = useState<AuthStatus>({ status: "checking" });

  const checkAccess = useCallback(
    async (signal?: AbortSignal) => {
      setAuthStatus({ status: "checking" });

      const response = await checkApiAccess({ env, signal });

      if (response.success) {
        setAuthStatus({ status: hasAuthorization() ? "logged-in" : "no-login" });
      } else if (isUnauthorizedError(response.error)) {
        setAuthStatus({ status: "login-required" });
      } else if (!isAbortedError(response.error)) {
        setAuthStatus({ error: response.error, status: "failed" });
      }
    },
    [env]
  );

  useEffect(() => {
    const { aborter } = makeRequestAbortable(checkAccess);

    return aborter;
  }, [checkAccess]);

  useEffect(
    () =>
      onUnauthorized(() =>
        setAuthStatus((current) =>
          current.status === "logged-in" || current.status === "session-expired"
            ? { status: "session-expired" }
            : { status: "login-required" }
        )
      ),
    []
  );

  const login = useCallback((authorization: string) => {
    setAuthorization(authorization);
    setAuthStatus({ status: "logged-in" });
  }, []);

  const logout = useCallback(() => {
    const authorization = getAuthorization();

    // Dropped before the revocation is sent: if the API rejects the token, e.g. because it has just expired, the
    // client then does not take it for the session expiring.
    setAuthorization(null);
    if (authorization !== null) {
      // Best effort: a token that could not be revoked still expires after ISSUER_API_AUTH_TOKEN_TTL.
      void revokeApiToken({ authorization, env });
    }
    void checkAccess();
  }, [checkAccess, env]);

  const isLoggedIn = authStatus.status === "logged-in" || authStatus.status === "session-expired";

  const value = useMemo(() => ({ isLoggedIn, logout }), [isLoggedIn, logout]);

  switch (authStatus.status) {
    case "logged-in":
    case "no-login":
    case "session-expired": {
      // The same tree in the three cases, so that the app is not remounted when the session expires.
      return (
        <AuthContext.Provider value={value}>
          {props.children}
          {authStatus.status === "session-expired" && <LoginModal onLogin={login} />}
        </AuthContext.Provider>
      );
    }
    case "login-required": {
      return <Login onLogin={login} />;
    }
    case "failed": {
      return (
        <ErrorResult
          error={`The issuer node API could not be reached: ${authStatus.error.message}`}
          onRetry={() => void checkAccess()}
        />
      );
    }
    case "checking": {
      return (
        <Space
          style={{
            alignItems: "center",
            display: "flex",
            height: "100vh",
            justifyContent: "center",
            width: "100vw",
          }}
        >
          <LoadingResult />
        </Space>
      );
    }
  }
}

export function useAuthContext() {
  return useContext(AuthContext);
}
