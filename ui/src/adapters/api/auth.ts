import { z } from "zod";

import { Response, buildErrorResponse, buildSuccessResponse } from "src/adapters";
import { apiClient } from "src/adapters/api/client";
import { getStrictParser } from "src/adapters/parsers";
import { AppError, Env } from "src/domain";
import { API_VERSION } from "src/utils/constants";

// Checks whether the API accepts the UI's requests with the API token in use, if any. It calls a protected endpoint
// that only reads configuration. With ISSUER_INSECURE_MODE=true the API accepts any request.
export async function checkApiAccess({
  env,
  signal,
}: {
  env: Env;
  signal?: AbortSignal;
}): Promise<Response<void>> {
  try {
    await apiClient({
      baseURL: env.api.url,
      method: "GET",
      signal,
      url: `${API_VERSION}/supported-networks`,
    });

    return buildSuccessResponse(undefined);
  } catch (error) {
    return buildErrorResponse(error);
  }
}

type ApiToken = {
  token: string;
};

const apiTokenParser = getStrictParser<ApiToken>()(z.object({ token: z.string() }));

// Exchanges the API login (ISSUER_API_AUTH_USER / ISSUER_API_AUTH_PASSWORD) for an API token, which expires after
// ISSUER_API_AUTH_TOKEN_TTL. This is the only request that carries the password: the UI keeps and sends only the token.
export async function createApiToken({
  env,
  password,
  username,
}: {
  env: Env;
  password: string;
  username: string;
}): Promise<Response<string>> {
  try {
    const response = await apiClient({
      baseURL: env.api.url,
      headers: { Authorization: buildBasicAuthorization({ password, username }) },
      method: "POST",
      url: `${API_VERSION}/auth/token`,
    });

    return buildSuccessResponse(apiTokenParser.parse(response.data).token);
  } catch (error) {
    return buildErrorResponse(error);
  }
}

// Revokes the API token of authorization ("Bearer <API token>"): the API rejects it from then on, a copy of it too. The
// UI does this when the user logs out.
export async function revokeApiToken({
  authorization,
  env,
}: {
  authorization: string;
  env: Env;
}): Promise<Response<void>> {
  try {
    await apiClient({
      baseURL: env.api.url,
      data: { token: authorization.replace(/^Bearer /, "") },
      // Set here: the client no longer adds it, logging out has dropped it already.
      headers: { Authorization: authorization },
      method: "POST",
      url: `${API_VERSION}/auth/token/revoke`,
    });

    return buildSuccessResponse(undefined);
  } catch (error) {
    return buildErrorResponse(error);
  }
}

function buildBasicAuthorization({ password, username }: { password: string; username: string }) {
  // UTF-8, as the API compares raw bytes. window.btoa alone only accepts Latin-1 characters.
  const bytes = new TextEncoder().encode(`${username}:${password}`);

  return `Basic ${window.btoa(Array.from(bytes, (byte) => String.fromCharCode(byte)).join(""))}`;
}

export function isUnauthorizedError(error: AppError) {
  return error.type === "request-error" && error.error.response?.status === 401;
}
