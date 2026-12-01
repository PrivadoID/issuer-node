import { Response, buildErrorResponse, buildSuccessResponse } from "src/adapters";
import { apiClient } from "src/adapters/api/client";
import { AppError, Env } from "src/domain";
import { API_VERSION } from "src/utils/constants";

// Checks whether the API accepts a login: the one in use, or `authorization` when given (a login attempt). It calls a
// protected endpoint that only reads configuration. With ISSUER_INSECURE_MODE=true the API accepts any request.
export async function checkApiAccess({
  authorization,
  env,
  signal,
}: {
  authorization?: string;
  env: Env;
  signal?: AbortSignal;
}): Promise<Response<void>> {
  try {
    await apiClient({
      baseURL: env.api.url,
      headers: authorization ? { Authorization: authorization } : undefined,
      method: "GET",
      signal,
      url: `${API_VERSION}/supported-networks`,
    });

    return buildSuccessResponse(undefined);
  } catch (error) {
    return buildErrorResponse(error);
  }
}

export function isUnauthorizedError(error: AppError) {
  return error.type === "request-error" && error.error.response?.status === 401;
}
