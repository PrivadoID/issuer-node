import { z } from "zod";

import { Response, buildErrorResponse, buildSuccessResponse } from "src/adapters";
import { Message, Sorter, messageParser, serializeSorters } from "src/adapters/api";
import { apiClient } from "src/adapters/api/client";
import { credentialParser } from "src/adapters/api/credentials";
import {
  datetimeParser,
  getListParser,
  getResourceParser,
  getStrictParser,
} from "src/adapters/parsers";
import { Connection, Env } from "src/domain";
import { API_VERSION, QUERY_SEARCH_PARAM } from "src/utils/constants";
import { Resource } from "src/utils/types";

type ConnectionInput = Omit<Connection, "credentials" | "createdAt"> & {
  createdAt: string;
  credentials: unknown[];
};

const connectionParser = getStrictParser<ConnectionInput, Connection>()(
  z.object({
    createdAt: datetimeParser,
    credentials: getListParser(credentialParser),
    id: z.string(),
    issuerID: z.string(),
    userID: z.string(),
  })
);

export async function getConnection({
  env,
  id,
  identifier,
  signal,
}: {
  env: Env;
  id: string;
  identifier: string;
  signal: AbortSignal;
}): Promise<Response<Connection>> {
  try {
    const response = await apiClient({
      baseURL: env.api.url,
      method: "GET",
      signal,
      url: `${API_VERSION}/identities/${identifier}/connections/${id}`,
    });
    return buildSuccessResponse(connectionParser.parse(response.data));
  } catch (error) {
    return buildErrorResponse(error);
  }
}

export async function getConnections({
  credentials,
  env,
  identifier,
  params: { maxResults, page, query, sorters },
  signal,
}: {
  credentials: boolean;
  env: Env;
  identifier: string;
  params: {
    maxResults?: number;
    page?: number;
    query?: string;
    sorters?: Sorter[];
  };
  signal?: AbortSignal;
}): Promise<Response<Resource<Connection>>> {
  try {
    const response = await apiClient({
      baseURL: env.api.url,
      method: "GET",
      params: new URLSearchParams({
        ...(query !== undefined ? { [QUERY_SEARCH_PARAM]: query } : {}),
        ...(credentials ? { credentials: "true" } : {}),
        ...(maxResults !== undefined ? { max_results: maxResults.toString() } : {}),
        ...(page !== undefined ? { page: page.toString() } : {}),
        ...(sorters !== undefined && sorters.length ? { sort: serializeSorters(sorters) } : {}),
      }),
      signal,
      url: `${API_VERSION}/identities/${identifier}/connections`,
    });
    return buildSuccessResponse(getResourceParser(connectionParser).parse(response.data));
  } catch (error) {
    return buildErrorResponse(error);
  }
}

export async function deleteConnection({
  deleteCredentials,
  env,
  id,
  identifier,
  revokeCredentials,
}: {
  deleteCredentials: boolean;
  env: Env;
  id: string;
  identifier: string;
  revokeCredentials: boolean;
}): Promise<Response<Message>> {
  try {
    const response = await apiClient({
      baseURL: env.api.url,
      method: "DELETE",
      params: new URLSearchParams({
        ...(revokeCredentials ? { revokeCredentials: "true" } : {}),
        ...(deleteCredentials ? { deleteCredentials: "true" } : {}),
      }),
      url: `${API_VERSION}/identities/${identifier}/connections/${id}`,
    });
    return buildSuccessResponse(messageParser.parse(response.data));
  } catch (error) {
    return buildErrorResponse(error);
  }
}
