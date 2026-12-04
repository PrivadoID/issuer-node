import { z } from "zod";

import { Response, buildErrorResponse, buildSuccessResponse } from "src/adapters";
import { ID, IDParser, Message, Sorter, messageParser, serializeSorters } from "src/adapters/api";
import { apiClient } from "src/adapters/api/client";
import { getJsonFromUrl } from "src/adapters/json";
import { getResourceParser, getStrictParser } from "src/adapters/parsers";
import { DisplayMethod, DisplayMethodMetadata, DisplayMethodType, Env } from "src/domain";
import { API_VERSION } from "src/utils/constants";
import { Resource } from "src/utils/types";

export const displayMethodParser = getStrictParser<DisplayMethod>()(
  z.object({
    id: z.string(),
    name: z.string(),
    type: z.nativeEnum(DisplayMethodType),
    url: z.string().url(),
  })
);

export const displayMethodMetadataParser = getStrictParser<DisplayMethodMetadata>()(
  z.object({
    backgroundImageUrl: z.string().url(),
    description: z.string(),
    descriptionTextColor: z.string(),
    issuerName: z.string(),
    issuerTextColor: z.string(),
    logo: z.object({
      alt: z.string(),
      uri: z.string().url(),
    }),
    title: z.string(),
    titleTextColor: z.string(),
  })
);

export async function getDisplayMethods({
  env,
  identifier,
  params: { maxResults, page, sorters },
  signal,
}: {
  env: Env;
  identifier: string;
  params: {
    maxResults?: number;
    page?: number;
    sorters?: Sorter[];
  };
  signal?: AbortSignal;
}): Promise<Response<Resource<DisplayMethod>>> {
  try {
    const response = await apiClient({
      baseURL: env.api.url,
      method: "GET",
      params: new URLSearchParams({
        ...(maxResults !== undefined ? { max_results: maxResults.toString() } : {}),
        ...(page !== undefined ? { page: page.toString() } : {}),
        ...(sorters !== undefined && sorters.length ? { sort: serializeSorters(sorters) } : {}),
      }),
      signal,
      url: `${API_VERSION}/identities/${identifier}/display-method`,
    });
    return buildSuccessResponse(getResourceParser(displayMethodParser).parse(response.data));
  } catch (error) {
    return buildErrorResponse(error);
  }
}

export async function getDisplayMethod({
  displayMethodID,
  env,
  identifier,
  signal,
}: {
  displayMethodID: string;
  env: Env;
  identifier: string;
  signal?: AbortSignal;
}): Promise<Response<DisplayMethod>> {
  try {
    const response = await apiClient({
      baseURL: env.api.url,
      method: "GET",
      signal,
      url: `${API_VERSION}/identities/${identifier}/display-method/${displayMethodID}`,
    });
    return buildSuccessResponse(displayMethodParser.parse(response.data));
  } catch (error) {
    return buildErrorResponse(error);
  }
}

export async function getDisplayMethodMetadata({
  env,
  signal,
  url,
}: {
  env: Env;
  signal?: AbortSignal;
  url: string;
}): Promise<Response<DisplayMethodMetadata>> {
  try {
    const json = await getJsonFromUrl({ env, signal, url });
    if (json.success) {
      return buildSuccessResponse(displayMethodMetadataParser.parse(json.data));
    } else {
      return json;
    }
  } catch (error) {
    return buildErrorResponse(error);
  }
}

export type UpsertDisplayMethod = {
  name: string;
  url: string;
};

export async function createDisplayMethod({
  env,
  identifier,
  payload,
}: {
  env: Env;
  identifier: string;
  payload: UpsertDisplayMethod;
}): Promise<Response<ID>> {
  try {
    const response = await apiClient({
      baseURL: env.api.url,
      data: payload,
      method: "POST",
      url: `${API_VERSION}/identities/${identifier}/display-method`,
    });
    return buildSuccessResponse(IDParser.parse(response.data));
  } catch (error) {
    return buildErrorResponse(error);
  }
}

export async function deleteDisplayMethod({
  env,
  id,
  identifier,
}: {
  env: Env;
  id: string;
  identifier: string;
}): Promise<Response<Message>> {
  try {
    const response = await apiClient({
      baseURL: env.api.url,
      method: "DELETE",
      url: `${API_VERSION}/identities/${identifier}/display-method/${id}`,
    });
    return buildSuccessResponse(messageParser.parse(response.data));
  } catch (error) {
    return buildErrorResponse(error);
  }
}

export async function updateDisplayMethod({
  env,
  id,
  identifier,
  payload,
}: {
  env: Env;
  id: string;
  identifier: string;
  payload: UpsertDisplayMethod;
}): Promise<Response<Message>> {
  try {
    const metadataResponse = await getDisplayMethodMetadata({ env, url: payload.url });

    if (metadataResponse.success) {
      const response = await apiClient({
        baseURL: env.api.url,
        data: payload,
        method: "PATCH",
        url: `${API_VERSION}/identities/${identifier}/display-method/${id}`,
      });
      return buildSuccessResponse(messageParser.parse(response.data));
    } else {
      return metadataResponse;
    }
  } catch (error) {
    return buildErrorResponse(error);
  }
}
