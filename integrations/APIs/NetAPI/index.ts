import type { NetAPI, NetRequest, NetResponse } from "./types";
import type { ExposeAPI } from "../ExposeAPI/index";
import { asNetResponse, asStringMap, isRecord, requireString } from "../shared";

function validateRequest(request: NetRequest): NetRequest {
  if (!isRecord(request)) throw new TypeError("request must be an object");
  requireString(request.url, "request.url");
  const url = request.url.match(/^https?:\/\/([^\s/?#]+)(?:[/?#][^\s]*)?$/i);
  if (!url) {
    throw new TypeError("request.url must be an http or https URL");
  }
  const authority = url[1]!;
  if (authority.includes("@")) {
    throw new TypeError("request.url must not contain embedded credentials");
  }
  const hostPort = authority.match(/^(\[[\da-f:.]+\]|[a-z\d.-]+)(?::(\d+))?$/i);
  if (!hostPort || (hostPort[2] !== undefined && Number(hostPort[2]) > 65535)) {
    throw new TypeError("request.url must contain a valid host and port");
  }
  const normalized: NetRequest = { url: request.url };
  if (request.method !== undefined) {
    requireString(request.method, "request.method");
    const method = request.method.toUpperCase();
    if (!/^[A-Z!#$%&'*+.^_`|~-]+$/.test(method)) {
      throw new TypeError("request.method contains invalid characters");
    }
    normalized.method = method;
  }
  if (request.headers !== undefined) {
    const headers = asStringMap(request.headers);
    if (!headers) throw new TypeError("request.headers must map strings to strings");
    for (const [name, value] of Object.entries(headers)) {
      if (!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name) || /[\r\n]/.test(value)) {
        throw new TypeError(`request.headers contains an invalid entry for ${name}`);
      }
    }
    normalized.headers = headers;
  }
  if (request.body !== undefined) normalized.body = requireString(request.body, "request.body");
  return normalized;
}

export function createNetAPI(expose: ExposeAPI): NetAPI {
  const request = async (input: NetRequest): Promise<NetResponse> => {
    const result = await expose.invoke<unknown>("net.request", [validateRequest(input)]);
    const response = asNetResponse(result);
    if (!response) throw new TypeError("net.request did not return a valid response");
    return response;
  };
  return {
    request,
    get(url, options = {}) {
      return request({ ...options, url, method: "GET" });
    },
    post(url, body, options = {}) {
      return request({ ...options, url, method: "POST", body });
    },
    put(url, body, options = {}) {
      return request({ ...options, url, method: "PUT", body });
    },
    patch(url, body, options = {}) {
      return request({ ...options, url, method: "PATCH", body });
    },
    delete(url, options = {}) {
      return request({ ...options, url, method: "DELETE" });
    },
  };
}
