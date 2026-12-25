(function exposePersonaApi(root, factory) {
  "use strict";

  const api = factory(
    root.PERSONA_CONFIG || { apiBase: "/api" },
    (...arguments_) => root.fetch(...arguments_),
  );
  root.PersonaApi = api;
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})(globalThis, function createPersonaApi(config, fetchRequest) {
  "use strict";

  let csrfToken = null;
  let csrfScope = null;

  class ApiError extends Error {
    constructor(message, status, code) {
      super(message);
      this.name = "ApiError";
      this.status = status;
      this.code = code;
    }
  }

  async function refreshCsrf(scope) {
    const suffix = scope === "anonymous" ? "?scope=anonymous" : "";
    const response = await fetchRequest(`${config.apiBase}/csrf${suffix}`, {
      method: "GET",
      headers: { Accept: "application/json" },
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    });
    let payload = null;
    try {
      payload = await response.json();
    } catch (_error) {
      payload = null;
    }
    if (!response.ok || !payload || typeof payload.csrf_token !== "string") {
      throw new ApiError("A request-security token could not be obtained.", response.status, "csrf_failed");
    }
    csrfToken = payload.csrf_token;
    csrfScope = scope;
    return csrfToken;
  }

  async function request(path, options, csrfRetry = false) {
    if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//")) {
      throw new TypeError("API paths must be absolute same-origin paths.");
    }

    const requestOptions = options || {};
    const headers = { Accept: "application/json" };
    const method = requestOptions.method || "GET";
    const isMutation = method !== "GET" && method !== "HEAD" && method !== "OPTIONS";
    const scope = ["/login", "/register", "/recovery/reset-password"].includes(path)
      ? "anonymous" : "session";
    const init = {
      method,
      headers,
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    };
    if (requestOptions.signal) init.signal = requestOptions.signal;
    if (requestOptions.headers && typeof requestOptions.headers === "object") {
      Object.assign(headers, requestOptions.headers);
    }

    if (Object.prototype.hasOwnProperty.call(requestOptions, "body")) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(requestOptions.body);
    }

    if (isMutation) {
      if (!csrfToken || csrfScope !== scope) await refreshCsrf(scope);
      headers["X-CSRF-Token"] = csrfToken;
    }

    const response = await fetchRequest(`${config.apiBase}${path}`, init);
    let payload = null;
    if (response.status !== 204) {
      const contentType = response.headers && response.headers.get("content-type");
      if (contentType && contentType.toLowerCase().includes("application/json")) {
        try {
          payload = await response.json();
        } catch (_error) {
          payload = null;
        }
      }
    }

    if (!response.ok) {
      const detail = payload && payload.error;
      if (isMutation && response.status === 403 && !csrfRetry) {
        await refreshCsrf(scope);
        return request(path, requestOptions, true);
      }
      const error = new ApiError(
        detail && typeof detail.message === "string"
          ? detail.message
          : "The request could not be completed.",
        response.status,
        detail && typeof detail.code === "string" ? detail.code : "request_failed",
      );
      if (response.status === 429) {
        const seconds = Number(response.headers.get("retry-after"));
        if (Number.isSafeInteger(seconds) && seconds > 0) error.retryAfter = seconds;
      }
      throw error;
    }

    if (
      path === "/login" ||
      path === "/logout" ||
      path === "/logout-all" ||
      path === "/password/change"
    ) {
      try {
        await refreshCsrf(path === "/login" ? "session" : "anonymous");
      } catch (_error) {
        csrfToken = null;
      }
    }

    return payload;
  }

  async function requestBlob(path, body, csrfRetry = false) {
    if (typeof path !== "string" || !path.startsWith("/") || path.startsWith("//")) {
      throw new TypeError("API paths must be absolute same-origin paths.");
    }
    const headers = {
      Accept: "application/octet-stream, application/json",
      "Content-Type": "application/json",
    };
    if (!csrfToken || csrfScope !== "session") await refreshCsrf("session");
    headers["X-CSRF-Token"] = csrfToken;
    const response = await fetchRequest(`${config.apiBase}${path}`, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
    });
    if (!response.ok) {
      let payload = null;
      try {
        payload = await response.json();
      } catch (_error) {
        payload = null;
      }
      const detail = payload && payload.error;
      if (response.status === 403 && !csrfRetry) {
        await refreshCsrf("session");
        return requestBlob(path, body, true);
      }
      const error = new ApiError(
        detail && typeof detail.message === "string"
          ? detail.message
          : "The request could not be completed.",
        response.status,
        detail && typeof detail.code === "string" ? detail.code : "request_failed",
      );
      if (response.status === 429) {
        const seconds = Number(response.headers.get("retry-after"));
        if (Number.isSafeInteger(seconds) && seconds > 0) error.retryAfter = seconds;
      }
      throw error;
    }
    return response.blob();
  }

  return Object.freeze({
    ApiError,
    get(path, options) {
      return request(path, { method: "GET", ...(options || {}) });
    },
    post(path, body, options) {
      return request(path, { method: "POST", body, ...(options || {}) });
    },
    postBlob(path, body) {
      return requestBlob(path, body);
    },
    put(path, body, options) {
      return request(path, { method: "PUT", body, ...(options || {}) });
    },
    patch(path, body, options) {
      return request(path, { method: "PATCH", body, ...(options || {}) });
    },
    delete(path, body, options) {
      return request(path, {
        method: "DELETE",
        ...(body === undefined ? {} : { body }),
        ...(options || {}),
      });
    },
  });
});
