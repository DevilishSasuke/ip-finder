const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

let csrfToken = null;

export class ApiError extends Error {
  constructor(status, code, message) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

async function readError(response) {
  let payload = null;
  try {
    payload = await response.json();
  } catch {
    payload = null;
  }
  const envelope =
    payload && typeof payload === "object" && payload.error && typeof payload.error === "object"
      ? payload.error
      : null;
  const code =
    envelope && typeof envelope.code === "string"
      ? envelope.code
      : `http_${response.status}`;
  const message =
    envelope && typeof envelope.message === "string"
      ? envelope.message
      : `Request failed (${response.status}).`;
  return { code, message };
}

export async function initializeSession({ force = false } = {}) {
  if (csrfToken && !force) {
    return csrfToken;
  }
  let response;
  try {
    response = await fetch("/api/session", {
      method: "GET",
      headers: { Accept: "application/json" },
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "network_error", "Unable to reach the local server.");
  }
  if (!response.ok) {
    const details = await readError(response);
    throw new ApiError(response.status, details.code, details.message);
  }
  const payload = await response.json();
  if (payload && typeof payload.csrf_token === "string") {
    csrfToken = payload.csrf_token;
  }
  return csrfToken;
}

function isJsonResponse(response) {
  const contentType = response.headers.get("content-type") || "";
  return contentType.includes("application/json");
}

async function request(path, options = {}, allowRetry = true) {
  const method = (options.method || "GET").toUpperCase();
  const headers = { Accept: "application/json" };
  let body;
  if (options.json !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.json);
  }
  if (!SAFE_METHODS.has(method)) {
    if (!csrfToken) {
      await initializeSession();
    }
    headers["X-CSRF-Token"] = csrfToken;
  }

  let response;
  try {
    response = await fetch(path, {
      method,
      headers,
      body,
      credentials: "same-origin",
      cache: "no-store",
    });
  } catch {
    throw new ApiError(0, "network_error", "Unable to reach the local server.");
  }

  if (!response.ok) {
    const details = await readError(response);
    if (response.status === 403 && details.code === "invalid_csrf" && allowRetry) {
      await initializeSession({ force: true });
      return request(path, options, false);
    }
    throw new ApiError(response.status, details.code, details.message);
  }

  if (response.status === 204) {
    return null;
  }
  if (isJsonResponse(response)) {
    return response.json();
  }
  return response.text();
}

export function reportUrl(siteKey) {
  return `/api/reports?site_key=${encodeURIComponent(siteKey)}`;
}

export function listSites(policy) {
  return request(`/api/sites?policy=${encodeURIComponent(policy)}`);
}

export function checkSite(url) {
  return request("/api/sites/check", { method: "POST", json: { url } });
}

export function addSite(url, policy) {
  return request("/api/sites", { method: "POST", json: { url, policy } });
}

export function getSite(siteKey) {
  return request(`/api/sites/${encodeURIComponent(siteKey)}`);
}

export function setSitePolicy(siteKey, policy) {
  return request(`/api/sites/${encodeURIComponent(siteKey)}/policy`, {
    method: "PATCH",
    json: { policy },
  });
}

export function deleteSite(siteKey) {
  return request(`/api/sites/${encodeURIComponent(siteKey)}`, { method: "DELETE" });
}

export function getQueue() {
  return request("/api/queue");
}

export function enqueueScan(siteKey) {
  return request("/api/queue/scan", { method: "POST", json: { site_key: siteKey } });
}

export function enqueueInteractive(siteKey) {
  return request("/api/queue/interactive", { method: "POST", json: { site_key: siteKey } });
}

export function enqueueRefresh(siteKeys) {
  return request("/api/queue/refresh", {
    method: "POST",
    json: { site_keys: siteKeys },
  });
}

export function cancelJob(jobId) {
  return request(`/api/queue/jobs/${encodeURIComponent(jobId)}/cancel`, { method: "POST" });
}
