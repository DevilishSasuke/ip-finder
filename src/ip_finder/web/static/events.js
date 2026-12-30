const MIN_RETRY_MS = 1000;
const MAX_RETRY_MS = 15000;

function parseEventData(event) {
  try {
    return JSON.parse(event.data);
  } catch {
    return null;
  }
}

export function connectEventStream(handlers = {}) {
  let source = null;
  let retryTimer = null;
  let retryDelay = MIN_RETRY_MS;
  let closed = false;

  function dispatch(name, handler) {
    if (typeof handler !== "function") {
      return;
    }
    source.addEventListener(name, (event) => {
      const payload = parseEventData(event);
      if (payload !== null) {
        handler(payload);
      }
    });
  }

  function scheduleReconnect() {
    if (closed || retryTimer !== null) {
      return;
    }
    const delay = retryDelay;
    retryDelay = Math.min(retryDelay * 2, MAX_RETRY_MS);
    retryTimer = window.setTimeout(() => {
      retryTimer = null;
      connect();
    }, delay);
  }

  function connect() {
    if (closed) {
      return;
    }
    if (source !== null) {
      source.close();
    }
    source = new EventSource("/api/events", { withCredentials: true });
    source.addEventListener("open", () => {
      retryDelay = MIN_RETRY_MS;
      if (typeof handlers.onStatus === "function") {
        handlers.onStatus("connected");
      }
    });
    source.addEventListener("error", () => {
      if (closed) {
        return;
      }
      if (typeof handlers.onStatus === "function") {
        handlers.onStatus("reconnecting");
      }
      if (source !== null) {
        source.close();
        source = null;
      }
      scheduleReconnect();
    });
    dispatch("snapshot", handlers.onSnapshot);
    dispatch("queue.updated", handlers.onQueue);
    dispatch("job.updated", handlers.onJob);
    dispatch("site.updated", handlers.onSiteUpdated);
    dispatch("benchmark.progress", handlers.onBenchmarkProgress);
    dispatch("state.updated", handlers.onStateUpdated);
    dispatch("heartbeat", handlers.onHeartbeat);
  }

  connect();

  return {
    close() {
      closed = true;
      if (retryTimer !== null) {
        window.clearTimeout(retryTimer);
        retryTimer = null;
      }
      if (source !== null) {
        source.close();
        source = null;
      }
    },
  };
}
