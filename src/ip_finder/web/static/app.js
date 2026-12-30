import * as api from "./api.js";
import { appendChildren, clearElement, createElement, setHidden, setText } from "./dom.js";
import { connectEventStream } from "./events.js";
import { initExportUi } from "./export-ui.js";
import { initToolsUi } from "./tools-ui.js";

const POLICIES = ["proxy", "direct"];
const POLICY_LABELS = { proxy: "PROXY", direct: "DIRECT" };
const JOB_KIND_LABELS = {
  scan: "Scan",
  interactive: "Interactive scan",
  benchmark: "Benchmark",
};
const JOB_STATE_LABELS = {
  queued: "Queued",
  running: "Running",
  succeeded: "Succeeded",
  failed: "Failed",
  cancelled: "Cancelled",
};
const MAX_VISIBLE_QUEUE_JOBS = 20;
const FEEDBACK_DURATION_MS = 6000;

const state = {
  activePolicy: "proxy",
  sites: { proxy: [], direct: [] },
  details: new Map(),
  expanded: new Set(),
  busyActions: new Set(),
  refreshing: false,
  queue: {
    accepting: true,
    active_job_id: null,
    pending: 0,
    running: 0,
    jobs: [],
  },
  checkTimer: null,
  checkSequence: 0,
  siteReloadTimer: null,
  alertTimer: null,
  stream: null,
};

const els = {};
let toolsUi = null;

function byId(id) {
  const node = document.getElementById(id);
  if (node === null) {
    throw new Error(`Missing element #${id}`);
  }
  return node;
}

function safeToken(value, fallback = "unknown") {
  const token = String(value ?? "")
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, "");
  return token || fallback;
}

function errorMessage(error) {
  if (error && typeof error.message === "string" && error.message) {
    return error.message;
  }
  return "Unexpected error.";
}

function formatTime(value) {
  if (!value) {
    return "unknown time";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return String(value);
  }
  return date.toLocaleString();
}

function showAlert(message, kind = "error") {
  if (state.alertTimer !== null) {
    window.clearTimeout(state.alertTimer);
    state.alertTimer = null;
  }
  setText(els.globalAlert, message);
  els.globalAlert.className = `alert alert-${safeToken(kind, "info")}`;
  setHidden(els.globalAlert, false);
  if (kind !== "error") {
    state.alertTimer = window.setTimeout(() => {
      state.alertTimer = null;
      setHidden(els.globalAlert, true);
    }, FEEDBACK_DURATION_MS);
  }
}

function clearAlert() {
  if (state.alertTimer !== null) {
    window.clearTimeout(state.alertTimer);
    state.alertTimer = null;
  }
  setText(els.globalAlert, "");
  setHidden(els.globalAlert, true);
}

function showAddFeedback(message, kind = "info") {
  setText(els.addFeedback, message);
  els.addFeedback.className = `feedback feedback-${safeToken(kind, "info")}`;
  setHidden(els.addFeedback, !message);
}

function setConnectionStatus(status) {
  const label = status === "connected" ? "Connected" : status === "reconnecting" ? "Reconnecting..." : "Connecting...";
  setText(els.connectionLabel, label);
  els.connectionStatus.classList.toggle("is-connected", status === "connected");
  els.connectionStatus.classList.toggle("is-reconnecting", status !== "connected");
}

function currentSites() {
  return state.sites[state.activePolicy] || [];
}

function activeJobForSite(siteKey) {
  return (
    state.queue.jobs.find(
      (job) =>
        job.site_key === siteKey &&
        job.kind !== "benchmark" &&
        (job.state === "queued" || job.state === "running"),
    ) || null
  );
}

function isSiteActive(siteKey) {
  return activeJobForSite(siteKey) !== null;
}

function isBusy(siteKey, action) {
  return state.busyActions.has(`${siteKey}:${action}`);
}

function setActionBusy(siteKey, action, busy) {
  const key = `${siteKey}:${action}`;
  if (busy) {
    state.busyActions.add(key);
  } else {
    state.busyActions.delete(key);
  }
  renderSites();
}

function applyQueueSnapshot(payload) {
  if (!payload || !Array.isArray(payload.jobs)) {
    return;
  }
  state.queue = {
    accepting: Boolean(payload.accepting),
    active_job_id: typeof payload.active_job_id === "string" ? payload.active_job_id : null,
    pending: Number(payload.pending) || 0,
    running: Number(payload.running) || 0,
    jobs: payload.jobs,
  };
  renderQueue();
  renderSites();
}

function applyJobUpdate(job) {
  if (!job || typeof job.job_id !== "string") {
    return;
  }
  const jobs = state.queue.jobs.slice();
  const index = jobs.findIndex((item) => item.job_id === job.job_id);
  if (index >= 0) {
    jobs[index] = job;
  } else {
    jobs.push(job);
  }
  state.queue.jobs = jobs;
  state.queue.pending = jobs.filter((item) => item.state === "queued").length;
  state.queue.running = jobs.filter((item) => item.state === "running").length;
  const running = jobs.find((item) => item.state === "running");
  state.queue.active_job_id = running ? running.job_id : null;
  renderQueue();
  renderSites();
  if (job.kind === "benchmark" && toolsUi) {
    toolsUi.handleJobUpdated(job);
  }
}

async function loadQueue() {
  try {
    const payload = await api.getQueue();
    applyQueueSnapshot(payload);
  } catch (error) {
    showAlert(errorMessage(error), "error");
  }
}

async function loadSites() {
  try {
    const [proxyPayload, directPayload] = await Promise.all([
      api.listSites("proxy"),
      api.listSites("direct"),
    ]);
    state.sites.proxy = Array.isArray(proxyPayload.sites) ? proxyPayload.sites : [];
    state.sites.direct = Array.isArray(directPayload.sites) ? directPayload.sites : [];
    pruneState();
    renderTabs();
    renderSites();
  } catch (error) {
    showAlert(errorMessage(error), "error");
  }
}

function pruneState() {
  const known = new Set();
  for (const policy of POLICIES) {
    for (const site of state.sites[policy]) {
      known.add(site.site_key);
    }
  }
  for (const key of [...state.expanded]) {
    if (!known.has(key)) {
      state.expanded.delete(key);
      state.details.delete(key);
    }
  }
}

function selectPolicy(policy) {
  if (!POLICIES.includes(policy) || policy === state.activePolicy) {
    return;
  }
  state.activePolicy = policy;
  renderTabs();
  renderSites();
}

function renderTabs() {
  for (const policy of POLICIES) {
    const count = state.sites[policy].length;
    setText(els.counts[policy], String(count));
    const tab = els.tabs[policy];
    const active = policy === state.activePolicy;
    tab.classList.toggle("is-active", active);
    tab.setAttribute("aria-selected", active ? "true" : "false");
  }
  els.sitesPanel.setAttribute("aria-labelledby", `tab-${state.activePolicy}`);
  setText(els.sitesHeading, `${POLICY_LABELS[state.activePolicy]} sites`);
}

function renderQueue() {
  const { running, pending, accepting, jobs } = state.queue;
  let summary = "Queue is idle.";
  if (!accepting) {
    summary = "Queue is shutting down.";
  } else if (running > 0 || pending > 0) {
    summary = `${running} running, ${pending} queued.`;
  }
  setText(els.queueSummary, summary);
  setHidden(els.queueProgress, running === 0);
  clearElement(els.queueList);

  const visible = jobs.slice().reverse().slice(0, MAX_VISIBLE_QUEUE_JOBS);
  setHidden(els.queueList, visible.length === 0);
  for (const job of visible) {
    const stateToken = safeToken(job.state, "unknown");
    const kindLabel = JOB_KIND_LABELS[job.kind] || String(job.kind || "Job");
    const stateLabel = JOB_STATE_LABELS[job.state] || String(job.state || "unknown");
    const children = [
      createElement("span", { className: "queue-kind", text: kindLabel }),
      createElement("span", { className: "queue-site", text: job.site_key }),
      createElement("span", {
        className: `badge queue-state state-${stateToken}`,
        text: stateLabel,
      }),
    ];
    if (job.state === "queued" && job.position !== null && job.position !== undefined) {
      children.push(
        createElement("span", { className: "meta", text: `position ${job.position}` }),
      );
    }
    if (job.message) {
      children.push(createElement("span", { className: "queue-message", text: job.message }));
    }
    if (job.state === "queued") {
      const cancelButton = createElement("button", {
        className: "button button-small",
        text: "Cancel",
        attrs: { type: "button" },
        on: {
          click: () => {
            void cancelQueuedJob(job.job_id);
          },
        },
      });
      children.push(cancelButton);
    }
    els.queueList.append(
      createElement(
        "li",
        { className: `queue-item job-${stateToken}` },
        createElement("div", { className: "queue-row" }, children),
      ),
    );
  }
}

function renderDetails(siteKey, entry) {
  const container = createElement("div", { className: "details-body" });
  if (!entry || entry.status === "loading") {
    container.append(
      createElement("p", { className: "muted", text: "Loading site details..." }),
    );
    return container;
  }
  if (entry.status === "error") {
    container.append(
      createElement("p", {
        className: "alert alert-error inline-alert",
        text: entry.message || "Unable to load site details.",
      }),
    );
    return container;
  }

  const data = entry.data || {};
  const site = data.site || {};
  const scan = data.latest_scan;
  if (data.last_attempt_failed && site.last_error) {
    container.append(
      createElement("p", {
        className: "alert alert-error inline-alert",
        text: `Last scan failed: ${site.last_error}`,
      }),
    );
  }
  if (!scan) {
    container.append(
      createElement("p", {
        className: "muted",
        text: "No completed scan yet. Run Scan to collect routing data.",
      }),
    );
    return container;
  }

  container.append(
    createElement("p", {
      className: "meta",
      text: `Latest ${scan.mode} scan finished ${formatTime(scan.finished_at)} · ${scan.final_url}`,
    }),
  );

  const includedHosts = Array.isArray(scan.included_hosts) ? scan.included_hosts : [];
  const ips = Array.isArray(scan.ips) ? scan.ips : [];
  const sharedCdn = Array.isArray(scan.shared_cdn) ? scan.shared_cdn : [];
  const passive = Array.isArray(scan.passive_candidates) ? scan.passive_candidates : [];
  const noise = Array.isArray(scan.filtered_noise) ? scan.filtered_noise : [];
  const warnings = Array.isArray(scan.warnings) ? scan.warnings : [];

  const includedChildren = [];
  if (includedHosts.length === 0) {
    includedChildren.push(createElement("p", { className: "muted", text: "No included domains." }));
  } else {
    const list = createElement("ul", { className: "compact-list" });
    for (const host of includedHosts) {
      const item = createElement("li", {}, [
        createElement("span", { className: "hostname", text: host.hostname }),
      ]);
      if (host.category) {
        item.append(createElement("span", { className: "badge", text: host.category }));
      }
      if (host.matched_rule) {
        item.append(createElement("span", { className: "meta", text: host.matched_rule }));
      }
      list.append(item);
    }
    includedChildren.push(list);
  }
  container.append(createDetailsSection("Included domains", includedChildren));

  const ipChildren = [];
  if (ips.length === 0) {
    ipChildren.push(createElement("p", { className: "muted", text: "No resolved IP addresses." }));
  } else {
    const list = createElement("ul", { className: "compact-list" });
    for (const record of ips) {
      const item = createElement("li", {}, [
        createElement("span", { className: "hostname", text: record.address }),
      ]);
      if (record.asn) {
        const asnName = record.asn_name ? ` ${record.asn_name}` : "";
        item.append(
          createElement("span", { className: "meta", text: `AS${record.asn}${asnName}` }),
        );
      }
      if (record.bgp_prefix) {
        item.append(createElement("span", { className: "meta", text: record.bgp_prefix }));
      }
      if (record.is_shared_cdn && record.cdn) {
        item.append(
          createElement("span", {
            className: "badge badge-cdn",
            text: `Shared CDN: ${record.cdn.provider_name}`,
          }),
        );
      } else if (record.scope && record.scope !== "public") {
        item.append(createElement("span", { className: "badge", text: record.scope }));
      }
      if (Array.isArray(record.hostnames) && record.hostnames.length > 0) {
        item.append(
          createElement("span", { className: "meta", text: record.hostnames.join(", ") }),
        );
      }
      list.append(item);
    }
    ipChildren.push(list);
  }
  container.append(createDetailsSection("IPs and ASN", ipChildren));

  if (sharedCdn.length > 0) {
    const badges = createElement("div", { className: "badge-row" });
    for (const entryItem of sharedCdn) {
      badges.append(
        createElement("span", {
          className: "badge badge-cdn",
          text: `${entryItem.provider_name} · ${entryItem.address} (${entryItem.hostname})`,
        }),
      );
    }
    container.append(createDetailsSection("Shared CDN", [badges]));
  }

  if (passive.length > 0) {
    const list = createElement("ul", { className: "compact-list" });
    for (const host of passive) {
      list.append(createElement("li", { className: "muted", text: host.hostname }));
    }
    container.append(createDetailsSection("Passive candidates", [list]));
  }

  const noiseChildren = [];
  if (noise.length === 0) {
    noiseChildren.push(createElement("p", { className: "muted", text: "No filtered trackers." }));
  } else {
    const list = createElement("ul", { className: "compact-list" });
    for (const host of noise) {
      list.append(createElement("li", { className: "muted", text: host.hostname }));
    }
    noiseChildren.push(list);
  }
  container.append(createDetailsSection("Filtered noise", noiseChildren));

  const warningChildren = [];
  if (warnings.length === 0) {
    warningChildren.push(createElement("p", { className: "muted", text: "No warnings." }));
  } else {
    const list = createElement("ul", { className: "compact-list" });
    for (const warning of warnings) {
      const item = createElement("li", {}, [
        createElement("span", { className: "badge", text: warning.code }),
        createElement("span", { text: warning.message }),
      ]);
      if (warning.host || warning.address) {
        item.append(
          createElement("span", {
            className: "meta",
            text: warning.host || warning.address,
          }),
        );
      }
      list.append(item);
    }
    warningChildren.push(list);
  }
  container.append(createDetailsSection("Warnings", warningChildren));

  container.append(
    createElement("a", {
      className: "button button-small",
      text: "Open full HTML report",
      attrs: {
        href: api.reportUrl(siteKey),
        target: "_blank",
        rel: "noopener noreferrer",
      },
    }),
  );
  return container;
}

function createDetailsSection(title, children) {
  const section = createElement("section", { className: "details-section" });
  section.append(createElement("h4", { text: title }));
  appendChildren(section, children);
  return section;
}

function createSiteCard(site) {
  const siteKey = site.site_key;
  const expanded = state.expanded.has(siteKey);
  const activeJob = activeJobForSite(siteKey);
  const active = activeJob !== null;
  const otherPolicy = site.policy === "proxy" ? "direct" : "proxy";

  const toggleButton = createElement(
    "button",
    {
      className: "site-summary",
      attrs: {
        type: "button",
        "aria-expanded": expanded ? "true" : "false",
      },
      on: {
        click: () => {
          toggleSite(siteKey);
        },
      },
    },
    [
      createElement("span", { className: "site-key", text: siteKey }),
      createElement("span", { className: "site-url", text: site.url }),
    ],
  );

  const statusToken = safeToken(site.status, "unknown");
  const metaRow = createElement("div", { className: "site-meta" }, [
    createElement("span", {
      className: `badge status-badge status-${statusToken}`,
      text: site.status || "unknown",
    }),
    createElement("span", {
      className: "meta",
      text: `${Number(site.included_host_count) || 0} domains · ${Number(site.public_ip_count) || 0} IPs · ${Number(site.warning_count) || 0} warnings`,
    }),
  ]);
  if (activeJob) {
    const kindLabel = JOB_KIND_LABELS[activeJob.kind] || String(activeJob.kind || "Job");
    const stateLabel = JOB_STATE_LABELS[activeJob.state] || String(activeJob.state || "active");
    metaRow.append(
      createElement("span", {
        className: "badge badge-active",
        text: `${kindLabel}: ${stateLabel}`,
      }),
    );
  }
  if (site.last_attempt_failed) {
    metaRow.append(
      createElement("span", { className: "badge badge-error", text: "Last attempt failed" }),
    );
  }
  if (site.last_scan_at) {
    metaRow.append(
      createElement("span", {
        className: "meta",
        text: `scanned ${formatTime(site.last_scan_at)}`,
      }),
    );
  }

  const scanDisabled = active || isBusy(siteKey, "scan") || isBusy(siteKey, "interactive");
  const scanButton = createElement("button", {
    className: "button button-small",
    text: "Scan",
    attrs: { type: "button", disabled: scanDisabled },
    on: {
      click: () => {
        void enqueueSiteScan(siteKey, "scan");
      },
    },
  });
  const interactiveButton = createElement("button", {
    className: "button button-small",
    text: "Interactive scan",
    attrs: {
      type: "button",
      disabled: scanDisabled,
      "aria-describedby": "interactive-help",
      title: "Opens a visible browser window. Close the window to finish the scan.",
    },
    on: {
      click: () => {
        void enqueueSiteScan(siteKey, "interactive");
      },
    },
  });
  const moveDisabled = active || isBusy(siteKey, "move");
  const moveButton = createElement("button", {
    className: "button button-small",
    text: `Move to ${POLICY_LABELS[otherPolicy]}`,
    attrs: { type: "button", disabled: moveDisabled },
    on: {
      click: () => {
        void moveSite(site, otherPolicy);
      },
    },
  });
  const deleteDisabled = active || isBusy(siteKey, "delete");
  const deleteButton = createElement("button", {
    className: "button button-small danger",
    text: "Delete",
    attrs: { type: "button", disabled: deleteDisabled },
    on: {
      click: () => {
        void deleteSite(site);
      },
    },
  });
  const reportLink = createElement("a", {
    className: "button button-small",
    text: "Open report",
    attrs: {
      href: api.reportUrl(siteKey),
      target: "_blank",
      rel: "noopener noreferrer",
    },
  });

  const actions = createElement("div", { className: "site-actions" }, [
    scanButton,
    interactiveButton,
    moveButton,
    deleteButton,
    reportLink,
  ]);

  const header = createElement("div", { className: "site-header" }, [
    toggleButton,
    metaRow,
  ]);

  const card = createElement("article", {
    className: "site-card",
    dataset: { siteKey },
  });
  if (expanded) {
    card.classList.add("is-expanded");
  }
  if (active) {
    card.classList.add("is-active");
  }
  card.append(header, actions);

  if (activeJob) {
    const message =
      activeJob.message ||
      (activeJob.state === "running" ? "Job is running." : "Waiting in queue.");
    card.append(createElement("p", { className: "job-message", text: message }));
  } else if (site.last_error) {
    card.append(createElement("p", { className: "site-error", text: site.last_error }));
  }

  if (expanded) {
    const details = createElement("div", { className: "details" });
    details.append(renderDetails(siteKey, state.details.get(siteKey)));
    card.append(details);
  }
  return card;
}

function renderSites() {
  const sites = currentSites();
  clearElement(els.sitesList);
  setHidden(els.sitesEmpty, sites.length > 0);
  els.refreshButton.disabled = sites.length === 0 || state.refreshing;
  if (state.refreshing) {
    els.refreshButton.textContent = "Refreshing...";
  } else {
    els.refreshButton.textContent = "Refresh";
  }
  for (const site of sites) {
    els.sitesList.append(createSiteCard(site));
  }
}

function toggleSite(siteKey) {
  if (state.expanded.has(siteKey)) {
    state.expanded.delete(siteKey);
    renderSites();
    return;
  }
  state.expanded.add(siteKey);
  const existing = state.details.get(siteKey);
  renderSites();
  if (!existing || existing.status === "error") {
    void loadDetails(siteKey, { force: true });
  }
}

async function loadDetails(siteKey, { force = false } = {}) {
  const existing = state.details.get(siteKey);
  if (!force && existing && existing.status === "ready") {
    return;
  }
  state.details.set(siteKey, { status: "loading" });
  if (state.expanded.has(siteKey)) {
    renderSites();
  }
  try {
    const data = await api.getSite(siteKey);
    state.details.set(siteKey, { status: "ready", data });
  } catch (error) {
    state.details.set(siteKey, { status: "error", message: errorMessage(error) });
  }
  if (state.expanded.has(siteKey)) {
    renderSites();
  }
}

function renderCheckResult(check) {
  const normalized = `${check.normalized_url} · key: ${check.site_key}`;
  if (check.exists) {
    const policyLabel = POLICY_LABELS[check.existing_policy] || check.existing_policy || "unknown";
    showAddFeedback(`${normalized}. Already exists in ${policyLabel} policy.`, "error");
    return;
  }
  showAddFeedback(
    `${normalized}. Will be added to ${POLICY_LABELS[state.activePolicy]} policy.`,
    "info",
  );
}

async function runUrlCheck(url) {
  const sequence = ++state.checkSequence;
  try {
    const check = await api.checkSite(url);
    if (sequence !== state.checkSequence) {
      return null;
    }
    renderCheckResult(check);
    return check;
  } catch (error) {
    if (sequence !== state.checkSequence) {
      return null;
    }
    showAddFeedback(errorMessage(error), "error");
    return null;
  }
}

function scheduleUrlCheck() {
  if (state.checkTimer !== null) {
    window.clearTimeout(state.checkTimer);
    state.checkTimer = null;
  }
  const value = els.urlInput.value.trim();
  if (!value) {
    state.checkSequence += 1;
    showAddFeedback("", "info");
    return;
  }
  state.checkTimer = window.setTimeout(() => {
    state.checkTimer = null;
    void runUrlCheck(value);
  }, 300);
}

function setAddBusy(busy) {
  els.addButton.disabled = busy;
  els.addButton.textContent = busy ? "Adding..." : "Add";
  els.urlInput.setAttribute("aria-busy", busy ? "true" : "false");
}

async function handleAddSubmit(event) {
  event.preventDefault();
  if (state.checkTimer !== null) {
    window.clearTimeout(state.checkTimer);
    state.checkTimer = null;
  }
  const rawUrl = els.urlInput.value.trim();
  if (!rawUrl) {
    showAddFeedback("Enter a site URL.", "error");
    els.urlInput.focus();
    return;
  }
  setAddBusy(true);
  const sequence = ++state.checkSequence;
  try {
    const check = await api.checkSite(rawUrl);
    if (sequence === state.checkSequence) {
      renderCheckResult(check);
    }
    if (check.exists) {
      const policyLabel =
        POLICY_LABELS[check.existing_policy] || check.existing_policy || "unknown";
      showAddFeedback(
        `${check.normalized_url} · key: ${check.site_key}. Already exists in ${policyLabel} policy.`,
        "error",
      );
      return;
    }
    const created = await api.addSite(check.normalized_url, state.activePolicy);
    state.checkSequence += 1;
    els.urlInput.value = "";
    const addedKey = created && created.site ? created.site.site_key : check.site_key;
    showAddFeedback(
      `Added ${addedKey} to ${POLICY_LABELS[state.activePolicy]} policy.`,
      "success",
    );
    await loadSites();
  } catch (error) {
    if (error instanceof api.ApiError && error.code === "site_exists") {
      try {
        const check = await api.checkSite(rawUrl);
        const policyLabel =
          POLICY_LABELS[check.existing_policy] || check.existing_policy || "unknown";
        showAddFeedback(
          `${check.normalized_url} · key: ${check.site_key}. Already exists in ${policyLabel} policy.`,
          "error",
        );
      } catch (checkError) {
        showAddFeedback(errorMessage(checkError), "error");
      }
    } else {
      showAddFeedback(errorMessage(error), "error");
    }
  } finally {
    setAddBusy(false);
  }
}

async function enqueueSiteScan(siteKey, mode) {
  const action = mode === "interactive" ? "interactive" : "scan";
  setActionBusy(siteKey, action, true);
  try {
    const result =
      action === "interactive"
        ? await api.enqueueInteractive(siteKey)
        : await api.enqueueScan(siteKey);
    if (result && result.job) {
      applyJobUpdate(result.job);
    }
    if (action === "interactive") {
      showAlert(
        "Interactive scan queued. A visible browser window will open; close it to finish the scan.",
        "info",
      );
    }
    await loadQueue();
  } catch (error) {
    if (error instanceof api.ApiError && error.code === "job_already_active") {
      showAlert("A scan for this site is already active.", "error");
      await loadQueue();
    } else {
      showAlert(errorMessage(error), "error");
    }
  } finally {
    setActionBusy(siteKey, action, false);
  }
}

async function moveSite(site, targetPolicy) {
  const siteKey = site.site_key;
  setActionBusy(siteKey, "move", true);
  try {
    await api.setSitePolicy(siteKey, targetPolicy);
    showAlert(`Moved ${siteKey} to ${POLICY_LABELS[targetPolicy]} policy.`, "success");
    await loadSites();
  } catch (error) {
    showAlert(errorMessage(error), "error");
  } finally {
    setActionBusy(siteKey, "move", false);
  }
}

async function deleteSite(site) {
  const siteKey = site.site_key;
  const confirmed = window.confirm(`Remove ${siteKey} from the library?`);
  if (!confirmed) {
    return;
  }
  setActionBusy(siteKey, "delete", true);
  try {
    await api.deleteSite(siteKey);
    state.expanded.delete(siteKey);
    state.details.delete(siteKey);
    showAlert(`Removed ${siteKey}.`, "success");
    await loadSites();
  } catch (error) {
    showAlert(errorMessage(error), "error");
  } finally {
    setActionBusy(siteKey, "delete", false);
  }
}

async function handleRefresh() {
  const sites = currentSites();
  if (sites.length === 0 || state.refreshing) {
    return;
  }
  state.refreshing = true;
  renderSites();
  try {
    const result = await api.enqueueRefresh(sites.map((site) => site.site_key));
    const queued = Array.isArray(result.jobs) ? result.jobs.length : 0;
    const skipped = Array.isArray(result.skipped) ? result.skipped.length : 0;
    let message = `Refresh queued for ${queued} site${queued === 1 ? "" : "s"} in ${POLICY_LABELS[state.activePolicy]}.`;
    if (skipped > 0) {
      message += ` ${skipped} skipped because a job is already active.`;
    }
    showAlert(message, "info");
    for (const job of result.jobs || []) {
      applyJobUpdate(job);
    }
    await loadQueue();
  } catch (error) {
    showAlert(errorMessage(error), "error");
  } finally {
    state.refreshing = false;
    renderSites();
  }
}

async function cancelQueuedJob(jobId) {
  try {
    const result = await api.cancelJob(jobId);
    if (result && result.job) {
      applyJobUpdate(result.job);
    }
    await loadQueue();
  } catch (error) {
    showAlert(errorMessage(error), "error");
  }
}

function scheduleSiteUpdate(payload) {
  const changedKey = payload && typeof payload.site_key === "string" ? payload.site_key : null;
  if (state.siteReloadTimer !== null) {
    window.clearTimeout(state.siteReloadTimer);
  }
  state.siteReloadTimer = window.setTimeout(() => {
    state.siteReloadTimer = null;
    void reloadAfterSiteEvent(changedKey);
  }, 80);
}

async function reloadAfterSiteEvent(changedKey) {
  await loadSites();
  for (const key of [...state.expanded]) {
    if (key === changedKey || state.details.has(key)) {
      await loadDetails(key, { force: true });
    }
  }
}

async function reloadAfterStateEvent() {
  await Promise.all([loadSites(), loadQueue()]);
  if (toolsUi) {
    toolsUi.refreshVisible();
  }
}

function connectEvents() {
  state.stream = connectEventStream({
    onStatus: setConnectionStatus,
    onSnapshot: applyQueueSnapshot,
    onQueue: applyQueueSnapshot,
    onJob: applyJobUpdate,
    onSiteUpdated: scheduleSiteUpdate,
    onBenchmarkProgress: (payload) => {
      if (toolsUi) {
        toolsUi.handleBenchmarkProgress(payload);
      }
    },
    onStateUpdated: () => {
      void reloadAfterStateEvent();
    },
    onHeartbeat: () => setConnectionStatus("connected"),
  });
}

function bindEvents() {
  els.tabs.proxy.addEventListener("click", () => selectPolicy("proxy"));
  els.tabs.direct.addEventListener("click", () => selectPolicy("direct"));
  els.addForm.addEventListener("submit", (event) => {
    void handleAddSubmit(event);
  });
  els.urlInput.addEventListener("input", scheduleUrlCheck);
  els.refreshButton.addEventListener("click", () => {
    void handleRefresh();
  });
  window.addEventListener("beforeunload", () => {
    if (state.stream) {
      state.stream.close();
    }
  });
}

async function start() {
  els.connectionStatus = byId("connection-status");
  els.connectionLabel = byId("connection-label");
  els.globalAlert = byId("global-alert");
  els.tabs = { proxy: byId("tab-proxy"), direct: byId("tab-direct") };
  els.counts = { proxy: byId("count-proxy"), direct: byId("count-direct") };
  els.addForm = byId("add-form");
  els.urlInput = byId("site-url");
  els.addButton = byId("add-button");
  els.addFeedback = byId("add-feedback");
  els.queueSummary = byId("queue-summary");
  els.queueProgress = byId("queue-progress");
  els.queueList = byId("queue-list");
  els.sitesPanel = byId("sites-panel");
  els.sitesHeading = byId("sites-heading");
  els.sitesEmpty = byId("sites-empty");
  els.sitesList = byId("sites-list");
  els.refreshButton = byId("refresh-button");

  toolsUi = initToolsUi({
    onLibraryChanged: async () => {
      await loadSites();
    },
    onStateRestored: async () => {
      await Promise.all([loadSites(), loadQueue()]);
      if (toolsUi) {
        toolsUi.refreshVisible();
      }
    },
    onBenchmarkQueued: (job) => {
      applyJobUpdate(job);
    },
  });
  initExportUi({
    onAfterCommit: async () => {
      await Promise.all([loadSites(), loadQueue()]);
      if (toolsUi) {
        toolsUi.refreshVisible();
      }
    },
  });

  bindEvents();
  setConnectionStatus("connecting");
  renderTabs();
  renderSites();
  renderQueue();

  try {
    await api.initializeSession();
  } catch (error) {
    showAlert(errorMessage(error), "error");
  }
  await Promise.all([loadSites(), loadQueue()]);
  connectEvents();
}

void start();
