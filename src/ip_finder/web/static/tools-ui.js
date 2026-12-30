import * as api from "./api.js";
import {
  clearElement,
  createElement,
  downloadBlob,
  setHidden,
  setText,
} from "./dom.js";

const BENCHMARK_STATE_LABELS = {
  queued: "Queued",
  running: "Running",
  succeeded: "Succeeded",
  failed: "Failed",
  cancelled: "Cancelled",
};

const CONFIG_LABELS = {
  schema_version: "Schema version",
  mode: "Mode",
  paths: "Paths",
  proxy_configured: "Proxy configured",
  rulesets_dir: "Rulesets directory",
  capture: "Capture",
  dns: "DNS",
  asn: "ASN",
  export: "Export",
};

function byId(id) {
  const node = document.getElementById(id);
  if (node === null) {
    throw new Error(`Missing element #${id}`);
  }
  return node;
}

function errorMessage(error) {
  if (error && typeof error.message === "string" && error.message) {
    return error.message;
  }
  return "Unexpected error.";
}

function setMessage(node, message, kind = "info") {
  setText(node, message);
  const token = kind === "error" ? "error" : kind === "success" ? "success" : "info";
  node.className = `feedback feedback-${token}`;
  setHidden(node, !message);
}

export function initToolsUi({
  onLibraryChanged,
  onStateRestored,
  onBenchmarkQueued,
} = {}) {
  const els = {
    openButton: byId("tools-open"),
    modal: byId("tools-modal"),
    dialog: byId("tools-dialog"),
    closeButton: byId("tools-close"),
    feedback: byId("tools-feedback"),
    libraryExportButton: byId("library-export-button"),
    libraryImportFile: byId("library-import-file"),
    libraryImportButton: byId("library-import-button"),
    libraryImportResult: byId("library-import-result"),
    backupButton: byId("backup-button"),
    restoreFile: byId("restore-file"),
    restoreConfirm: byId("restore-confirm"),
    restoreButton: byId("restore-button"),
    restoreResult: byId("restore-result"),
    benchmarkStatus: byId("benchmark-status"),
    benchmarkProgressLabel: byId("benchmark-progress-label"),
    benchmarkProgress: byId("benchmark-progress"),
    benchmarkRunButton: byId("benchmark-run-button"),
    benchmarkJob: byId("benchmark-job"),
    benchmarkError: byId("benchmark-error"),
    benchmarkResult: byId("benchmark-result"),
    benchmarkReportLink: byId("benchmark-report-link"),
    benchmarkDownloadReport: byId("benchmark-download-report"),
    benchmarkDownloadSummary: byId("benchmark-download-summary"),
    configRefreshButton: byId("config-refresh-button"),
    configContent: byId("config-content"),
  };

  const state = {
    open: false,
    lastFocused: null,
    config: { loading: false, data: null, error: "" },
    benchmark: {
      loading: false,
      starting: false,
      data: null,
      error: "",
      progress: null,
    },
    sequences: { config: 0, benchmark: 0 },
  };

  function showToolsFeedback(message, kind = "info") {
    setMessage(els.feedback, message, kind);
  }

  function isOpen() {
    return state.open;
  }

  function focusableElements() {
    return Array.from(
      els.dialog.querySelectorAll(
        'button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])',
      ),
    ).filter((node) => {
      if (node.disabled || node.hidden) {
        return false;
      }
      if (node.closest("[hidden]")) {
        return false;
      }
      return node.getClientRects().length > 0;
    });
  }

  function handleDialogKeydown(event) {
    if (event.key !== "Tab") {
      return;
    }
    const focusable = focusableElements();
    if (focusable.length === 0) {
      event.preventDefault();
      els.dialog.focus();
      return;
    }
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  function open() {
    if (state.open) {
      return;
    }
    state.open = true;
    state.lastFocused = document.activeElement;
    setHidden(els.modal, false);
    els.closeButton.focus();
    void Promise.all([loadConfig(), loadBenchmark()]);
  }

  function close() {
    if (!state.open) {
      return;
    }
    state.open = false;
    setHidden(els.modal, true);
    const target = state.lastFocused;
    state.lastFocused = null;
    if (target && typeof target.focus === "function") {
      target.focus();
    }
  }

  async function loadConfig() {
    const sequence = ++state.sequences.config;
    state.config.loading = true;
    renderConfig();
    try {
      const data = await api.getConfig();
      if (sequence !== state.sequences.config) {
        return;
      }
      state.config.data = data;
      state.config.error = "";
    } catch (error) {
      if (sequence !== state.sequences.config) {
        return;
      }
      state.config.data = null;
      state.config.error = errorMessage(error);
    } finally {
      if (sequence === state.sequences.config) {
        state.config.loading = false;
        renderConfig();
      }
    }
  }

  function renderConfig() {
    clearElement(els.configContent);
    if (state.config.loading && !state.config.data) {
      els.configContent.append(
        createElement("p", { className: "muted", text: "Loading configuration..." }),
      );
      return;
    }
    if (state.config.error) {
      els.configContent.append(
        createElement("p", {
          className: "alert alert-error inline-alert",
          text: state.config.error,
        }),
      );
      return;
    }
    const data = state.config.data;
    if (!data || typeof data !== "object") {
      els.configContent.append(
        createElement("p", { className: "muted", text: "Configuration is unavailable." }),
      );
      return;
    }
    const list = createElement("dl", { className: "config-list" });
    for (const [key, value] of Object.entries(data)) {
      const label = CONFIG_LABELS[key] || key;
      list.append(createElement("dt", { text: label }));
      const dd = createElement("dd");
      if (value === null || value === undefined) {
        dd.append(createElement("span", { className: "muted", text: "not set" }));
      } else if (typeof value === "object") {
        dd.append(
          createElement("pre", {
            className: "code-block compact-code",
            text: JSON.stringify(value, null, 2),
          }),
        );
      } else {
        dd.append(createElement("span", { className: "hostname", text: String(value) }));
      }
      list.append(dd);
    }
    els.configContent.append(list);
  }

  async function handleLibraryExport() {
    const button = els.libraryExportButton;
    button.disabled = true;
    button.textContent = "Downloading...";
    try {
      const blob = await api.downloadBlob(api.libraryExportUrl());
      downloadBlob(blob, "ip-finder-library.json");
      setMessage(els.libraryImportResult, "Library JSON downloaded.", "success");
    } catch (error) {
      setMessage(els.libraryImportResult, errorMessage(error), "error");
    } finally {
      button.disabled = false;
      button.textContent = "Download library JSON";
    }
  }

  async function handleLibraryImport() {
    const file = els.libraryImportFile.files && els.libraryImportFile.files[0];
    if (!file) {
      setMessage(els.libraryImportResult, "Choose a library JSON file first.", "error");
      return;
    }
    const button = els.libraryImportButton;
    button.disabled = true;
    button.textContent = "Importing...";
    try {
      const report = await api.importLibrary(file);
      const added = Array.isArray(report?.added) ? report.added : [];
      const alreadyPresent = Array.isArray(report?.already_present)
        ? report.already_present
        : [];
      const mismatches = Array.isArray(report?.policy_mismatches)
        ? report.policy_mismatches
        : [];
      const lines = [
        `Imported library: ${added.length} added, ${alreadyPresent.length} already present, ${mismatches.length} policy mismatches.`,
      ];
      if (added.length > 0) {
        lines.push(`Added: ${added.join(", ")}`);
      }
      if (mismatches.length > 0) {
        lines.push(
          `Policy mismatches: ${mismatches
            .map((item) => `${item.site_key} (existing ${item.existing}, incoming ${item.incoming})`)
            .join("; ")}`,
        );
      }
      setMessage(els.libraryImportResult, lines.join("\n"), "success");
      els.libraryImportFile.value = "";
      if (typeof onLibraryChanged === "function") {
        await onLibraryChanged();
      }
    } catch (error) {
      setMessage(els.libraryImportResult, errorMessage(error), "error");
    } finally {
      button.disabled = false;
      button.textContent = "Import library";
    }
  }

  async function handleBackup() {
    const button = els.backupButton;
    button.disabled = true;
    button.textContent = "Preparing backup...";
    try {
      const blob = await api.downloadBlob(api.backupUrl());
      downloadBlob(blob, "ip-finder-backup.sqlite");
      setMessage(els.restoreResult, "SQLite backup downloaded.", "success");
    } catch (error) {
      setMessage(els.restoreResult, errorMessage(error), "error");
    } finally {
      button.disabled = false;
      button.textContent = "Download SQLite backup";
    }
  }

  async function handleRestore() {
    const file = els.restoreFile.files && els.restoreFile.files[0];
    if (!file) {
      setMessage(els.restoreResult, "Choose a SQLite backup file first.", "error");
      return;
    }
    if (!els.restoreConfirm.checked) {
      setMessage(
        els.restoreResult,
        "Confirm that restoring replaces the current database before continuing.",
        "error",
      );
      return;
    }
    const confirmed = window.confirm(
      "Restore this SQLite backup? The current database will be replaced. This cannot be undone.",
    );
    if (!confirmed) {
      return;
    }
    const button = els.restoreButton;
    button.disabled = true;
    button.textContent = "Restoring...";
    try {
      await api.restoreDatabase(file, { force: true });
      els.restoreConfirm.checked = false;
      els.restoreFile.value = "";
      setMessage(els.restoreResult, "Database restored.", "success");
      if (typeof onStateRestored === "function") {
        await onStateRestored();
      }
    } catch (error) {
      setMessage(els.restoreResult, errorMessage(error), "error");
    } finally {
      button.disabled = false;
      button.textContent = "Restore database";
    }
  }

  async function loadBenchmark() {
    const sequence = ++state.sequences.benchmark;
    state.benchmark.loading = true;
    renderBenchmark();
    try {
      const data = await api.getBenchmark();
      if (sequence !== state.sequences.benchmark) {
        return;
      }
      state.benchmark.data = data;
      state.benchmark.error = "";
    } catch (error) {
      if (sequence !== state.sequences.benchmark) {
        return;
      }
      state.benchmark.data = null;
      state.benchmark.error = errorMessage(error);
    } finally {
      if (sequence === state.sequences.benchmark) {
        state.benchmark.loading = false;
        renderBenchmark();
      }
    }
  }

  function activeBenchmarkJob(job) {
    return job && (job.state === "queued" || job.state === "running");
  }

  function renderBenchmark() {
    const { loading, starting, data, error, progress } = state.benchmark;
    const available = Boolean(data && data.available);
    const job = data && data.job ? data.job : null;
    const result = data && data.result ? data.result : null;
    const activeJob = activeBenchmarkJob(job);

    if (loading && !data) {
      setMessage(els.benchmarkStatus, "Loading benchmark status...", "info");
    } else if (error) {
      setMessage(els.benchmarkStatus, "Benchmark status is unavailable.", "error");
    } else if (data) {
      if (available) {
        const sites = Number(data.sites) || 0;
        setMessage(
          els.benchmarkStatus,
          `Available · ${sites} site${sites === 1 ? "" : "s"} configured.`,
          "info",
        );
      } else {
        setMessage(els.benchmarkStatus, "Benchmark is unavailable.", "info");
      }
    } else {
      setMessage(els.benchmarkStatus, "", "info");
    }
    setMessage(els.benchmarkError, error || (data && !available ? data.reason || "" : ""), "info");

    els.benchmarkRunButton.disabled = !available || activeJob || starting || loading;
    if (starting) {
      els.benchmarkRunButton.textContent = "Starting...";
    } else if (activeJob) {
      els.benchmarkRunButton.textContent = "Benchmark active";
    } else {
      els.benchmarkRunButton.textContent = "Run benchmark";
    }

    if (job) {
      const stateLabel = BENCHMARK_STATE_LABELS[job.state] || String(job.state || "unknown");
      const parts = [`Latest benchmark job: ${stateLabel}`];
      if (job.message) {
        parts.push(job.message);
      }
      const kind = job.state === "failed" ? "error" : job.state === "succeeded" ? "success" : "info";
      setMessage(els.benchmarkJob, parts.join(" — "), kind);
    } else {
      setMessage(els.benchmarkJob, "", "info");
    }

    if (activeJob) {
      const progressMessage =
        progress && progress.job_id === job.job_id && progress.message
          ? progress.message
          : job.message || (job.state === "queued" ? "Waiting in queue." : "Benchmark is running.");
      const stateLabel = BENCHMARK_STATE_LABELS[job.state] || String(job.state || "active");
      setText(els.benchmarkProgressLabel, `${stateLabel}: ${progressMessage}`);
      setHidden(els.benchmarkProgressLabel, false);
      setHidden(els.benchmarkProgress, false);
    } else {
      setText(els.benchmarkProgressLabel, "");
      setHidden(els.benchmarkProgressLabel, true);
      setHidden(els.benchmarkProgress, true);
    }

    const hasResult = Boolean(result && job && job.state === "succeeded");
    setHidden(els.benchmarkResult, !hasResult);
    if (hasResult) {
      els.benchmarkReportLink.setAttribute(
        "href",
        result.report_url || api.benchmarkReportUrl(),
      );
    }
  }

  function latestResult() {
    const data = state.benchmark.data;
    if (!data || !data.result) {
      return null;
    }
    return data.result;
  }

  async function handleBenchmarkRun() {
    if (state.benchmark.starting) {
      return;
    }
    state.benchmark.starting = true;
    renderBenchmark();
    try {
      const response = await api.runBenchmark();
      state.benchmark.progress = null;
      if (response && response.job && typeof onBenchmarkQueued === "function") {
        onBenchmarkQueued(response.job);
      }
      showToolsFeedback("Benchmark queued.", "info");
      await loadBenchmark();
    } catch (error) {
      showToolsFeedback(errorMessage(error), "error");
      await loadBenchmark();
    } finally {
      state.benchmark.starting = false;
      renderBenchmark();
    }
  }

  async function downloadBenchmarkArtifact(kind) {
    const result = latestResult();
    if (!result) {
      showToolsFeedback("Run a benchmark before downloading artifacts.", "error");
      return;
    }
    const isReport = kind === "report";
    const path = isReport
      ? result.report_url || api.benchmarkReportUrl()
      : result.summary_url || api.benchmarkSummaryUrl();
    const filename = isReport
      ? result.html_filename || "benchmark-report.html"
      : result.summary_filename || "benchmark-summary.json";
    try {
      const blob = await api.downloadBlob(path);
      downloadBlob(blob, filename);
      showToolsFeedback(`Downloaded ${filename}.`, "success");
    } catch (error) {
      showToolsFeedback(errorMessage(error), "error");
    }
  }

  function handleBenchmarkProgress(payload) {
    if (!payload || typeof payload.job_id !== "string") {
      return;
    }
    state.benchmark.progress = {
      job_id: payload.job_id,
      message: typeof payload.message === "string" ? payload.message : "",
    };
    if (state.open) {
      renderBenchmark();
    }
  }

  function handleJobUpdated(job) {
    if (job && job.kind === "benchmark" && state.open) {
      void loadBenchmark();
    }
  }

  function refreshVisible() {
    if (!state.open) {
      return;
    }
    void Promise.all([loadConfig(), loadBenchmark()]);
  }

  els.openButton.addEventListener("click", open);
  els.closeButton.addEventListener("click", close);
  els.modal.addEventListener("click", (event) => {
    if (event.target === els.modal) {
      close();
    }
  });
  els.dialog.addEventListener("keydown", handleDialogKeydown);
  document.addEventListener("keydown", (event) => {
    if (state.open && event.key === "Escape") {
      event.preventDefault();
      close();
    }
  });
  els.libraryExportButton.addEventListener("click", () => {
    void handleLibraryExport();
  });
  els.libraryImportButton.addEventListener("click", () => {
    void handleLibraryImport();
  });
  els.backupButton.addEventListener("click", () => {
    void handleBackup();
  });
  els.restoreButton.addEventListener("click", () => {
    void handleRestore();
  });
  els.benchmarkRunButton.addEventListener("click", () => {
    void handleBenchmarkRun();
  });
  els.benchmarkDownloadReport.addEventListener("click", () => {
    void downloadBenchmarkArtifact("report");
  });
  els.benchmarkDownloadSummary.addEventListener("click", () => {
    void downloadBenchmarkArtifact("summary");
  });
  els.configRefreshButton.addEventListener("click", () => {
    void loadConfig();
  });

  renderConfig();
  renderBenchmark();

  return {
    open,
    close,
    isOpen,
    refreshVisible,
    handleBenchmarkProgress,
    handleJobUpdated,
  };
}
