import * as api from "./api.js";
import {
  clearElement,
  createElement,
  downloadBlob,
  setHidden,
  setText,
} from "./dom.js";

const COMBINED_EXPORTERS = new Set(["clash"]);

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

function artifactFilename(relativeName) {
  const parts = String(relativeName || "export.txt").split("/");
  const name = parts[parts.length - 1];
  return name || "export.txt";
}

export function initExportUi({ onAfterCommit } = {}) {
  const els = {
    form: byId("export-form"),
    exporter: byId("export-exporter"),
    policy: byId("export-policy"),
    mode: byId("export-mode"),
    layout: byId("export-layout"),
    overlap: byId("export-overlap"),
    proxyGroup: byId("export-proxy-group"),
    includePassive: byId("export-include-passive"),
    includeBgpPrefixes: byId("export-include-bgp-prefixes"),
    forceSharedCdn: byId("export-force-shared-cdn"),
    previewButton: byId("export-preview-button"),
    feedback: byId("export-feedback"),
    modeNote: byId("export-mode-note"),
    preview: byId("export-preview"),
    previewMeta: byId("export-preview-meta"),
    warningsSection: byId("export-warnings-section"),
    warnings: byId("export-warnings"),
    warningsEmpty: byId("export-warnings-empty"),
    artifactActions: byId("export-artifact-actions"),
    artifactTabs: byId("export-artifact-tabs"),
    artifactsEmpty: byId("export-artifacts-empty"),
    artifactContent: byId("export-artifact-content"),
    copyButton: byId("export-copy-button"),
    downloadButton: byId("export-download-button"),
    commitArea: byId("export-commit-area"),
    commitButton: byId("export-commit-button"),
  };

  const state = {
    preview: null,
    previewRequest: null,
    activeArtifactIndex: 0,
    previewLoading: false,
    committing: false,
    stale: false,
  };

  function showFeedback(message, kind = "info") {
    setText(els.feedback, message);
    els.feedback.className = `feedback feedback-${kind === "error" ? "error" : kind === "success" ? "success" : "info"}`;
    setHidden(els.feedback, !message);
  }

  function combinedOption() {
    return Array.from(els.layout.options).find((option) => option.value === "combined") || null;
  }

  function combinedAllowed() {
    return COMBINED_EXPORTERS.has(els.exporter.value) && els.policy.value === "all";
  }

  function updateAvailability() {
    const option = combinedOption();
    const allowed = combinedAllowed();
    if (option !== null) {
      option.disabled = !allowed;
    }
    if (!allowed && els.layout.value === "combined") {
      els.layout.value = "split";
    }
    const groupEnabled = els.exporter.value === "clash";
    els.proxyGroup.disabled = !groupEnabled;
    updateModeNote();
  }

  function updateModeNote() {
    if (els.mode.value === "diff") {
      setText(
        els.modeNote,
        "Diff mode shows only new rules. Commit diff state moves the diff baseline for this exporter, policy and site set after review.",
      );
    } else {
      setText(
        els.modeNote,
        "All mode previews the full deduplicated rule set. Preview, Copy and Download never change the stored diff state.",
      );
    }
  }

  function renderCommitArea() {
    const diffMode = els.mode.value === "diff";
    setHidden(els.commitArea, !diffMode);
    const ready = Boolean(state.preview) && !state.stale && !state.previewLoading && !state.committing;
    els.commitButton.disabled = !ready;
    els.commitButton.textContent = state.committing ? "Committing..." : "Commit diff state";
    els.commitButton.classList.toggle("is-ready", ready);
  }

  function collectPayload() {
    if (els.layout.value === "combined" && !combinedAllowed()) {
      showFeedback("Combined layout requires the clash exporter and policy all.", "error");
      return null;
    }
    const rawGroup = els.proxyGroup.value.trim();
    const proxyGroup = els.exporter.value === "clash" && rawGroup ? rawGroup : null;
    if (proxyGroup && /[,\r\n]/.test(proxyGroup)) {
      showFeedback("Proxy group must not contain commas or newlines.", "error");
      return null;
    }
    return {
      exporter: els.exporter.value,
      policy: els.policy.value,
      mode: els.mode.value,
      layout: els.layout.value,
      overlap: els.overlap.value,
      proxy_group: proxyGroup,
      include_passive: els.includePassive.checked,
      include_bgp_prefixes: els.includeBgpPrefixes.checked,
      force_shared_cdn: els.forceSharedCdn.checked,
    };
  }

  function setPreviewLoading(busy) {
    state.previewLoading = busy;
    els.previewButton.disabled = busy;
    els.previewButton.textContent = busy ? "Previewing..." : "Preview export";
    renderCommitArea();
  }

  function invalidatePreview() {
    const hadPreview = state.preview !== null || state.stale;
    state.preview = null;
    state.previewRequest = null;
    state.activeArtifactIndex = 0;
    state.stale = false;
    setHidden(els.preview, true);
    clearElement(els.warnings);
    clearElement(els.artifactTabs);
    setText(els.artifactContent, "");
    renderCommitArea();
    if (hadPreview) {
      showFeedback("Settings changed. Run Preview again.", "info");
    }
  }

  function handleFormChanged() {
    updateAvailability();
    invalidatePreview();
  }

  function selectArtifact(index) {
    if (!state.preview) {
      return;
    }
    const artifacts = Array.isArray(state.preview.artifacts) ? state.preview.artifacts : [];
    if (index < 0 || index >= artifacts.length) {
      return;
    }
    state.activeArtifactIndex = index;
    renderArtifactTabs();
    renderArtifactContent();
  }

  function renderArtifactTabs() {
    const artifacts = Array.isArray(state.preview?.artifacts) ? state.preview.artifacts : [];
    clearElement(els.artifactTabs);
    setHidden(els.artifactsEmpty, artifacts.length > 0);
    setHidden(els.artifactActions, artifacts.length === 0);
    artifacts.forEach((artifact, index) => {
      const active = index === state.activeArtifactIndex;
      const button = createElement("button", {
        className: `artifact-tab${active ? " is-active" : ""}`,
        text: artifact.relative_name,
        attrs: {
          type: "button",
          role: "tab",
          "aria-selected": active ? "true" : "false",
          tabindex: active ? "0" : "-1",
        },
        on: {
          click: () => {
            selectArtifact(index);
          },
        },
      });
      els.artifactTabs.append(button);
    });
  }

  function renderArtifactContent() {
    const artifacts = Array.isArray(state.preview?.artifacts) ? state.preview.artifacts : [];
    const artifact = artifacts[state.activeArtifactIndex] || null;
    if (!artifact) {
      setText(els.artifactContent, "");
      setHidden(els.artifactContent, true);
      return;
    }
    setHidden(els.artifactContent, false);
    setText(els.artifactContent, artifact.content || "");
  }

  function renderWarnings() {
    const warnings = Array.isArray(state.preview?.warnings) ? state.preview.warnings : [];
    clearElement(els.warnings);
    setHidden(els.warningsEmpty, warnings.length > 0);
    setHidden(els.warningsSection, false);
    for (const warning of warnings) {
      const item = createElement("li", {}, [
        createElement("span", { className: "badge", text: warning.code || "warning" }),
        createElement("span", { text: warning.message || "" }),
      ]);
      if (warning.rule) {
        item.append(createElement("span", { className: "meta", text: warning.rule }));
      }
      els.warnings.append(item);
    }
  }

  function renderPreview() {
    if (!state.preview) {
      setHidden(els.preview, true);
      renderCommitArea();
      return;
    }
    const artifacts = Array.isArray(state.preview.artifacts) ? state.preview.artifacts : [];
    const removed = Array.isArray(state.preview.removed) ? state.preview.removed : [];
    const fingerprint = String(state.preview.fingerprint || "");
    const shortFingerprint = fingerprint ? fingerprint.slice(0, 12) : "unknown";
    setText(
      els.previewMeta,
      `${artifacts.length} file${artifacts.length === 1 ? "" : "s"} · ${removed.length} removed · fingerprint ${shortFingerprint}`,
    );
    renderWarnings();
    renderArtifactTabs();
    renderArtifactContent();
    setHidden(els.preview, false);
    renderCommitArea();
  }

  async function runPreview({ successMessage = "" } = {}) {
    if (state.previewLoading) {
      return;
    }
    const payload = collectPayload();
    if (payload === null) {
      return;
    }
    setPreviewLoading(true);
    try {
      const preview = await api.previewExport(payload);
      state.preview = preview;
      state.previewRequest = payload;
      state.activeArtifactIndex = 0;
      state.stale = false;
      renderPreview();
      showFeedback(successMessage || "Preview generated.", successMessage ? "success" : "info");
    } catch (error) {
      state.preview = null;
      state.previewRequest = null;
      state.stale = false;
      setHidden(els.preview, true);
      showFeedback(errorMessage(error), "error");
    } finally {
      setPreviewLoading(false);
      renderCommitArea();
    }
  }

  function handleFormSubmit(event) {
    event.preventDefault();
    void runPreview();
  }

  async function handleCopy() {
    const artifacts = Array.isArray(state.preview?.artifacts) ? state.preview.artifacts : [];
    const artifact = artifacts[state.activeArtifactIndex];
    if (!artifact) {
      return;
    }
    if (!navigator.clipboard || typeof navigator.clipboard.writeText !== "function") {
      showFeedback("Clipboard is unavailable in this browser.", "error");
      return;
    }
    try {
      await navigator.clipboard.writeText(artifact.content || "");
      showFeedback(`Copied ${artifact.relative_name}.`, "success");
    } catch {
      showFeedback("Unable to copy this file to the clipboard.", "error");
    }
  }

  function handleDownload() {
    const artifacts = Array.isArray(state.preview?.artifacts) ? state.preview.artifacts : [];
    const artifact = artifacts[state.activeArtifactIndex];
    if (!artifact) {
      return;
    }
    const blob = new Blob([artifact.content || ""], { type: "text/plain;charset=utf-8" });
    downloadBlob(blob, artifactFilename(artifact.relative_name));
    showFeedback(`Downloaded ${artifact.relative_name}.`, "success");
  }

  async function handleCommit() {
    if (!state.preview || state.previewLoading || state.committing || els.mode.value !== "diff") {
      return;
    }
    if (state.stale) {
      showFeedback("Preview is stale. Run Preview again before committing.", "error");
      return;
    }
    const payload = state.previewRequest || collectPayload();
    if (payload === null) {
      return;
    }
    const confirmed = window.confirm(
      "Commit diff state? This moves the diff baseline for the current exporter, policy and site set. Preview and downloads do not change it.",
    );
    if (!confirmed) {
      return;
    }
    state.committing = true;
    renderCommitArea();
    showFeedback("Committing diff state...", "info");
    try {
      await api.commitExport({ ...payload, fingerprint: state.preview.fingerprint });
      state.committing = false;
      if (typeof onAfterCommit === "function") {
        await onAfterCommit();
      }
      await runPreview({ successMessage: "Diff state committed and preview refreshed." });
    } catch (error) {
      state.committing = false;
      if (error instanceof api.ApiError && error.code === "export_preview_stale") {
        state.stale = true;
        showFeedback("Export preview is stale. Refresh the preview and try again.", "error");
      } else {
        showFeedback(errorMessage(error), "error");
      }
      renderCommitArea();
    }
  }

  els.form.addEventListener("submit", handleFormSubmit);
  els.form.addEventListener("change", handleFormChanged);
  els.form.addEventListener("input", handleFormChanged);
  els.copyButton.addEventListener("click", () => {
    void handleCopy();
  });
  els.downloadButton.addEventListener("click", handleDownload);
  els.commitButton.addEventListener("click", () => {
    void handleCommit();
  });

  updateAvailability();
  renderCommitArea();
}
