(function () {
  const POLL_MS = 4000;
  const ACTIVE_STATES = new Set(["queued", "running"]);

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function friendlyTime(value) {
    if (!value) {
      return "-";
    }
    return String(value).replace("T", " ").replace("Z", " UTC");
  }

  function setPollStatus(text, state) {
    document.querySelectorAll("[data-poll-status]").forEach((node) => {
      node.textContent = text;
      node.dataset.state = state || "";
    });
  }

  async function fetchJson(url) {
    const response = await fetch(url, {
      headers: { Accept: "application/json" },
      cache: "no-store",
    });
    if (!response.ok) {
      throw new Error(`HTTP ${response.status}`);
    }
    return response.json();
  }

  function statusBadge(status) {
    const value = escapeHtml(status || "queued");
    return `<span class="badge status-badge ${value}">${value}</span>`;
  }

  function renderScanRow(scan) {
    return `
      <tr data-scan-row="${escapeHtml(scan.scan_id)}">
        <td><code title="${escapeHtml(scan.scan_id)}">${escapeHtml(scan.short_scan_id)}</code></td>
        <td class="target-cell">${escapeHtml(scan.target)}</td>
        <td>${escapeHtml(scan.requested_mode)}</td>
        <td>${statusBadge(scan.status)}</td>
        <td>${escapeHtml(friendlyTime(scan.created_at))}</td>
        <td>${escapeHtml(friendlyTime(scan.completed_at))}</td>
        <td><a href="${escapeHtml(scan.links.detail)}">Open</a></td>
      </tr>
    `;
  }

  function applyScanList(scans) {
    const body = document.querySelector("[data-scan-list-body]");
    const table = document.querySelector("[data-scan-table]");
    const empty = document.querySelector("[data-empty-scans]");
    if (!body || !table || !empty) {
      return;
    }

    body.innerHTML = scans.map(renderScanRow).join("");
    table.classList.toggle("is-hidden", scans.length === 0);
    empty.classList.toggle("is-hidden", scans.length !== 0);
  }

  async function pollScanList() {
    try {
      const payload = await fetchJson("/dashboard/scans/status");
      applyScanList(payload.items || []);
      setPollStatus("Updated just now", "ok");
    } catch (error) {
      setPollStatus("Status update paused", "error");
    }
  }

  function severityCounts(summary) {
    const counts = summary && summary.by_severity ? summary.by_severity : {};
    const entries = Object.entries(counts);
    if (!entries.length) {
      return "-";
    }
    return entries.map(([key, value]) => `${key}: ${value}`).join(", ");
  }

  function setText(selector, value) {
    const node = document.querySelector(selector);
    if (node) {
      node.textContent = value;
    }
  }

  function setStatusBadge(scan) {
    const badge = document.querySelector("[data-status-badge]");
    if (!badge) {
      return;
    }
    badge.className = `badge status-badge ${scan.status}`;
    badge.textContent = scan.status;
  }

  function applyReportState(scan) {
    const ready = document.querySelector("[data-report-ready]");
    const actions = document.querySelector("[data-report-actions]");
    const summary = document.querySelector("[data-summary-preview]");
    const message = document.querySelector("[data-report-message]");

    const reportReady = Boolean(scan.report_ready);
    ready?.classList.toggle("is-hidden", !reportReady);
    actions?.classList.toggle("is-hidden", !reportReady);
    summary?.classList.toggle("is-hidden", !reportReady);
    message?.classList.toggle("is-hidden", reportReady);

    if (actions && reportReady) {
      actions.innerHTML = `
        <a class="button primary" href="${escapeHtml(scan.links.html_report)}" target="_blank" rel="noopener">Open HTML report</a>
        <a class="button secondary" href="${escapeHtml(scan.links.json_download)}">Download JSON</a>
        <a class="button secondary" href="${escapeHtml(scan.links.html_download)}">Download HTML</a>
      `;
    }

    if (message && !reportReady) {
      message.textContent = scan.status === "failed"
        ? "No report is available for this failed scan."
        : "Reports appear here when the scan completes.";
    }

    const scanSummary = scan.summary || {};
    setText('[data-summary-field="total"]', reportReady ? String(scanSummary.total ?? 0) : "-");
    setText('[data-summary-field="severity"]', reportReady ? severityCounts(scanSummary) : "-");
    setText(
      '[data-summary-field="validated_findings"]',
      reportReady ? String(scanSummary.validated_findings ?? 0) : "-",
    );
    setText(
      '[data-summary-field="validated_auth_findings"]',
      reportReady ? String(scanSummary.validated_auth_findings ?? 0) : "-",
    );
    setText('[data-summary-field="delivery_ready"]', reportReady && scanSummary.delivery_ready ? "yes" : "no");
  }

  function applyDetail(scan) {
    setStatusBadge(scan);
    setText('[data-field="created_at"]', friendlyTime(scan.created_at));
    setText('[data-field="started_at"]', friendlyTime(scan.started_at));
    setText('[data-field="completed_at"]', friendlyTime(scan.completed_at));

    const error = document.querySelector("[data-error-message]");
    if (error) {
      error.textContent = scan.error_message || "";
      error.classList.toggle("is-hidden", !scan.error_message);
    }

    applyReportState(scan);
  }

  async function pollScanDetail(scanId) {
    try {
      const payload = await fetchJson(`/dashboard/scans/${encodeURIComponent(scanId)}/status`);
      const scan = payload.scan;
      applyDetail(scan);
      const active = ACTIVE_STATES.has(scan.status);
      setPollStatus(active ? "Watching status..." : "Updated just now", "ok");
    } catch (error) {
      setPollStatus("Status update paused", "error");
    }
  }

  function startPolling(callback) {
    callback();
    window.setInterval(() => {
      if (!document.hidden) {
        callback();
      }
    }, POLL_MS);
  }

  document.addEventListener("DOMContentLoaded", () => {
    if (document.querySelector("[data-scan-list]")) {
      startPolling(pollScanList);
    }

    const detail = document.querySelector("[data-scan-detail]");
    if (detail) {
      startPolling(() => pollScanDetail(detail.dataset.scanDetail));
    }
  });
})();
