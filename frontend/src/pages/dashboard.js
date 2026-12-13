// Protected Dashboard Hub (/dashboard): Sidebar navigation + CryptoShield AI core features
import {
  fetchEvaluation,
  fetchSamples,
  fetchScan,
  fetchScans,
  runScan,
  verifyRemediation,
} from "/src/services/api.js";
import { renderCategoryBarChart } from "/src/components/charts.js";
import { esc, getInitials, priorityBandClass, setBanner } from "/src/utils/ui.js";

let currentScan = null;
let samplesList = [];
let activeFindingCategory = "all";
let findingsSearchQuery = "";
let activeSection = "overview";

export function getActiveScanId() {
  return currentScan?.scan_id || null;
}

export async function renderDashboardPage({ user, onNavigate, onLogout }) {
  const root = document.getElementById("app-view");
  const providerTag = user.auth_provider.includes("google") ? "Google" : "Local";
  const sidebarAvatar = user.avatar_url
    ? `<img class="user-avatar" src="${esc(user.avatar_url)}" alt="" referrerpolicy="no-referrer" />`
    : `<span class="user-avatar">${esc(getInitials(user.display_name, user.email))}</span>`;

  root.innerHTML = `
    <div class="dashboard-layout">
      <aside class="sidebar card" aria-label="Dashboard Navigation">
        <div class="sidebar-user">
          <div style="display:flex;align-items:center;gap:10px;margin-bottom:4px;">
            ${sidebarAvatar}
            <div style="min-width:0;">
              <div style="font-weight:700;color:#f8fafc;font-size:13.5px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${esc(user.display_name)}</div>
              <span class="user-provider-tag">${esc(providerTag)}</span>
            </div>
          </div>
          <div class="hint" style="overflow:hidden;text-overflow:ellipsis;">${esc(user.email)}</div>
        </div>
        <hr class="sidebar-sep" />
        <div class="sidebar-title">Core Features</div>
        <button type="button" class="side-link ${activeSection === "overview" ? "active" : ""}" data-sec="overview">Overview &amp; Priority</button>
        <button type="button" class="side-link ${activeSection === "findings" ? "active" : ""}" data-sec="findings">Findings &amp; AI</button>
        <button type="button" class="side-link ${activeSection === "inventory" ? "active" : ""}" data-sec="inventory">Crypto Inventory</button>
        <button type="button" class="side-link ${activeSection === "cbom" ? "active" : ""}" data-sec="cbom">CBOM (CycloneDX 1.6)</button>
        <button type="button" class="side-link ${activeSection === "migration" ? "active" : ""}" data-sec="migration">Migration &amp; Verify</button>
        <button type="button" class="side-link ${activeSection === "evaluation" ? "active" : ""}" data-sec="evaluation">Research Evaluation</button>
        <hr class="sidebar-sep" />
        <div class="sidebar-title">Account &amp; Utility</div>
        <button type="button" class="side-link" data-route="/profile">Profile Settings</button>
        <button type="button" class="side-link" data-route="/feedback">Feedback</button>
        <button type="button" class="side-link side-logout" id="dash-logout-btn">Logout</button>
      </aside>

      <div class="dashboard-main">
        <section class="safety-banner">
          <strong>Defensive Assessment Boundary:</strong> Read-only static analysis only. Does not execute scanned code,
          crack RSA-2048, certify compliance, or modify production cryptography. Secrets are redacted prior to storage.
        </section>

        <section class="scan-panel card">
          <div class="panel-header">
            <h2>1. Project Intake &amp; Context-Aware Scan</h2>
            <div class="export-actions" id="export-actions" style="display:none;">
              <button type="button" class="btn btn-secondary btn-sm" id="btn-export-cbom">Download CBOM JSON</button>
              <button type="button" class="btn btn-secondary btn-sm" id="btn-export-html">View HTML Report</button>
              <button type="button" class="btn btn-primary btn-sm" id="btn-export-pdf">Download PDF Report</button>
            </div>
          </div>

          <form id="scan-form" class="scan-form">
            <div class="form-row">
              <div class="field grow">
                <label for="sample-select">Quick Sample Repository</label>
                <select id="sample-select">
                  <option value="">-- Select built-in synthetic demo or enter path below --</option>
                </select>
              </div>
              <div class="field grow-2">
                <label for="project-path">Authorised Local Directory Path</label>
                <input type="text" id="project-path"
                  placeholder="e.g. samples/synthetic-projects/demo_a_conventional" required />
              </div>
              <div class="field">
                <label for="project-name">Project Name (Optional)</label>
                <input type="text" id="project-name" placeholder="Auto from folder" />
              </div>
            </div>

            <div class="form-row context-row">
              <div class="field">
                <label>
                  <input type="checkbox" id="ctx-enable" checked />
                  Supply Context (D / L / E)
                </label>
                <span class="hint">Uncheck to test "Unknown / Insufficient evidence" mode</span>
              </div>
              <div class="field">
                <label for="ctx-d">Data Sensitivity D (0–100)</label>
                <input type="number" id="ctx-d" min="0" max="100" value="80" />
              </div>
              <div class="field">
                <label for="ctx-l">Confidentiality Lifetime L (0–100)</label>
                <input type="number" id="ctx-l" min="0" max="100" value="85" />
              </div>
              <div class="field">
                <label for="ctx-e">Exposure / Dependency E (0–100)</label>
                <input type="number" id="ctx-e" min="0" max="100" value="70" />
              </div>
              <div class="field">
                <label>
                  <input type="checkbox" id="use-ollama" />
                  Use Local Ollama (Optional)
                </label>
                <span class="hint">Falls back safely to deterministic grounded AI</span>
              </div>
              <div class="field action-col">
                <button type="submit" class="btn btn-primary btn-lg" id="btn-run-scan">Run Read-Only Scan</button>
              </div>
            </div>
          </form>

          <div id="status-banner" class="status-banner" style="display:none;" role="status" aria-live="polite"></div>

          <div id="history-bar" class="history-bar">
            <span class="history-label">Recent Scans:</span>
            <div id="recent-scans" class="recent-chips">Loading...</div>
          </div>
        </section>

        <main id="results-root" style="display:none;">
          <section class="kpi-grid" id="kpi-grid"></section>

          <nav class="tabs" id="main-tabs">
            <button type="button" class="tab ${activeSection === "overview" ? "active" : ""}" data-tab="overview">Overview &amp; Priority Queue</button>
            <button type="button" class="tab ${activeSection === "findings" ? "active" : ""}" data-tab="findings">Findings &amp; AI Explanations</button>
            <button type="button" class="tab ${activeSection === "inventory" ? "active" : ""}" data-tab="inventory">Cryptographic Inventory</button>
            <button type="button" class="tab ${activeSection === "cbom" ? "active" : ""}" data-tab="cbom">CBOM (CycloneDX 1.6)</button>
            <button type="button" class="tab ${activeSection === "migration" ? "active" : ""}" data-tab="migration">Migration &amp; Remediation Check</button>
            <button type="button" class="tab ${activeSection === "evaluation" ? "active" : ""}" data-tab="evaluation">Research Evaluation</button>
          </nav>

          <section class="tab-pane ${activeSection === "overview" ? "active" : ""}" id="tab-overview"></section>
          <section class="tab-pane ${activeSection === "findings" ? "active" : ""}" id="tab-findings"></section>
          <section class="tab-pane ${activeSection === "inventory" ? "active" : ""}" id="tab-inventory"></section>
          <section class="tab-pane ${activeSection === "cbom" ? "active" : ""}" id="tab-cbom"></section>
          <section class="tab-pane ${activeSection === "migration" ? "active" : ""}" id="tab-migration"></section>
          <section class="tab-pane ${activeSection === "evaluation" ? "active" : ""}" id="tab-evaluation"></section>
        </main>

        <div id="empty-state" class="card empty-state">
          <h3>Ready to Inspect a Repository</h3>
          <p>Select one of the built-in synthetic demo applications (<code>demo_a_conventional</code>,
            <code>demo_b_weak</code>, <code>demo_c_pqc_ready</code>, <code>demo_d_remediated</code>) or enter an authorised local directory path above to
            generate real cryptographic inventory, CBOM, risk scores, and grounded AI explanations.</p>
          <div id="quick-demo-buttons" class="quick-demo-buttons"></div>
        </div>
      </div>
    </div>
  `;

  // Sidebar navigation & route links
  root.querySelectorAll(".side-link[data-sec]").forEach((btn) => {
    btn.addEventListener("click", () => {
      switchSection(btn.dataset.sec);
    });
  });
  root.querySelectorAll(".side-link[data-route]").forEach((btn) => {
    btn.addEventListener("click", () => onNavigate(btn.dataset.route));
  });
  document.getElementById("dash-logout-btn").addEventListener("click", onLogout);

  // Tab bar navigation
  root.querySelectorAll("#main-tabs .tab").forEach((btn) => {
    btn.addEventListener("click", () => switchSection(btn.dataset.tab));
  });

  // Google OAuth redirect success notice
  const params = new URLSearchParams(window.location.search);
  if (params.get("auth") === "google_success") {
    setBanner(
      "status-banner",
      `Signed in with Google as ${user.display_name} (${user.email}).`,
      "success"
    );
    window.history.replaceState({}, "", window.location.pathname);
  }

  // Load sample repos
  try {
    const { samples } = await fetchSamples();
    samplesList = samples;
    const sel = document.getElementById("sample-select");
    const quickBox = document.getElementById("quick-demo-buttons");
    samples.forEach((s) => {
      const opt = document.createElement("option");
      opt.value = s.path;
      opt.textContent = s.name;
      sel.appendChild(opt);

      if (quickBox) {
        const qbtn = document.createElement("button");
        qbtn.type = "button";
        qbtn.className = "btn btn-secondary";
        qbtn.textContent = `Scan ${s.name}`;
        qbtn.addEventListener("click", () => {
          sel.value = s.path;
          document.getElementById("project-path").value = s.path;
          document.getElementById("project-name").value = s.name;
          executeScanFromForm();
        });
        quickBox.appendChild(qbtn);
      }
    });

    sel.addEventListener("change", () => {
      if (sel.value) {
        document.getElementById("project-path").value = sel.value;
        document.getElementById("project-name").value = sel.options[sel.selectedIndex].textContent;
      }
    });
  } catch (err) {
    setBanner("status-banner", `Failed to load sample repositories: ${err.message}`, "error");
  }

  const ctxCheck = document.getElementById("ctx-enable");
  ctxCheck.addEventListener("change", () => {
    ["ctx-d", "ctx-l", "ctx-e"].forEach((id) => {
      document.getElementById(id).disabled = !ctxCheck.checked;
    });
  });

  document.getElementById("scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    await executeScanFromForm();
  });

  document.getElementById("btn-export-cbom").addEventListener("click", () => {
    if (currentScan) window.location.href = `/api/scans/${encodeURIComponent(currentScan.scan_id)}/cbom`;
  });
  document.getElementById("btn-export-html").addEventListener("click", () => {
    if (currentScan) window.open(`/api/scans/${encodeURIComponent(currentScan.scan_id)}/report/html`, "_blank");
  });
  document.getElementById("btn-export-pdf").addEventListener("click", () => {
    if (currentScan) window.location.href = `/api/scans/${encodeURIComponent(currentScan.scan_id)}/report/pdf`;
  });

  if (currentScan) {
    displayScan(currentScan);
  }
  await refreshHistory();
}

function switchSection(sectionName) {
  activeSection = sectionName;
  document.querySelectorAll(".side-link[data-sec]").forEach((b) => {
    b.classList.toggle("active", b.dataset.sec === sectionName);
  });
  document.querySelectorAll("#main-tabs .tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.tab === sectionName);
  });
  document.querySelectorAll(".tab-pane").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${sectionName}`);
  });
}

function renderKPIs(scan) {
  const s = scan.summary || {};
  const kpis = [
    { label: "Assets Found", val: s.assets_found ?? 0, sub: `${scan.files_scanned} files scanned (${scan.elapsed_ms} ms)`, accent: "#22d3ee" },
    { label: "Quantum-Vulnerable", val: s.quantum_vulnerable ?? 0, sub: "Shor / CRQC transition targets", accent: "#f59e0b" },
    { label: "Weak Configs", val: s.conventional_weaknesses ?? 0, sub: "Separate classical hygiene issues", accent: "#f43f5e" },
    { label: "Secret Hygiene", val: s.secret_hygiene ?? 0, sub: "Redacted before DB/CBOM export", accent: "#ef4444" },
    { label: "PQC Detected", val: s.pqc_detected ?? 0, sub: "FIPS 203 / 204 / 205 references", accent: "#10b981" },
    { label: "Unverified", val: s.unverified ?? 0, sub: "Dynamic / wrapper review needed", accent: "#a78bfa" },
  ];
  document.getElementById("kpi-grid").innerHTML = kpis
    .map(
      (k) => `
      <div class="kpi-card" style="--accent:${k.accent}">
        <div class="kpi-label">${esc(k.label)}</div>
        <div class="kpi-value">${esc(k.val)}</div>
        <div class="kpi-sub">${esc(k.sub)}</div>
      </div>`
    )
    .join("");
}

function renderOverview(scan) {
  const priorityRows = (scan.assessments || [])
    .slice(0, 10)
    .map(
      (a) => `
      <tr>
        <td><strong>${esc(a.algorithm)}</strong><br/><code>${esc(a.asset_id)}</code></td>
        <td>C=${a.conventional_weakness_c} | Q=${a.quantum_exposure_q}</td>
        <td>D=${a.data_sensitivity_d ?? "?"} | L=${a.confidentiality_lifetime_l ?? "?"} | E=${a.exposure_criticality_e ?? "?"}</td>
        <td><strong>${a.total_score !== null ? a.total_score : "Partial"}</strong></td>
        <td><span class="badge ${priorityBandClass(a.priority_band)}">${esc(a.priority_band)}</span></td>
      </tr>`
    )
    .join("");

  document.getElementById("tab-overview").innerHTML = `
    <div class="two-col">
      <div class="card">
        <h3>Findings Breakdown (Measured Counts)</h3>
        ${renderCategoryBarChart(scan.summary || {})}
        <p class="hint">Conventional weaknesses and quantum-vulnerability exposure are strictly separated per FR-05.</p>
      </div>
      <div class="card">
        <h3>Priority Queue (Experimental Model: R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E)</h3>
        <div class="table-wrap">
          <table>
            <thead><tr><th>Asset</th><th>Technical (C/Q)</th><th>Context (D/L/E)</th><th>R</th><th>Band</th></tr></thead>
            <tbody>${priorityRows || '<tr><td colspan="5">No assets detected.</td></tr>'}</tbody>
          </table>
        </div>
      </div>
    </div>
    <div class="card">
      <h3>Scope &amp; Documented Limitations</h3>
      <p><strong>Project:</strong> ${esc(scan.project_name)} &bull; <strong>Scan ID:</strong> <code>${esc(scan.scan_id)}</code> &bull; <strong>Ruleset:</strong> v${esc(scan.ruleset_version)}</p>
      <ul>${(scan.limitations || []).map((l) => `<li>${esc(l)}</li>`).join("")}</ul>
    </div>
  `;
}

function renderFindings(scan) {
  const expMap = {};
  for (const e of scan.explanations || []) {
    expMap[e.finding_id] = e;
  }
  const categories = [
    ["all", "All Findings"],
    ["quantum_exposure", "Quantum Exposure"],
    ["conventional_weakness", "Conventional Weaknesses"],
    ["secret_hygiene", "Secret Hygiene"],
    ["pqc_detected", "PQC Detected"],
    ["unverified_observation", "Unverified"],
    ["inventory_gap", "Inventory"],
  ];

  const findings = scan.findings || [];
  const counts = { all: findings.length };
  for (const f of findings) {
    counts[f.category] = (counts[f.category] || 0) + 1;
  }

  const q = findingsSearchQuery.trim().toLowerCase();
  const filtered = findings.filter((f) => {
    const catOk = activeFindingCategory === "all" || f.category === activeFindingCategory;
    if (!catOk) return false;
    if (!q) return true;
    const ev = f.evidence || {};
    const hay = `${f.finding_id} ${f.rule_id} ${f.title} ${ev.file_alias || ""} ${ev.api || ""} ${f.rationale || ""}`.toLowerCase();
    return hay.includes(q);
  });

  const filterHtml = categories
    .map(
      ([key, label]) =>
        `<button type="button" class="btn ${activeFindingCategory === key ? "btn-primary" : "btn-secondary"}" data-cat="${key}">${label} (${counts[key] || 0})</button>`
    )
    .join("");

  const rowsHtml = filtered
    .map((f) => {
      const ev = f.evidence || {};
      const exp = expMap[f.finding_id];
      return `
      <div class="card">
        <div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;align-items:center;">
          <div>
            <code>${esc(f.finding_id)}</code> <strong>${esc(f.title)}</strong>
          </div>
          <div style="display:flex;gap:8px;align-items:center;">
            <code>${esc(f.rule_id)}</code>
            <span class="badge b-${esc(f.category)}">${esc(f.category)}</span>
            <span class="pill pill-muted">Severity: ${esc(f.severity)} | Conf: ${esc(f.confidence)}</span>
          </div>
        </div>
        <p style="margin:10px 0 6px;font-size:13px;">
          <strong>Evidence:</strong> <code>${esc(ev.file_alias)}:${esc(ev.line)}</code> &bull; API: <code>${esc(ev.api)}</code>
          ${ev.secrets_redacted ? ' <span class="badge b-secret_hygiene">SECRET REDACTED</span>' : ""}
        </p>
        <pre style="margin:6px 0;padding:8px 10px;">${esc(ev.snippet_redacted || "")}</pre>
        <p style="font-size:12.5px;color:#cbd5e1;margin:6px 0;"><strong>Deterministic Rationale:</strong> ${esc(f.rationale)}</p>
        <p style="font-size:12px;color:#94a3b8;margin:4px 0;"><strong>Limitation:</strong> ${esc(f.limitation)}</p>
        ${
          exp
            ? `<div class="ai-box">
                <div style="font-size:12px;color:#22d3ee;font-weight:700;margin-bottom:4px;">
                  Grounded AI Explanation (${esc(exp.provider)} &bull; Citations: ${esc(exp.cited_finding_ids.join(", "))} | ${esc(exp.cited_reference_ids.join(", "))})
                </div>
                <div style="font-size:13px;margin-bottom:6px;">${esc(exp.summary)}</div>
                <div style="font-size:12.5px;color:#cbd5e1;margin-bottom:6px;"><strong>Standards Context:</strong> ${esc(exp.quantum_context)}</div>
                <div style="font-size:12px;color:#94a3b8;">${esc(exp.uncertainty_note)} (Human review required)</div>
              </div>`
            : ""
        }
      </div>`;
    })
    .join("");

  const container = document.getElementById("tab-findings");
  container.innerHTML = `
    <div class="filter-bar">
      ${filterHtml}
      <input type="text" id="findings-search" class="search-input" placeholder="Filter by rule, file, API, or title..." value="${esc(findingsSearchQuery)}" />
    </div>
    ${rowsHtml || '<div class="card">No findings match the selected filter.</div>'}
  `;
  container.querySelectorAll(".filter-bar button").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeFindingCategory = btn.dataset.cat;
      renderFindings(currentScan);
    });
  });
  const searchEl = document.getElementById("findings-search");
  if (searchEl) {
    searchEl.addEventListener("input", (e) => {
      findingsSearchQuery = e.target.value;
      const caret = e.target.selectionStart;
      renderFindings(currentScan);
      const nextSearch = document.getElementById("findings-search");
      if (nextSearch) {
        nextSearch.focus();
        nextSearch.setSelectionRange(caret, caret);
      }
    });
  }
}

function renderInventory(scan) {
  const assets = scan.assets || [];
  const rows = assets
    .map(
      (a) => `
      <tr>
        <td><code>${esc(a.asset_id)}</code></td>
        <td><strong>${esc(a.algorithm)}</strong></td>
        <td>${esc(a.family)}</td>
        <td>${esc(a.purpose)}</td>
        <td>${esc(a.library)} (${esc(a.version)})</td>
        <td><code>${esc(a.file_alias)}:${esc(a.line)}</code></td>
        <td>${esc(a.quantum_status)}</td>
        <td>${esc(a.pqc_replacement_direction)}</td>
      </tr>`
    )
    .join("");
  document.getElementById("tab-inventory").innerHTML = `
    <div class="card">
      <h3>Normalized Cryptographic Inventory (${assets.length} assets)</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Algorithm</th><th>Family</th><th>Purpose</th><th>Library</th><th>Location</th><th>Quantum Status</th><th>Migration Direction</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="8">No assets discovered.</td></tr>'}</tbody>
        </table>
      </div>
    </div>
  `;
}

function renderCBOM(scan) {
  const cbomStr = JSON.stringify(scan.cbom || {}, null, 2);
  document.getElementById("tab-cbom").innerHTML = `
    <div class="card">
      <div class="panel-header">
        <h3>CycloneDX 1.6 / ECMA-424 Compatible CBOM</h3>
        <button type="button" class="btn btn-primary" id="btn-cbom-dl-tab">Download CBOM JSON</button>
      </div>
      <p class="hint">Custom <code>cryptoshield:*</code> properties are explicitly documented in metadata; full external schema certification is not claimed.</p>
      <pre>${esc(cbomStr)}</pre>
    </div>
  `;
  document.getElementById("btn-cbom-dl-tab").addEventListener("click", () => {
    window.location.href = `/api/scans/${encodeURIComponent(scan.scan_id)}/cbom`;
  });
}

function renderMigration(scan) {
  const planRows = (scan.migration_plan || [])
    .map(
      (m) => `
      <tr>
        <td><code>${esc(m.plan_id)}</code></td>
        <td><strong>${esc(m.stage)}</strong></td>
        <td>${esc(m.recommendation)}</td>
        <td>${esc((m.target_standards || []).join(", "))}</td>
        <td><ul>${(m.verification_steps || []).map((v) => `<li>${esc(v)}</li>`).join("")}</ul></td>
      </tr>`
    )
    .join("");

  const opts = samplesList
    .map((s) => `<option value="${esc(s.path)}">${esc(s.name)}</option>`)
    .join("");

  document.getElementById("tab-migration").innerHTML = `
    <div class="card">
      <h3>Staged PQC Migration Roadmap (Human-Reviewed Decision Aid)</h3>
      <div class="table-wrap">
        <table>
          <thead><tr><th>ID</th><th>Stage</th><th>Recommendation</th><th>Standards</th><th>Verification Steps</th></tr></thead>
          <tbody>${planRows || '<tr><td colspan="5">No migration actions generated.</td></tr>'}</tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h3>Before / After Remediation Verification</h3>
      <div class="form-row">
        <div class="field grow">
          <label for="ver-before">Baseline (Before) Folder</label>
          <select id="ver-before">${opts}</select>
        </div>
        <div class="field grow">
          <label for="ver-after">Remediated (After) Folder</label>
          <select id="ver-after">${opts}</select>
        </div>
        <div class="field">
          <button type="button" class="btn btn-primary" id="btn-verify-diff">Verify Remediation</button>
        </div>
      </div>
      <div id="verify-output" style="margin-top:12px;"></div>
    </div>
  `;

  if (samplesList.length >= 4) {
    document.getElementById("ver-before").selectedIndex = 1;
    document.getElementById("ver-after").selectedIndex = 3;
  }

  document.getElementById("btn-verify-diff").addEventListener("click", async () => {
    const out = document.getElementById("verify-output");
    out.innerHTML = "<p>Comparing scans...</p>";
    try {
      const diff = await verifyRemediation(
        document.getElementById("ver-before").value,
        document.getElementById("ver-after").value
      );
      out.innerHTML = `
        <p><strong>Resolved Findings:</strong> ${esc(diff.resolved_findings.join(", ") || "None")}</p>
        <p><strong>Delta:</strong> Weaknesses ${diff.delta.conventional_weaknesses}, Quantum-Vulnerable ${diff.delta.quantum_vulnerable}, Secrets ${diff.delta.secret_hygiene}, PQC ${diff.delta.pqc_detected}</p>
        <pre>${esc(JSON.stringify(diff, null, 2))}</pre>
      `;
    } catch (err) {
      out.innerHTML = `<p style="color:#fb7185">${esc(err.message)}</p>`;
    }
  });
}

async function renderEvaluation() {
  const pane = document.getElementById("tab-evaluation");
  const data = await fetchEvaluation();
  if (!data) {
    pane.innerHTML = `<div class="card"><h3>Evaluation Metrics</h3><p>Run <code>python -m evaluation.run_evaluation</code> to generate measured benchmark results.</p></div>`;
    return;
  }
  const cs = data.cryptoshield_metrics;
  const rb = data.regex_baseline_metrics;
  pane.innerHTML = `
    <div class="card">
      <h3>Experimental Evaluation (Frozen Synthetic Corpus: ${data.corpus_size} Test Cases)</h3>
      <p class="hint">Measured on ${esc(data.environment.os)} / Python ${esc(data.environment.python_version)} &bull; Ruleset v${esc(data.ruleset_version)}</p>
      <div class="table-wrap">
        <table>
          <thead><tr><th>System</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th><th>Precision</th><th>Recall</th><th>F1</th><th>FPR</th><th>Inventory Completeness</th></tr></thead>
          <tbody>
            <tr>
              <td><strong>CryptoShield Layered (AST + Syntax)</strong></td>
              <td>${cs.tp}</td><td>${cs.fp}</td><td>${cs.fn}</td><td>${cs.tn}</td>
              <td><strong>${(cs.precision * 100).toFixed(1)}%</strong> (${cs.tp}/${cs.tp + cs.fp})</td>
              <td><strong>${(cs.recall * 100).toFixed(1)}%</strong> (${cs.tp}/${cs.tp + cs.fn})</td>
              <td><strong>${(cs.f1 * 100).toFixed(1)}%</strong></td>
              <td>${(cs.fpr * 100).toFixed(1)}% (${cs.fp}/${cs.fp + cs.tn})</td>
              <td>${(cs.inventory_completeness * 100).toFixed(1)}%</td>
            </tr>
            <tr>
              <td>Regex-Only Baseline (H1 Comparison)</td>
              <td>${rb.tp}</td><td>${rb.fp}</td><td>${rb.fn}</td><td>${rb.tn}</td>
              <td>${(rb.precision * 100).toFixed(1)}% (${rb.tp}/${rb.tp + rb.fp})</td>
              <td>${(rb.recall * 100).toFixed(1)}% (${rb.tp}/${rb.tp + rb.fn})</td>
              <td>${(rb.f1 * 100).toFixed(1)}%</td>
              <td>${(rb.fpr * 100).toFixed(1)}% (${rb.fp}/${rb.fp + rb.tn})</td>
              <td>n/a</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="hint">Note: Results apply strictly to the defined synthetic corpus and supported Python/JS/config patterns.</p>
    </div>
  `;
}

function displayScan(scan) {
  currentScan = scan;
  document.getElementById("empty-state").style.display = "none";
  document.getElementById("results-root").style.display = "block";
  document.getElementById("export-actions").style.display = "flex";
  renderKPIs(scan);
  renderOverview(scan);
  renderFindings(scan);
  renderInventory(scan);
  renderCBOM(scan);
  renderMigration(scan);
  renderEvaluation();
  switchSection(activeSection);
}

async function refreshHistory() {
  const root = document.getElementById("recent-scans");
  if (!root) return;
  try {
    const { scans } = await fetchScans();
    if (!scans.length) {
      root.innerHTML = '<span class="hint">No scans recorded yet.</span>';
      return;
    }
    root.innerHTML = scans
      .slice(0, 6)
      .map(
        (s) =>
          `<button type="button" class="chip ${currentScan && currentScan.scan_id === s.scan_id ? "active" : ""}" data-scan-id="${esc(s.scan_id)}">${esc(s.project_name)} (${s.summary.assets_found} assets)</button>`
      )
      .join("");
    root.querySelectorAll(".chip").forEach((chip) => {
      chip.addEventListener("click", async () => {
        try {
          setBanner("status-banner", "Loading saved scan...", "info");
          const full = await fetchScan(chip.dataset.scanId);
          displayScan(full);
          await refreshHistory();
          setBanner("status-banner", "");
        } catch (err) {
          setBanner("status-banner", `Failed to load scan: ${err.message}`, "error");
        }
      });
    });
  } catch (err) {
    root.innerHTML = `<span class="hint" style="color:#fda4af;">Unable to load recent scans (${esc(err.message)})</span>`;
  }
}

async function executeScanFromForm() {
  const btn = document.getElementById("btn-run-scan");
  const ctxCheck = document.getElementById("ctx-enable");
  btn.disabled = true;
  btn.textContent = "Scanning...";
  setBanner("status-banner", "Running read-only cryptographic scan...", "info");
  try {
    const payload = {
      path: document.getElementById("project-path").value.trim(),
      project_name: document.getElementById("project-name").value.trim() || null,
      data_sensitivity: ctxCheck.checked ? Number(document.getElementById("ctx-d").value) : null,
      confidentiality_lifetime: ctxCheck.checked ? Number(document.getElementById("ctx-l").value) : null,
      exposure_criticality: ctxCheck.checked ? Number(document.getElementById("ctx-e").value) : null,
      include_ai: true,
      use_ollama: document.getElementById("use-ollama").checked,
    };
    const scan = await runScan(payload);
    displayScan(scan);
    await refreshHistory();
    setBanner(
      "status-banner",
      `Scan complete: ${scan.project_name} (${scan.summary.assets_found} assets, ${scan.findings.length} findings in ${scan.elapsed_ms} ms).`,
      "success"
    );
  } catch (err) {
    setBanner("status-banner", `Scan failed: ${err.message}`, "error");
  } finally {
    btn.disabled = false;
    btn.textContent = "Run Read-Only Scan";
  }
}
