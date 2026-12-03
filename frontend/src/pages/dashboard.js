import {
  fetchEvaluation,
  fetchSamples,
  fetchScan,
  fetchScans,
  runScan,
  verifyRemediation,
} from "/src/services/api.js";
import { renderCategoryBarChart } from "/src/components/charts.js";

let currentScan = null;
let samplesList = [];
let activeFindingCategory = "all";

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function setupTabs() {
  const buttons = document.querySelectorAll("#main-tabs .tab");
  buttons.forEach((btn) => {
    btn.addEventListener("click", () => {
      buttons.forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(`tab-${btn.dataset.tab}`).classList.add("active");
    });
  });
}

function renderKPIs(scan) {
  const s = scan.summary;
  const kpis = [
    { label: "Assets Found", val: s.assets_found, sub: `${scan.files_scanned} files scanned (${scan.elapsed_ms} ms)`, accent: "#22d3ee" },
    { label: "Quantum-Vulnerable", val: s.quantum_vulnerable, sub: "Shor / CRQC transition targets", accent: "#f59e0b" },
    { label: "Weak Configs", val: s.conventional_weaknesses, sub: "Separate classical hygiene issues", accent: "#f43f5e" },
    { label: "PQC Detected", val: s.pqc_detected, sub: "FIPS 203 / 204 / 205 references", accent: "#10b981" },
    { label: "Unverified", val: s.unverified, sub: "Dynamic / wrapper review needed", accent: "#a78bfa" },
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
  const priorityRows = scan.assessments
    .slice(0, 10)
    .map(
      (a) => `
      <tr>
        <td><strong>${esc(a.algorithm)}</strong><br/><code>${esc(a.asset_id)}</code></td>
        <td>C=${a.conventional_weakness_c} | Q=${a.quantum_exposure_q}</td>
        <td>D=${a.data_sensitivity_d ?? "?"} | L=${a.confidentiality_lifetime_l ?? "?"} | E=${a.exposure_criticality_e ?? "?"}</td>
        <td><strong>${a.total_score !== null ? a.total_score : "Partial"}</strong></td>
        <td><span class="badge b-inventory_gap">${esc(a.priority_band)}</span></td>
      </tr>`
    )
    .join("");

  document.getElementById("tab-overview").innerHTML = `
    <div class="two-col">
      <div class="card">
        <h3>Findings Breakdown (Measured Counts)</h3>
        ${renderCategoryBarChart(scan.summary)}
        <p class="hint">Conventional weaknesses and quantum-vulnerability exposure are strictly separated per FR-05.</p>
      </div>
      <div class="card">
        <h3>Priority Queue (Experimental Model: R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E)</h3>
        <table>
          <thead><tr><th>Asset</th><th>Technical (C/Q)</th><th>Context (D/L/E)</th><th>R</th><th>Band</th></tr></thead>
          <tbody>${priorityRows || '<tr><td colspan="5">No assets detected.</td></tr>'}</tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h3>Scope &amp; Documented Limitations</h3>
      <p><strong>Project:</strong> ${esc(scan.project_name)} &bull; <strong>Scan ID:</strong> <code>${esc(scan.scan_id)}</code> &bull; <strong>Ruleset:</strong> v${esc(scan.ruleset_version)}</p>
      <ul>${scan.limitations.map((l) => `<li>${esc(l)}</li>`).join("")}</ul>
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

  const filtered = scan.findings.filter(
    (f) => activeFindingCategory === "all" || f.category === activeFindingCategory
  );

  const filterHtml = categories
    .map(
      ([key, label]) =>
        `<button class="btn ${activeFindingCategory === key ? "btn-primary" : "btn-secondary"}" data-cat="${key}">${label}</button>`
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
    <div class="filter-bar">${filterHtml}</div>
    ${rowsHtml || '<div class="card">No findings match the selected filter.</div>'}
  `;
  container.querySelectorAll(".filter-bar button").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeFindingCategory = btn.dataset.cat;
      renderFindings(currentScan);
    });
  });
}

function renderInventory(scan) {
  const rows = scan.assets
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
      <h3>Normalized Cryptographic Inventory (${scan.assets.length} assets)</h3>
      <table>
        <thead><tr><th>ID</th><th>Algorithm</th><th>Family</th><th>Purpose</th><th>Library</th><th>Location</th><th>Quantum Status</th><th>Migration Direction</th></tr></thead>
        <tbody>${rows || '<tr><td colspan="8">No assets discovered.</td></tr>'}</tbody>
      </table>
    </div>
  `;
}

function renderCBOM(scan) {
  const cbomStr = JSON.stringify(scan.cbom || {}, null, 2);
  document.getElementById("tab-cbom").innerHTML = `
    <div class="card">
      <div class="panel-header">
        <h3>CycloneDX 1.6 / ECMA-424 Compatible CBOM</h3>
        <button class="btn btn-primary" id="btn-cbom-dl-tab">Download CBOM JSON</button>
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
      <table>
        <thead><tr><th>ID</th><th>Stage</th><th>Recommendation</th><th>Standards</th><th>Verification Steps</th></tr></thead>
        <tbody>${planRows}</tbody>
      </table>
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
          <button class="btn btn-primary" id="btn-verify-diff">Verify Remediation</button>
        </div>
      </div>
      <div id="verify-output" style="margin-top:12px;"></div>
    </div>
  `;

  if (samplesList.length >= 4) {
    document.getElementById("ver-before").selectedIndex = 1; // demo_b_weak
    document.getElementById("ver-after").selectedIndex = 3;  // demo_d_remediated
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
}

async function refreshHistory() {
  const { scans } = await fetchScans();
  const root = document.getElementById("recent-scans");
  if (!scans.length) {
    root.innerHTML = '<span class="hint">No scans recorded yet.</span>';
    return;
  }
  root.innerHTML = scans
    .slice(0, 6)
    .map(
      (s) =>
        `<button type="button" class="chip" data-scan-id="${esc(s.scan_id)}">${esc(s.project_name)} (${s.summary.assets_found} assets)</button>`
    )
    .join("");
  root.querySelectorAll(".chip").forEach((chip) => {
    chip.addEventListener("click", async () => {
      const full = await fetchScan(chip.dataset.scanId);
      displayScan(full);
    });
  });
}

async function init() {
  setupTabs();
  const { samples } = await fetchSamples();
  samplesList = samples;
  const sel = document.getElementById("sample-select");
  samples.forEach((s) => {
    const opt = document.createElement("option");
    opt.value = s.path;
    opt.textContent = s.name;
    sel.appendChild(opt);
  });
  sel.addEventListener("change", () => {
    if (sel.value) {
      document.getElementById("project-path").value = sel.value;
      document.getElementById("project-name").value = sel.options[sel.selectedIndex].textContent;
    }
  });

  const ctxCheck = document.getElementById("ctx-enable");
  ctxCheck.addEventListener("change", () => {
    ["ctx-d", "ctx-l", "ctx-e"].forEach((id) => {
      document.getElementById(id).disabled = !ctxCheck.checked;
    });
  });

  document.getElementById("scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = document.getElementById("btn-run-scan");
    btn.disabled = true;
    btn.textContent = "Scanning...";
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
    } catch (err) {
      alert(`Scan failed: ${err.message}`);
    } finally {
      btn.disabled = false;
      btn.textContent = "Run Read-Only Scan";
    }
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

  await refreshHistory();
}

init();
