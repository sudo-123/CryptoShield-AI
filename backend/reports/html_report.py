"""HTML report generator using Jinja2 for human-readable assessment & migration reports."""

from __future__ import annotations

from typing import Any

from jinja2 import Environment, BaseLoader

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <title>CyberEDT CryptoShield AI — Assessment Report ({{ scan.scan_id }})</title>
  <style>
    body { font-family: "Segoe UI", Arial, sans-serif; color: #0f172a; margin: 32px; line-height: 1.5; background: #ffffff; }
    .header { background: #0b162c; color: #f8fafc; padding: 24px 28px; border-radius: 10px; border-left: 6px solid #22d3ee; }
    .header h1 { margin: 0 0 6px 0; font-size: 22px; }
    .header .meta { font-size: 13px; color: #cbd5e1; }
    .notice { background: #ecfeff; border: 1px solid #67e8f9; border-left: 4px solid #0891b2; padding: 12px 16px; border-radius: 6px; margin: 18px 0; font-size: 13px; }
    .grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin: 18px 0; }
    .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
    .card .label { font-size: 11px; text-transform: uppercase; color: #475569; font-weight: 700; }
    .card .val { font-size: 24px; font-weight: 700; color: #0f172a; margin-top: 4px; }
    h2 { color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; margin-top: 28px; font-size: 17px; }
    table { width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 12.5px; }
    th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; vertical-align: top; }
    th { background: #1e293b; color: #f8fafc; font-weight: 600; }
    tr:nth-child(even) td { background: #f8fafc; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
    .cat-conventional_weakness { background: #fee2e2; color: #991b1b; }
    .cat-quantum_exposure { background: #fef3c7; color: #92400e; }
    .cat-pqc_detected { background: #d1fae5; color: #065f46; }
    .cat-secret_hygiene { background: #fecaca; color: #7f1d1d; }
    .cat-unverified_observation { background: #ede9fe; color: #5b21b6; }
    .cat-inventory_gap { background: #e0f2fe; color: #075985; }
    code { background: #f1f5f9; padding: 2px 5px; border-radius: 4px; font-size: 12px; }
    @media print { body { margin: 14px; } .no-print { display: none; } }
  </style>
</head>
<body>
  <div class="header">
    <h1>CyberEDT CryptoShield AI — Cryptographic Assessment &amp; PQC Readiness Report</h1>
    <div class="meta">
      Project: <strong>{{ scan.project_name }}</strong> ({{ scan.project_path_alias }}) &bull;
      Scan ID: <code>{{ scan.scan_id }}</code> &bull;
      Timestamp: {{ scan.timestamp }} &bull;
      Scanner v{{ scan.scanner_version }} / Ruleset v{{ scan.ruleset_version }}
    </div>
  </div>

  <div class="notice">
    <strong>Defensive Assessment Notice:</strong> Read-only static scan completed in {{ scan.elapsed_ms }} ms across
    {{ scan.files_scanned }} file(s) ({{ scan.files_skipped }} skipped). This tool does not crack RSA, execute scanned code,
    modify production cryptography, or certify compliance. Findings require human cryptography-aware review.
  </div>

  <div class="grid">
    <div class="card"><div class="label">Assets Found</div><div class="val">{{ scan.summary.assets_found }}</div></div>
    <div class="card"><div class="label">Quantum-Vulnerable</div><div class="val">{{ scan.summary.quantum_vulnerable }}</div></div>
    <div class="card"><div class="label">Weak Configs</div><div class="val">{{ scan.summary.conventional_weaknesses }}</div></div>
    <div class="card"><div class="label">PQC Detected</div><div class="val">{{ scan.summary.pqc_detected }}</div></div>
    <div class="card"><div class="label">Unverified</div><div class="val">{{ scan.summary.unverified }}</div></div>
  </div>

  <h2>1. Cryptographic Inventory &amp; Evidence</h2>
  <table>
    <thead>
      <tr><th>ID</th><th>Algorithm</th><th>Family</th><th>Purpose</th><th>Library</th><th>Quantum Status</th><th>Location</th><th>Confidence</th></tr>
    </thead>
    <tbody>
      {% for a in scan.assets %}
      <tr>
        <td><code>{{ a.asset_id }}</code></td>
        <td><strong>{{ a.algorithm }}</strong></td>
        <td>{{ a.family }}</td>
        <td>{{ a.purpose }}</td>
        <td>{{ a.library }} ({{ a.version }})</td>
        <td>{{ a.quantum_status }}</td>
        <td><code>{{ a.file_alias }}:{{ a.line }}</code></td>
        <td>{{ a.confidence }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <h2>2. Findings (Conventional Weaknesses vs. Quantum Exposure Separated)</h2>
  <table>
    <thead>
      <tr><th>Finding</th><th>Rule ID</th><th>Category</th><th>Severity</th><th>Evidence &amp; Location</th><th>Rationale &amp; Limitation</th></tr>
    </thead>
    <tbody>
      {% for f in scan.findings %}
      <tr>
        <td><strong>{{ f.finding_id }}</strong><br/>{{ f.title }}</td>
        <td><code>{{ f.rule_id }}</code></td>
        <td><span class="badge cat-{{ f.category }}">{{ f.category }}</span></td>
        <td>{{ f.severity }}</td>
        <td>
          {% if f.evidence %}
          <code>{{ f.evidence.file_alias }}:{{ f.evidence.line }}</code><br/>
          API: <code>{{ f.evidence.api }}</code><br/>
          Snippet: <code>{{ f.evidence.snippet_redacted }}</code>
          {% else %}n/a{% endif %}
        </td>
        <td>{{ f.rationale }}<br/><em>Limitation: {{ f.limitation }}</em></td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <h2>3. Transparent Context-Aware Priority Model</h2>
  <p style="font-size:12.5px;color:#475569;">
    Experimental prototype formula: <code>R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E</code>
    (Context supplied: D={{ scan.context.data_sensitivity }}, L={{ scan.context.confidentiality_lifetime }}, E={{ scan.context.exposure_criticality }}).
    Not a NIST standard score.
  </p>
  <table>
    <thead>
      <tr><th>Assessment</th><th>Asset</th><th>C</th><th>Q</th><th>D</th><th>L</th><th>E</th><th>Total (R)</th><th>Priority Band</th></tr>
    </thead>
    <tbody>
      {% for r in scan.assessments %}
      <tr>
        <td><code>{{ r.assessment_id }}</code></td>
        <td>{{ r.algorithm }} (<code>{{ r.asset_id }}</code>)</td>
        <td>{{ r.conventional_weakness_c }}</td>
        <td>{{ r.quantum_exposure_q }}</td>
        <td>{{ r.data_sensitivity_d if r.data_sensitivity_d is not none else "unknown" }}</td>
        <td>{{ r.confidentiality_lifetime_l if r.confidentiality_lifetime_l is not none else "unknown" }}</td>
        <td>{{ r.exposure_criticality_e if r.exposure_criticality_e is not none else "unknown" }}</td>
        <td><strong>{{ r.total_score if r.total_score is not none else "partial" }}</strong></td>
        <td>{{ r.priority_band }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  {% if scan.explanations %}
  <h2>4. Evidence-Grounded AI Explanations (Human Review Required)</h2>
  <table>
    <thead>
      <tr><th>Finding</th><th>Summary &amp; Quantum Context</th><th>References &amp; Audit Metadata</th></tr>
    </thead>
    <tbody>
      {% for e in scan.explanations %}
      <tr>
        <td><code>{{ e.finding_id }}</code></td>
        <td>{{ e.summary }}<br/><strong>Guidance:</strong> {{ e.quantum_context }}<br/><em>{{ e.uncertainty_note }}</em></td>
        <td>Refs: {{ e.cited_reference_ids | join(", ") }}<br/>Provider: <code>{{ e.provider }}</code><br/>Prompt: <code>{{ e.prompt_template_version }}</code></td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% endif %}

  <h2>5. Staged PQC Migration Roadmap</h2>
  <table>
    <thead>
      <tr><th>Plan ID</th><th>Stage</th><th>Recommendation</th><th>Standards</th><th>Verification Steps</th></tr>
    </thead>
    <tbody>
      {% for m in scan.migration_plan %}
      <tr>
        <td><code>{{ m.plan_id }}</code></td>
        <td><strong>{{ m.stage }}</strong></td>
        <td>{{ m.recommendation }}</td>
        <td>{{ m.target_standards | join(", ") }}</td>
        <td><ul>{% for v in m.verification_steps %}<li>{{ v }}</li>{% endfor %}</ul></td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <h2>6. Documented Limitations &amp; Scope Boundaries</h2>
  <ul>
    {% for lim in scan.limitations %}
    <li>{{ lim }}</li>
    {% endfor %}
  </ul>
</body>
</html>
"""


def render_html_report(scan_dict: dict[str, Any]) -> str:
    """Render a standalone printable HTML assessment report from a scan dict."""
    env = Environment(loader=BaseLoader(), autoescape=True)
    tmpl = env.from_string(HTML_TEMPLATE)
    return tmpl.render(scan=scan_dict)
