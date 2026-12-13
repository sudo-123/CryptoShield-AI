// Lightweight offline SVG chart components for CryptoShield AI

export function renderCategoryBarChart(summary) {
  const items = [
    { label: "Quantum-Vulnerable", value: summary.quantum_vulnerable || 0, color: "#f59e0b" },
    { label: "Weak Configs", value: summary.conventional_weaknesses || 0, color: "#f43f5e" },
    { label: "Secret Hygiene", value: summary.secret_hygiene || 0, color: "#ef4444" },
    { label: "PQC Detected", value: summary.pqc_detected || 0, color: "#10b981" },
    { label: "Unverified", value: summary.unverified || 0, color: "#a78bfa" },
  ];
  const maxVal = Math.max(1, ...items.map((i) => i.value));

  const bars = items
    .map((item, idx) => {
      const y = 16 + idx * 36;
      const width = item.value > 0 ? Math.max(8, Math.round((item.value / maxVal) * 230)) : 0;
      return `
        <text x="0" y="${y + 15}" fill="#cbd5e1" font-size="12" font-family="system-ui, -apple-system, sans-serif">${item.label}</text>
        <rect x="150" y="${y}" width="230" height="20" rx="5" fill="#081226" stroke="#233863" />
        <rect x="150" y="${y}" width="${width}" height="20" rx="5" fill="${item.color}" />
        <text x="392" y="${y + 15}" fill="#f8fafc" font-size="12" font-weight="700" font-family="system-ui, -apple-system, sans-serif">${item.value}</text>
      `;
    })
    .join("");

  return `<svg viewBox="0 0 430 205" width="100%" height="205" role="img" aria-label="Findings breakdown chart">${bars}</svg>`;
}
