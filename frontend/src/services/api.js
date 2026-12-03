// API client service for CyberEDT CryptoShield AI

export async function fetchSamples() {
  const res = await fetch("/api/samples");
  if (!res.ok) throw new Error("Failed to load sample repositories");
  return res.json();
}

export async function fetchScans() {
  const res = await fetch("/api/scans");
  if (!res.ok) throw new Error("Failed to load scan history");
  return res.json();
}

export async function fetchScan(scanId) {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`);
  if (!res.ok) throw new Error("Failed to load scan details");
  return res.json();
}

export async function runScan(payload) {
  const res = await fetch("/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "Scan failed");
  return data;
}

export async function verifyRemediation(beforePath, afterPath) {
  const res = await fetch("/api/verify-remediation", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ before_path: beforePath, after_path: afterPath }),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "Verification failed");
  return data;
}

export async function fetchEvaluation() {
  const res = await fetch("/api/evaluation");
  if (!res.ok) return null;
  return res.json();
}
