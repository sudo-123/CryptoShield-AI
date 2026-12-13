// API client service for CyberEDT CryptoShield AI

export async function fetchHealth() {
  const res = await fetch("/api/health");
  if (!res.ok) throw new Error("Failed to reach CryptoShield backend");
  return res.json();
}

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

async function jsonRequest(url, options = {}) {
  const res = await fetch(url, {
    credentials: "same-origin",
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

export async function fetchAuthConfig() {
  return jsonRequest("/api/auth/config", { method: "GET" });
}

export async function fetchCurrentUser() {
  return jsonRequest("/api/auth/me", { method: "GET" });
}

export async function startSignUp(payload) {
  return jsonRequest("/api/auth/signup/start", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function verifySignUpOtp(payload) {
  return jsonRequest("/api/auth/signup/verify", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function signUp(payload) {
  return jsonRequest("/api/auth/signup", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function login(payload) {
  return jsonRequest("/api/auth/login", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function logout() {
  return jsonRequest("/api/auth/logout", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function requestPasswordReset(email) {
  return jsonRequest("/api/auth/forgot-password", {
    method: "POST",
    body: JSON.stringify({ email }),
  });
}

export async function resetPassword(payload) {
  return jsonRequest("/api/auth/reset-password", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updateProfile(payload) {
  return jsonRequest("/api/auth/profile", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function changePassword(payload) {
  return jsonRequest("/api/auth/change-password", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function loginWithGoogleToken(idToken) {
  return jsonRequest("/api/auth/google", {
    method: "POST",
    body: JSON.stringify({ id_token: idToken }),
  });
}

export async function loginDemoGoogle(accountId) {
  return jsonRequest("/api/auth/google/demo", {
    method: "POST",
    body: JSON.stringify({ account_id: accountId }),
  });
}

export async function fetchFeedback() {
  return jsonRequest("/api/feedback", { method: "GET" });
}

export async function submitFeedback(payload) {
  return jsonRequest("/api/feedback", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function submitContact(payload) {
  return jsonRequest("/api/contact", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}
