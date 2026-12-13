// Shared UI & validation helpers for CryptoShield AI SPA

export function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function priorityBandClass(band) {
  const b = String(band || "").toLowerCase();
  if (b.includes("urgent")) return "band-urgent";
  if (b === "high") return "band-high";
  if (b === "moderate") return "band-moderate";
  if (b === "lower") return "band-lower";
  return "band-unknown";
}

export function setBanner(elOrId, message, type = "info") {
  const el = typeof elOrId === "string" ? document.getElementById(elOrId) : elOrId;
  if (!el) return;
  if (!message) {
    el.style.display = "none";
    el.textContent = "";
    return;
  }
  el.textContent = message;
  el.className = `status-banner ${type}`;
  el.style.display = "block";
}

export function setFieldError(inputId, errorId, message) {
  const input = document.getElementById(inputId);
  const errEl = document.getElementById(errorId);
  if (input) {
    input.classList.toggle("input-invalid", Boolean(message));
  }
  if (errEl) {
    errEl.textContent = message || "";
    errEl.style.display = message ? "block" : "none";
  }
}

export function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email || "").trim());
}

export function getInitials(name, email) {
  const src = String(name || email || "U").trim();
  const parts = src.split(/\s+/).filter(Boolean);
  if (parts.length >= 2) {
    return (parts[0][0] + parts[1][0]).toUpperCase();
  }
  return src.slice(0, 2).toUpperCase();
}
