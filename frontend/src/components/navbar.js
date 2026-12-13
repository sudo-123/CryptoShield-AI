// Minimal top navigation bar (max 5 links), breadcrumbs, and footer
import { esc, getInitials } from "/src/utils/ui.js";

export function renderNavbar({ currentPath, user, onNavigate, onLogout }) {
  const host = document.getElementById("app-navbar");
  if (!host) return;

  const isActive = (p) => (currentPath === p ? "nav-link active" : "nav-link");

  // Keep top navbar minimal (max 5 links)
  const navLinksHtml = user
    ? `
      <a href="/" data-route="/" class="${isActive("/")}">Home</a>
      <a href="/about" data-route="/about" class="${isActive("/about")}">About</a>
      <a href="/contact" data-route="/contact" class="${isActive("/contact")}">Contact</a>
      <a href="/dashboard" data-route="/dashboard" class="${isActive("/dashboard")}">Dashboard</a>
      <a href="/profile" data-route="/profile" class="${isActive("/profile")}">Profile</a>
    `
    : `
      <a href="/" data-route="/" class="${isActive("/")}">Home</a>
      <a href="/about" data-route="/about" class="${isActive("/about")}">About</a>
      <a href="/contact" data-route="/contact" class="${isActive("/contact")}">Contact</a>
      <a href="/login" data-route="/login" class="${isActive("/login")}">Login</a>
      <a href="/signup" data-route="/signup" class="${isActive("/signup")} nav-cta">Sign Up</a>
    `;

  const userControlHtml = user
    ? `
      <div class="nav-user-wrap">
        <a href="/profile" data-route="/profile" class="user-chip" title="${esc(user.email)}">
          ${
            user.avatar_url
              ? `<img class="user-avatar" src="${esc(user.avatar_url)}" alt="" referrerpolicy="no-referrer" />`
              : `<span class="user-avatar">${esc(getInitials(user.display_name, user.email))}</span>`
          }
          <span><strong>${esc(user.display_name)}</strong></span>
        </a>
        <button type="button" class="btn btn-secondary btn-sm" id="nav-logout-btn">Logout</button>
      </div>
    `
    : "";

  host.innerHTML = `
    <div class="navbar-inner">
      <a href="/" data-route="/" class="brand">
        <div class="shield-badge">CS</div>
        <div>
          <div class="brand-title">CYBEREDT / CRYPTOSHIELD AI</div>
          <div class="brand-sub">Cryptographic Visibility &amp; PQC Readiness</div>
        </div>
      </a>

      <button type="button" class="nav-toggle" id="nav-mobile-toggle" aria-label="Toggle navigation" aria-expanded="false">&#9776;</button>

      <nav class="nav-menu" id="nav-menu" aria-label="Primary Navigation">
        <div class="nav-links">
          ${navLinksHtml}
        </div>
        ${userControlHtml}
      </nav>
    </div>
  `;

  host.querySelectorAll("a[data-route]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      onNavigate(a.dataset.route);
    });
  });

  const logoutBtn = document.getElementById("nav-logout-btn");
  if (logoutBtn) {
    logoutBtn.addEventListener("click", onLogout);
  }

  const toggleBtn = document.getElementById("nav-mobile-toggle");
  const menu = document.getElementById("nav-menu");
  if (toggleBtn && menu) {
    toggleBtn.addEventListener("click", () => {
      const open = menu.classList.toggle("open");
      toggleBtn.setAttribute("aria-expanded", String(open));
    });
  }
}

export function renderBreadcrumbs(trail, onNavigate) {
  const host = document.getElementById("app-breadcrumbs");
  if (!host) return;
  if (!trail || trail.length <= 1) {
    host.style.display = "none";
    host.innerHTML = "";
    return;
  }

  host.style.display = "flex";
  host.innerHTML = trail
    .map((item, idx) => {
      const isLast = idx === trail.length - 1;
      const sep = idx > 0 ? '<span class="crumb-sep" aria-hidden="true">/</span>' : "";
      if (isLast || !item.path) {
        return `${sep}<span class="crumb-current" aria-current="page">${esc(item.label)}</span>`;
      }
      return `${sep}<a href="${esc(item.path)}" data-route="${esc(item.path)}" class="crumb-link">${esc(item.label)}</a>`;
    })
    .join("");

  host.querySelectorAll("a[data-route]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      onNavigate(a.dataset.route);
    });
  });
}

export function renderFooter({ currentPath, health, onNavigate }) {
  const host = document.getElementById("app-footer");
  if (!host) return;

  const ver = health?.scanner_version ? `v${health.scanner_version} &bull; Ruleset v${health.ruleset_version}` : "v1.0.0";
  const active = (p) => (currentPath === p ? "footer-link active" : "footer-link");

  host.innerHTML = `
    <div class="footer-inner">
      <div class="footer-brand">
        <strong>CyberEDT CryptoShield AI</strong> &bull;
        <span class="hint">Local-first read-only cryptographic assessment prototype (${esc(ver).replace(/&amp;bull;/g, "&bull;")})</span>
      </div>
      <nav class="footer-links" aria-label="Footer Navigation">
        <a href="/feedback" data-route="/feedback" class="${active("/feedback")}">Feedback</a>
        <a href="/privacy" data-route="/privacy" class="${active("/privacy")}">Privacy</a>
        <a href="/terms" data-route="/terms" class="${active("/terms")}">Terms</a>
      </nav>
    </div>
  `;

  host.querySelectorAll("a[data-route]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      onNavigate(a.dataset.route);
    });
  });
}
