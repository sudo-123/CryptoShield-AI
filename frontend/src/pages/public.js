// Public Zone pages: / (Landing), /about, /contact, /privacy, /terms, and 404 Not Found
import { submitContact } from "/src/services/api.js";
import { esc, isValidEmail, setBanner, setFieldError } from "/src/utils/ui.js";

export function renderHomePage({ user, onNavigate }) {
  const root = document.getElementById("app-view");
  const primaryCtas = user
    ? `
      <a href="/dashboard" data-route="/dashboard" class="btn btn-primary btn-lg">Open Security Dashboard</a>
      <a href="/profile" data-route="/profile" class="btn btn-secondary btn-lg">Manage Profile</a>
    `
    : `
      <a href="/signup" data-route="/signup" class="btn btn-primary btn-lg">Sign Up Free</a>
      <a href="/login" data-route="/login" class="btn btn-secondary btn-lg">Login</a>
    `;

  root.innerHTML = `
    <section class="hero-card card">
      <div class="hero-badge">DEFENSIVE CRYPTOGRAPHIC VISIBILITY &bull; PQC READINESS</div>
      <h1 class="hero-title">Discover, Prioritize, and Plan Post-Quantum Cryptography Migrations Safely</h1>
      <p class="hero-subtitle">
        CyberEDT CryptoShield AI performs <strong>local-first, read-only static analysis</strong> across Python,
        JavaScript/TypeScript, and TLS configurations to generate CycloneDX 1.6 CBOMs, transparent risk scores,
        and evidence-grounded AI remediation guidance.
      </p>
      <div class="hero-actions">
        ${primaryCtas}
      </div>
      <div class="safety-banner" style="margin-top:20px;margin-bottom:0;">
        <strong>Defensive Boundary:</strong> Read-only static inspection only. Never executes scanned code,
        breaks encryption, or modifies production files. Secrets are automatically redacted prior to storage.
      </div>
    </section>

    <section class="feature-grid">
      <article class="card feature-card">
        <div class="feature-icon" style="--accent:var(--cyan);">01</div>
        <h3>Layered Cryptographic Scanner</h3>
        <p>AST and syntax-level detection for RSA, ECC, ECDH, ECDSA, AES, SHA, TLS, and NIST PQC standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA) without false positives from comments.</p>
      </article>
      <article class="card feature-card">
        <div class="feature-icon" style="--accent:var(--amber);">02</div>
        <h3>CycloneDX 1.6 CBOM &amp; Risk Model</h3>
        <p>Separates conventional weaknesses from future quantum exposure and calculates transparent priority bands using <code>R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E</code>.</p>
      </article>
      <article class="card feature-card">
        <div class="feature-icon" style="--accent:var(--emerald);">03</div>
        <h3>Grounded AI &amp; Remediation Check</h3>
        <p>Generates citation-audited migration plans, HTML/PDF executive reports, and before/after directory verification to prove cryptographic fixes.</p>
      </article>
    </section>
  `;

  root.querySelectorAll("a[data-route]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      onNavigate(a.dataset.route);
    });
  });
}

export function renderAboutPage({ onNavigate }) {
  const root = document.getElementById("app-view");
  root.innerHTML = `
    <section class="card">
      <h1 class="page-title">About CyberEDT CryptoShield AI</h1>
      <p class="page-lead">
        CryptoShield AI is a local-first research &amp; engineering prototype for cryptographic asset discovery,
        classical vs. quantum risk separation, and staged Post-Quantum Cryptography (PQC) migration planning.
      </p>
      <div class="two-col" style="margin-top:16px;">
        <div class="subcard">
          <h3>Core Principles</h3>
          <ul>
            <li><strong>Read-Only Analysis:</strong> Scans authorised local folders statically without executing target code.</li>
            <li><strong>Secret Hygiene:</strong> Redacts private keys and synthetic tokens before SQLite persistence or CBOM export.</li>
            <li><strong>Explicit Uncertainty:</strong> Dynamic wrappers and missing business context (D/L/E) are flagged as <code>unverified</code> or <code>Unknown / Insufficient evidence</code> instead of guessing.</li>
          </ul>
        </div>
        <div class="subcard">
          <h3>Standards &amp; References</h3>
          <ul>
            <li><strong>NIST FIPS 203 (ML-KEM)</strong> for post-quantum key establishment.</li>
            <li><strong>NIST FIPS 204 (ML-DSA)</strong> &amp; <strong>FIPS 205 (SLH-DSA)</strong> for signatures.</li>
            <li><strong>CycloneDX 1.6 / ECMA-424</strong> Cryptographic Bill of Materials (CBOM).</li>
            <li><strong>OWASP Cryptographic Storage</strong> baseline hardening rules.</li>
          </ul>
        </div>
      </div>
      <div style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap;">
        <a href="/signup" data-route="/signup" class="btn btn-primary">Create an Account</a>
        <a href="/contact" data-route="/contact" class="btn btn-secondary">Contact Us</a>
      </div>
    </section>
  `;

  root.querySelectorAll("a[data-route]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      onNavigate(a.dataset.route);
    });
  });
}

export function renderContactPage({ user }) {
  const root = document.getElementById("app-view");
  root.innerHTML = `
    <div class="two-col">
      <section class="card">
        <h1 class="page-title">Contact CyberEDT</h1>
        <p class="page-lead">Have questions about CryptoShield AI, PQC migration workflows, or research evaluation? Send us a message.</p>
        <div class="info-list">
          <div><strong>Project:</strong> CyberEDT CryptoShield AI (v1.0.0)</div>
          <div><strong>Execution Mode:</strong> Local-First HTTP &amp; SQLite</div>
          <div><strong>Support Email:</strong> <code>security-research@cyberedt.local</code></div>
          <div><strong>Documentation:</strong> See <code>docs/user-guide/USER_GUIDE.md</code></div>
        </div>
      </section>

      <section class="card">
        <h2 style="margin-top:0;font-size:17px;">Send a Message</h2>
        <div id="contact-status" class="status-banner" style="display:none;margin-bottom:12px;" role="status"></div>
        <form id="contact-form" class="auth-stack" novalidate>
          <div class="field">
            <label for="contact-name">Your Name</label>
            <input type="text" id="contact-name" value="${esc(user?.display_name || "")}" placeholder="e.g. Alex Morgan" required />
            <div id="err-contact-name" class="field-error"></div>
          </div>
          <div class="field">
            <label for="contact-email">Email Address</label>
            <input type="email" id="contact-email" value="${esc(user?.email || "")}" placeholder="you@organization.com" required />
            <div id="err-contact-email" class="field-error"></div>
          </div>
          <div class="field">
            <label for="contact-subject">Subject</label>
            <input type="text" id="contact-subject" maxlength="140" placeholder="How can we help?" required />
            <div id="err-contact-subject" class="field-error"></div>
          </div>
          <div class="field">
            <label for="contact-message">Message</label>
            <textarea id="contact-message" rows="4" maxlength="2000" placeholder="Write your inquiry..." required></textarea>
            <div id="err-contact-message" class="field-error"></div>
          </div>
          <button type="submit" class="btn btn-primary" id="btn-contact-submit">Send Message</button>
        </form>
      </section>
    </div>
  `;

  document.getElementById("contact-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    setBanner("contact-status", "");
    const name = document.getElementById("contact-name").value.trim();
    const email = document.getElementById("contact-email").value.trim();
    const subject = document.getElementById("contact-subject").value.trim();
    const message = document.getElementById("contact-message").value.trim();

    let valid = true;
    setFieldError("contact-name", "err-contact-name", "");
    setFieldError("contact-email", "err-contact-email", "");
    setFieldError("contact-subject", "err-contact-subject", "");
    setFieldError("contact-message", "err-contact-message", "");

    if (!name) {
      setFieldError("contact-name", "err-contact-name", "Name is required.");
      valid = false;
    }
    if (!isValidEmail(email)) {
      setFieldError("contact-email", "err-contact-email", "Please enter a valid email address.");
      valid = false;
    }
    if (!subject) {
      setFieldError("contact-subject", "err-contact-subject", "Subject is required.");
      valid = false;
    }
    if (!message) {
      setFieldError("contact-message", "err-contact-message", "Message cannot be empty.");
      valid = false;
    }
    if (!valid) return;

    const btn = document.getElementById("btn-contact-submit");
    btn.disabled = true;
    btn.textContent = "Sending...";
    try {
      await submitContact({ name, email, subject, message });
      document.getElementById("contact-subject").value = "";
      document.getElementById("contact-message").value = "";
      setBanner("contact-status", "Thank you! Your message has been received and saved locally.", "success");
    } catch (err) {
      setBanner("contact-status", err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Send Message";
    }
  });
}

export function renderPrivacyPage() {
  const root = document.getElementById("app-view");
  root.innerHTML = `
    <section class="card">
      <h1 class="page-title">Privacy Policy (Local-First)</h1>
      <p class="page-lead">CryptoShield AI runs locally on your machine using SQLite storage (<code>data/cryptoshield.db</code>).</p>
      <ul>
        <li><strong>Credentials:</strong> Passwords are hashed with <code>scrypt</code> and random 16-byte salts. Session and reset tokens are stored only as SHA-256 hashes.</li>
        <li><strong>Secret Redaction:</strong> Private keys and hardcoded secrets detected during scans are redacted prior to database storage or CBOM/report export.</li>
        <li><strong>Google Sign-In:</strong> Used only when you choose "Continue with Google" to authenticate your session.</li>
      </ul>
    </section>
  `;
}

export function renderTermsPage() {
  const root = document.getElementById("app-view");
  root.innerHTML = `
    <section class="card">
      <h1 class="page-title">Terms of Use &amp; Assessment Boundary</h1>
      <p class="page-lead">CryptoShield AI is a defensive cryptographic visibility and PQC readiness planning prototype.</p>
      <ul>
        <li>Only scan directories you are authorised to inspect.</li>
        <li>Experimental priority scores (<code>R = 0.25C + 0.25Q + 0.20D + 0.15L + 0.15E</code>) are decision aids, not formal security or compliance certifications.</li>
        <li>All AI explanations and migration roadmaps require human engineering and security review before implementation.</li>
      </ul>
    </section>
  `;
}

export function renderNotFoundPage({ path, user, onNavigate }) {
  const root = document.getElementById("app-view");
  root.innerHTML = `
    <section class="card empty-state">
      <div class="hero-badge" style="margin:0 auto 12px;">ERROR 404</div>
      <h1 style="margin:0 0 8px;color:#f8fafc;">Page Not Found</h1>
      <p>The route <code>${esc(path)}</code> does not exist in CryptoShield AI.</p>
      <div class="quick-demo-buttons">
        <a href="/home" data-route="/home" class="btn btn-primary">Return Home</a>
        ${user ? '<a href="/dashboard" data-route="/dashboard" class="btn btn-secondary">Go to Dashboard</a>' : '<a href="/login" data-route="/login" class="btn btn-secondary">Sign In</a>'}
      </div>
    </section>
  `;

  root.querySelectorAll("a[data-route]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      onNavigate(a.dataset.route);
    });
  });
}
