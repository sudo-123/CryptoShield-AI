// Authentication Zone sequential flows: /signup, /login, /forgot-password
import {
  fetchCurrentUser,
  login,
  loginDemoGoogle,
  requestPasswordReset,
  resetPassword,
  startSignUp,
  verifySignUpOtp,
} from "/src/services/api.js";
import { esc, getInitials, isValidEmail, setBanner, setFieldError } from "/src/utils/ui.js";

const EYE_OPEN_SVG = `
  <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
    <circle cx="12" cy="12" r="3"/>
  </svg>
`;

const EYE_CLOSED_SVG = `
  <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94"/>
    <path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19"/>
    <line x1="1" y1="1" x2="23" y2="23"/>
  </svg>
`;

const GOOGLE_G_SVG = `
  <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true">
    <path fill="#4285F4" d="M23.52 12.27c0-.82-.07-1.61-.21-2.37H12v4.49h6.46a5.52 5.52 0 0 1-2.39 3.62v3.01h3.87c2.26-2.08 3.58-5.15 3.58-8.75z"/>
    <path fill="#34A853" d="M12 24c3.24 0 5.95-1.07 7.94-2.91l-3.87-3.01c-1.07.72-2.44 1.15-4.07 1.15-3.13 0-5.78-2.11-6.73-4.96H1.27v3.11A12 12 0 0 0 12 24z"/>
    <path fill="#FBBC05" d="M5.27 14.27A7.2 7.2 0 0 1 4.89 12c0-.79.14-1.56.38-2.27V6.62H1.27A12 12 0 0 0 0 12c0 1.94.46 3.77 1.27 5.38l4-3.11z"/>
    <path fill="#EA4335" d="M12 4.77c1.76 0 3.34.61 4.58 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.27 6.62l4 3.11C6.22 6.88 8.87 4.77 12 4.77z"/>
  </svg>
`;

function passwordFieldHtml({ id, errId, label, autocomplete, placeholder, minlength = 0 }) {
  const minAttr = minlength ? `minlength="${minlength}"` : "";
  return `
    <div class="field">
      <label for="${id}">${label}</label>
      <div class="password-input-wrap">
        <input type="password" id="${id}" autocomplete="${autocomplete}" ${minAttr} placeholder="${esc(placeholder)}" required />
        <button type="button" class="pw-toggle-btn" data-toggle-pw="${id}" aria-label="Show password" title="Show password">
          ${EYE_OPEN_SVG}
        </button>
      </div>
      <div id="${errId}" class="field-error"></div>
    </div>
  `;
}

function bindPasswordToggles(container) {
  container.querySelectorAll(".pw-toggle-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const input = document.getElementById(btn.dataset.togglePw);
      if (!input) return;
      const show = input.type === "password";
      input.type = show ? "text" : "password";
      btn.innerHTML = show ? EYE_CLOSED_SVG : EYE_OPEN_SVG;
      btn.setAttribute("aria-label", show ? "Hide password" : "Show password");
      btn.setAttribute("title", show ? "Hide password" : "Show password");
    });
  });
}

function evaluatePasswordStrength(pw) {
  if (!pw) return { level: "empty", label: "", score: 0, tip: "Use at least 8 characters with uppercase, numbers, and symbols." };
  let pts = 0;
  if (pw.length >= 8) pts += 1;
  if (pw.length >= 12) pts += 1;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) pts += 1;
  if (/\d/.test(pw)) pts += 1;
  if (/[^A-Za-z0-9]/.test(pw)) pts += 1;

  if (pw.length < 8 || pts <= 2) {
    return { level: "weak", label: "Weak", score: 1, tip: "Add uppercase letters, numbers, or symbols (8+ chars)." };
  }
  if (pts <= 3) {
    return { level: "fair", label: "Fair", score: 2, tip: "Good baseline — add length (12+) or a symbol for strong security." };
  }
  return { level: "strong", label: "Strong", score: 3, tip: "Strong cryptographic hygiene." };
}

function updateStrengthMeter(pw) {
  const meter = document.getElementById("pw-strength-meter");
  const label = document.getElementById("pw-strength-label");
  const tip = document.getElementById("pw-strength-tip");
  if (!meter || !label || !tip) return;

  const res = evaluatePasswordStrength(pw);
  meter.dataset.strength = res.level;
  label.textContent = res.label ? `Strength: ${res.label}` : "";
  tip.textContent = res.tip;
}

function googleContinueBlockHtml() {
  return `
    <div class="google-auth-section">
      <div class="auth-divider"><span>or continue with</span></div>
      <button type="button" class="btn-google" id="btn-google-oauth">
        <span class="google-btn-content" id="google-btn-content">
          ${GOOGLE_G_SVG}
          <span>Continue with Google</span>
        </span>
        <span class="google-btn-loading" id="google-btn-loading" style="display:none;">
          <span class="btn-spinner" aria-hidden="true"></span>
          <span>Connecting to Google...</span>
        </span>
      </button>
    </div>
  `;
}

function setGoogleLoading(loading) {
  const btn = document.getElementById("btn-google-oauth");
  const idle = document.getElementById("google-btn-content");
  const busy = document.getElementById("google-btn-loading");
  if (!btn || !idle || !busy) return;
  btn.disabled = loading;
  idle.style.display = loading ? "none" : "inline-flex";
  busy.style.display = loading ? "inline-flex" : "none";
}

function openDemoGoogleChooser({ authConfig, statusBannerId, nextPath, onAuthSuccess }) {
  const existing = document.getElementById("demo-google-modal");
  if (existing) existing.remove();

  const accounts =
    authConfig?.demo_accounts && authConfig.demo_accounts.length
      ? authConfig.demo_accounts
      : [
          { id: "demo_alex", display_name: "Alex Morgan", email: "alex.morgan@organization.com" },
          { id: "demo_nirav", display_name: "Nirav Patel", email: "nirav.patel@cyberedt.org" },
        ];

  const backdrop = document.createElement("div");
  backdrop.id = "demo-google-modal";
  backdrop.className = "modal-backdrop";
  backdrop.setAttribute("role", "dialog");
  backdrop.setAttribute("aria-modal", "true");
  backdrop.setAttribute("aria-labelledby", "demo-google-title");

  backdrop.innerHTML = `
    <div class="modal-card demo-google-card">
      <div class="modal-header" style="align-items:center;">
        <div style="display:flex;align-items:center;gap:10px;">
          ${GOOGLE_G_SVG}
          <div>
            <h3 id="demo-google-title" style="margin:0;font-size:16px;">Choose a Google Account</h3>
            <span class="hint">Demo Mode &bull; Sign in to CryptoShield AI</span>
          </div>
        </div>
        <button type="button" class="modal-close" id="btn-close-demo-google" aria-label="Close account chooser">&times;</button>
      </div>

      <div id="demo-google-err" class="status-banner" style="display:none;margin-bottom:10px;" role="status"></div>

      <div class="demo-account-list">
        ${accounts
          .map(
            (acc) => `
          <button type="button" class="demo-account-item" data-demo-id="${esc(acc.id)}">
            <span class="user-avatar">${esc(getInitials(acc.display_name, acc.email))}</span>
            <span class="demo-account-meta">
              <strong>${esc(acc.display_name)}</strong>
              <span>${esc(acc.email)}</span>
            </span>
            <span class="demo-account-arrow" aria-hidden="true">&rarr;</span>
          </button>
        `
          )
          .join("")}
      </div>

      <div style="margin-top:12px;display:flex;justify-content:flex-end;">
        <button type="button" class="btn btn-secondary btn-sm" id="btn-cancel-demo-google">Cancel</button>
      </div>
    </div>
  `;

  document.body.appendChild(backdrop);

  const closeChooser = () => {
    backdrop.remove();
    document.removeEventListener("keydown", onEsc);
  };

  const onEsc = (e) => {
    if (e.key === "Escape") closeChooser();
  };
  document.addEventListener("keydown", onEsc);

  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) closeChooser();
  });
  document.getElementById("btn-close-demo-google").addEventListener("click", closeChooser);
  document.getElementById("btn-cancel-demo-google").addEventListener("click", closeChooser);

  backdrop.querySelectorAll(".demo-account-item").forEach((item) => {
    item.addEventListener("click", async () => {
      backdrop.querySelectorAll(".demo-account-item").forEach((b) => (b.disabled = true));
      setGoogleLoading(true);
      try {
        const res = await loginDemoGoogle(item.dataset.demoId);
        closeChooser();
        onAuthSuccess(res.user, nextPath || "/dashboard");
      } catch (err) {
        setGoogleLoading(false);
        backdrop.querySelectorAll(".demo-account-item").forEach((b) => (b.disabled = false));
        setBanner("demo-google-err", err.message || "Unable to sign in with selected account.", "error");
        setBanner(statusBannerId, err.message || "Unable to complete Google sign-in.", "error");
      }
    });
  });
}

function bindGoogleButton({ authConfig, statusBannerId, nextPath, onAuthSuccess }) {
  const btn = document.getElementById("btn-google-oauth");
  if (!btn) return;

  btn.addEventListener("click", () => {
    setBanner(statusBannerId, "");

    // Demo Mode when live OAuth environment credentials are not configured
    if (!authConfig?.google_enabled) {
      openDemoGoogleChooser({ authConfig, statusBannerId, nextPath, onAuthSuccess });
      return;
    }

    // Live Google OAuth 2.0 Flow
    setGoogleLoading(true);
    const width = 500;
    const height = 620;
    const left = Math.max(0, Math.round(window.screenX + (window.outerWidth - width) / 2));
    const top = Math.max(0, Math.round(window.screenY + (window.outerHeight - height) / 2));
    const popup = window.open(
      "/api/auth/google/login?popup=1",
      "cryptoshield_google_oauth",
      `width=${width},height=${height},left=${left},top=${top},noopener=no`
    );

    if (!popup) {
      window.location.href = "/api/auth/google/login";
      return;
    }

    let finished = false;
    const cleanup = () => {
      window.removeEventListener("message", onMessage);
      clearInterval(closedTimer);
    };

    const onMessage = async (event) => {
      if (event.origin !== window.location.origin) return;
      if (!event.data || event.data.type !== "cryptoshield_google_auth") return;
      finished = true;
      cleanup();

      if (!event.data.ok) {
        setGoogleLoading(false);
        setBanner(
          statusBannerId,
          event.data.error || "Google authentication failed. Please try again.",
          "error"
        );
        return;
      }

      try {
        let user = event.data.user;
        if (!user) {
          const me = await fetchCurrentUser();
          user = me?.authenticated ? me.user : null;
        }
        if (!user) {
          throw new Error("Session could not be verified after Google sign-in.");
        }
        onAuthSuccess(user, nextPath || "/dashboard");
      } catch (err) {
        setGoogleLoading(false);
        setBanner(
          statusBannerId,
          err.message || "Network error completing Google sign-in.",
          "error"
        );
      }
    };

    window.addEventListener("message", onMessage);

    const closedTimer = setInterval(() => {
      if (popup.closed && !finished) {
        finished = true;
        cleanup();
        setGoogleLoading(false);
        setBanner(
          statusBannerId,
          "Google sign-in popup was closed before completing authentication.",
          "error"
        );
      }
    }, 350);
  });
}

function stepperHtml(steps, activeIndex) {
  return `
    <ol class="stepper" aria-label="Progress">
      ${steps
        .map((label, idx) => {
          const state = idx < activeIndex ? "done" : idx === activeIndex ? "active" : "";
          return `<li class="step-item ${state}"><span class="step-num">${idx < activeIndex ? "&#10003;" : idx + 1}</span><span>${esc(label)}</span></li>`;
        })
        .join("")}
    </ol>
  `;
}

export function renderLoginPage({ authConfig, nextPath, queryError, onAuthSuccess, onNavigate }) {
  const root = document.getElementById("app-view");
  root.innerHTML = `
    <div class="auth-page-wrap">
      <section class="card auth-card">
        <div class="auth-card-head">
          <div class="shield-badge shield-badge-sm">CS</div>
          <div>
            <h1 class="page-title" style="margin:0;">Sign In</h1>
            <p class="hint" style="margin:2px 0 0;">Access your CryptoShield AI security workspace</p>
          </div>
        </div>

        <div id="login-status" class="status-banner" style="display:none;margin-bottom:14px;" role="status"></div>

        <form id="login-form" class="auth-stack" novalidate>
          <div class="field">
            <label for="login-email">Email Address</label>
            <input type="email" id="login-email" autocomplete="email" placeholder="you@organization.com" required />
            <div id="err-login-email" class="field-error"></div>
          </div>

          ${passwordFieldHtml({
            id: "login-password",
            errId: "err-login-password",
            label: "Password",
            autocomplete: "current-password",
            placeholder: "Enter your password",
          })}

          <div class="auth-row-between">
            <label class="checkbox-inline">
              <input type="checkbox" id="login-remember" checked />
              <span>Remember me</span>
            </label>
            <a href="/forgot-password" data-route="/forgot-password" class="link-btn">Forgot Password?</a>
          </div>

          <button type="submit" class="btn btn-primary btn-block" id="btn-login-submit">Sign In</button>
        </form>

        ${googleContinueBlockHtml()}

        <p class="auth-switch">
          Don't have an account? <a href="/signup" data-route="/signup" class="link-btn">Sign up</a>
        </p>
      </section>
    </div>
  `;

  if (queryError) {
    setBanner("login-status", queryError, "error");
  } else if (nextPath && nextPath !== "/dashboard") {
    setBanner("login-status", `Please sign in to continue to ${nextPath}.`, "info");
  } else if (nextPath === "/dashboard") {
    setBanner("login-status", "Please sign in to access your Security Dashboard.", "info");
  }

  bindPasswordToggles(root);
  bindGoogleButton({
    authConfig,
    statusBannerId: "login-status",
    nextPath,
    onAuthSuccess,
  });

  root.querySelectorAll("a[data-route]").forEach((a) => {
    a.addEventListener("click", (e) => {
      e.preventDefault();
      onNavigate(a.dataset.route);
    });
  });

  document.getElementById("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    setBanner("login-status", "");
    const email = document.getElementById("login-email").value.trim();
    const password = document.getElementById("login-password").value;
    const rememberMe = document.getElementById("login-remember").checked;

    setFieldError("login-email", "err-login-email", "");
    setFieldError("login-password", "err-login-password", "");
    let valid = true;
    if (!isValidEmail(email)) {
      setFieldError("login-email", "err-login-email", "Enter a valid email address.");
      valid = false;
    }
    if (!password) {
      setFieldError("login-password", "err-login-password", "Password is required.");
      valid = false;
    }
    if (!valid) return;

    const btn = document.getElementById("btn-login-submit");
    btn.disabled = true;
    btn.textContent = "Signing in...";
    try {
      const res = await login({ email, password, remember_me: rememberMe });
      onAuthSuccess(res.user, nextPath || "/dashboard");
    } catch (err) {
      setBanner("login-status", err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Sign In";
    }
  });
}

export function renderSignUpPage({ authConfig, onAuthSuccess, onNavigate }) {
  const root = document.getElementById("app-view");
  let step = 0; // 0: Account Details, 1: Email / OTP Verification
  let pendingEmail = "";
  let simulatedOtp = "";
  let infoMsg = "";

  function render() {
    root.innerHTML = `
      <div class="auth-page-wrap">
        <section class="card auth-card">
          <div class="auth-card-head">
            <div class="shield-badge shield-badge-sm">CS</div>
            <div>
              <h1 class="page-title" style="margin:0;">Create Account</h1>
              <p class="hint" style="margin:2px 0 0;">Set up your CryptoShield AI workspace</p>
            </div>
          </div>

          ${stepperHtml(["Account Details", "Email / OTP Verification", "Dashboard"], step)}

          <div id="signup-status" class="status-banner" style="display:none;margin-bottom:14px;" role="status"></div>

          ${
            step === 0
              ? `
            <form id="signup-step1-form" class="auth-stack" novalidate>
              <div class="field">
                <label for="su-name">Full Name</label>
                <input type="text" id="su-name" autocomplete="name" placeholder="e.g. Alex Morgan" required />
                <div id="err-su-name" class="field-error"></div>
              </div>
              <div class="field">
                <label for="su-email">Email Address</label>
                <input type="email" id="su-email" autocomplete="email" placeholder="you@organization.com" required />
                <div id="err-su-email" class="field-error"></div>
              </div>

              ${passwordFieldHtml({
                id: "su-password",
                errId: "err-su-password",
                label: "Password (min 8 characters)",
                autocomplete: "new-password",
                placeholder: "Create a strong password",
                minlength: 8,
              })}

              <div class="pw-strength-wrap" id="pw-strength-meter" data-strength="empty">
                <div class="pw-strength-bars" aria-hidden="true">
                  <span class="pw-bar"></span>
                  <span class="pw-bar"></span>
                  <span class="pw-bar"></span>
                </div>
                <div class="pw-strength-meta">
                  <span id="pw-strength-tip" class="hint">Use at least 8 characters with uppercase, numbers, and symbols.</span>
                  <span id="pw-strength-label" class="pw-strength-label"></span>
                </div>
              </div>

              ${passwordFieldHtml({
                id: "su-confirm",
                errId: "err-su-confirm",
                label: "Confirm Password",
                autocomplete: "new-password",
                placeholder: "Re-enter password",
                minlength: 8,
              })}

              <button type="submit" class="btn btn-primary btn-block" id="btn-su-continue">Continue to Verification</button>
            </form>

            ${googleContinueBlockHtml()}
            `
              : `
            <div class="local-reset-box" style="margin-top:0;margin-bottom:14px;">
              <div class="hint" style="color:#a5f3fc;margin-bottom:4px;">
                Verification code sent to <strong>${esc(pendingEmail)}</strong>:
              </div>
              ${
                simulatedOtp
                  ? `
                <div class="local-reset-row">
                  <span>One-Time Code: <code id="sim-otp-code">${esc(simulatedOtp)}</code></span>
                  <button type="button" class="btn btn-secondary btn-sm" id="btn-fill-otp">Fill OTP</button>
                </div>`
                  : `<div class="hint">Check your email inbox for the 6-digit verification code.</div>`
              }
            </div>
            <form id="signup-step2-form" class="auth-stack" novalidate>
              <div class="field">
                <label for="su-otp">6-Digit Verification OTP</label>
                <input type="text" id="su-otp" inputmode="numeric" maxlength="10" placeholder="Enter 6-digit OTP" required />
                <div id="err-su-otp" class="field-error"></div>
              </div>
              <div style="display:flex;gap:8px;">
                <button type="button" class="btn btn-secondary" id="btn-su-back">Back</button>
                <button type="submit" class="btn btn-primary" style="flex:1;" id="btn-su-verify">Verify &amp; Enter Dashboard</button>
              </div>
            </form>
            `
          }

          <p class="auth-switch">
            Already registered? <a href="/login" data-route="/login" class="link-btn">Sign in</a>
          </p>
        </section>
      </div>
    `;

    if (infoMsg) {
      setBanner("signup-status", infoMsg, "info");
    }

    bindPasswordToggles(root);

    root.querySelectorAll("a[data-route]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        onNavigate(a.dataset.route);
      });
    });

    if (step === 0) {
      const pwInput = document.getElementById("su-password");
      if (pwInput) {
        pwInput.addEventListener("input", () => updateStrengthMeter(pwInput.value));
      }

      bindGoogleButton({
        authConfig,
        statusBannerId: "signup-status",
        nextPath: "/dashboard",
        onAuthSuccess,
      });

      document.getElementById("signup-step1-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        setBanner("signup-status", "");
        const name = document.getElementById("su-name").value.trim();
        const email = document.getElementById("su-email").value.trim();
        const password = document.getElementById("su-password").value;
        const confirm = document.getElementById("su-confirm").value;

        setFieldError("su-name", "err-su-name", "");
        setFieldError("su-email", "err-su-email", "");
        setFieldError("su-password", "err-su-password", "");
        setFieldError("su-confirm", "err-su-confirm", "");

        let valid = true;
        if (!name) {
          setFieldError("su-name", "err-su-name", "Full name is required.");
          valid = false;
        }
        if (!isValidEmail(email)) {
          setFieldError("su-email", "err-su-email", "Enter a valid email address.");
          valid = false;
        }
        if (password.length < 8) {
          setFieldError("su-password", "err-su-password", "Password must be at least 8 characters.");
          valid = false;
        }
        if (password !== confirm) {
          setFieldError("su-confirm", "err-su-confirm", "Passwords do not match.");
          valid = false;
        }
        if (!valid) return;

        const btn = document.getElementById("btn-su-continue");
        btn.disabled = true;
        btn.textContent = "Sending verification code...";
        try {
          const res = await startSignUp({ name, email, password });
          pendingEmail = res.email || email;
          simulatedOtp = res.simulated_otp || "";
          infoMsg = res.message || "Enter the verification OTP to complete registration.";
          step = 1;
          render();
        } catch (err) {
          setBanner("signup-status", err.message, "error");
        } finally {
          if (btn) {
            btn.disabled = false;
            btn.textContent = "Continue to Verification";
          }
        }
      });
    } else {
      const fillBtn = document.getElementById("btn-fill-otp");
      if (fillBtn) {
        fillBtn.addEventListener("click", () => {
          document.getElementById("su-otp").value = simulatedOtp;
          document.getElementById("su-otp").focus();
        });
      }
      document.getElementById("btn-su-back").addEventListener("click", () => {
        step = 0;
        infoMsg = "";
        render();
      });
      document.getElementById("signup-step2-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        setBanner("signup-status", "");
        const otp = document.getElementById("su-otp").value.trim();
        setFieldError("su-otp", "err-su-otp", "");
        if (!otp) {
          setFieldError("su-otp", "err-su-otp", "Please enter the verification code.");
          return;
        }
        const btn = document.getElementById("btn-su-verify");
        btn.disabled = true;
        btn.textContent = "Verifying...";
        try {
          const res = await verifySignUpOtp({ email: pendingEmail, otp });
          onAuthSuccess(res.user, "/dashboard");
        } catch (err) {
          setBanner("signup-status", err.message, "error");
        } finally {
          btn.disabled = false;
          btn.textContent = "Verify & Enter Dashboard";
        }
      });
    }
  }

  render();
}

export function renderForgotPasswordPage({ onNavigate }) {
  const root = document.getElementById("app-view");
  let step = 0;
  let email = "";
  let resetToken = "";
  let localPreviewToken = "";
  let statusMessage = "";

  function render() {
    root.innerHTML = `
      <div class="auth-page-wrap">
        <section class="card auth-card">
          <div class="auth-card-head">
            <div class="shield-badge shield-badge-sm">CS</div>
            <div>
              <h1 class="page-title" style="margin:0;">Reset Password</h1>
              <p class="hint" style="margin:2px 0 0;">Recover access to your workspace</p>
            </div>
          </div>

          ${stepperHtml(["Enter Email", "Verify Reset Code", "New Password", "Complete"], step)}

          <div id="forgot-status" class="status-banner" style="display:none;margin-bottom:14px;" role="status"></div>

          ${
            step === 0
              ? `
            <form id="fp-step0" class="auth-stack" novalidate>
              <div class="field">
                <label for="fp-email">Registered Email Address</label>
                <input type="email" id="fp-email" value="${esc(email)}" autocomplete="email" placeholder="you@organization.com" required />
                <div id="err-fp-email" class="field-error"></div>
              </div>
              <button type="submit" class="btn btn-primary btn-block" id="btn-fp-send">Send Reset Code</button>
            </form>
            `
              : step === 1
                ? `
            ${
              localPreviewToken
                ? `
              <div class="local-reset-box" style="margin-top:0;margin-bottom:12px;">
                <div class="hint" style="color:#a5f3fc;margin-bottom:4px;">Recovery verification code:</div>
                <div class="local-reset-row">
                  <code id="fp-preview-code">${esc(localPreviewToken)}</code>
                  <button type="button" class="btn btn-secondary btn-sm" id="btn-fp-fill">Fill Code</button>
                </div>
              </div>`
                : ""
            }
            <form id="fp-step1" class="auth-stack" novalidate>
              <div class="field">
                <label for="fp-token">Reset Code</label>
                <input type="text" id="fp-token" value="${esc(resetToken)}" placeholder="Paste your reset code" required />
                <div id="err-fp-token" class="field-error"></div>
              </div>
              <div style="display:flex;gap:8px;">
                <button type="button" class="btn btn-secondary" id="btn-fp-back0">Back</button>
                <button type="submit" class="btn btn-primary" style="flex:1;">Continue to New Password</button>
              </div>
            </form>
            `
                : step === 2
                  ? `
            <form id="fp-step2" class="auth-stack" novalidate>
              ${passwordFieldHtml({
                id: "fp-new-pw",
                errId: "err-fp-new-pw",
                label: "New Password (min 8 characters)",
                autocomplete: "new-password",
                placeholder: "New password",
                minlength: 8,
              })}
              ${passwordFieldHtml({
                id: "fp-confirm-pw",
                errId: "err-fp-confirm-pw",
                label: "Confirm New Password",
                autocomplete: "new-password",
                placeholder: "Confirm new password",
                minlength: 8,
              })}
              <div style="display:flex;gap:8px;">
                <button type="button" class="btn btn-secondary" id="btn-fp-back1">Back</button>
                <button type="submit" class="btn btn-primary" style="flex:1;" id="btn-fp-reset">Update Password</button>
              </div>
            </form>
            `
                  : `
            <div class="subcard" style="text-align:center;">
              <h3 style="margin-top:0;color:var(--emerald);">Password Updated</h3>
              <p>Your password for <strong>${esc(email)}</strong> has been reset successfully.</p>
              <button type="button" class="btn btn-primary btn-block" id="btn-fp-done">Proceed to Login</button>
            </div>
            `
          }

          <p class="auth-switch">
            Remembered your password? <a href="/login" data-route="/login" class="link-btn">Back to Login</a>
          </p>
        </section>
      </div>
    `;

    if (statusMessage) {
      setBanner("forgot-status", statusMessage, step === 3 ? "success" : "info");
    }

    bindPasswordToggles(root);

    root.querySelectorAll("a[data-route]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        onNavigate(a.dataset.route);
      });
    });

    if (step === 0) {
      document.getElementById("fp-step0").addEventListener("submit", async (e) => {
        e.preventDefault();
        setBanner("forgot-status", "");
        const entered = document.getElementById("fp-email").value.trim();
        setFieldError("fp-email", "err-fp-email", "");
        if (!isValidEmail(entered)) {
          setFieldError("fp-email", "err-fp-email", "Enter a valid email address.");
          return;
        }
        const btn = document.getElementById("btn-fp-send");
        btn.disabled = true;
        btn.textContent = "Generating reset code...";
        try {
          const res = await requestPasswordReset(entered);
          email = entered;
          localPreviewToken = res.local_reset_token || "";
          statusMessage = res.message;
          step = 1;
          render();
        } catch (err) {
          setBanner("forgot-status", err.message, "error");
        } finally {
          if (btn) {
            btn.disabled = false;
            btn.textContent = "Send Reset Code";
          }
        }
      });
    } else if (step === 1) {
      const fillBtn = document.getElementById("btn-fp-fill");
      if (fillBtn) {
        fillBtn.addEventListener("click", () => {
          document.getElementById("fp-token").value = localPreviewToken;
        });
      }
      document.getElementById("btn-fp-back0").addEventListener("click", () => {
        step = 0;
        statusMessage = "";
        render();
      });
      document.getElementById("fp-step1").addEventListener("submit", (e) => {
        e.preventDefault();
        const tok = document.getElementById("fp-token").value.trim();
        setFieldError("fp-token", "err-fp-token", "");
        if (!tok) {
          setFieldError("fp-token", "err-fp-token", "Reset code is required.");
          return;
        }
        resetToken = tok;
        statusMessage = "Now choose a strong new password (minimum 8 characters).";
        step = 2;
        render();
      });
    } else if (step === 2) {
      document.getElementById("btn-fp-back1").addEventListener("click", () => {
        step = 1;
        statusMessage = "";
        render();
      });
      document.getElementById("fp-step2").addEventListener("submit", async (e) => {
        e.preventDefault();
        setBanner("forgot-status", "");
        const newPw = document.getElementById("fp-new-pw").value;
        const confirmPw = document.getElementById("fp-confirm-pw").value;
        setFieldError("fp-new-pw", "err-fp-new-pw", "");
        setFieldError("fp-confirm-pw", "err-fp-confirm-pw", "");

        let valid = true;
        if (newPw.length < 8) {
          setFieldError("fp-new-pw", "err-fp-new-pw", "Password must be at least 8 characters.");
          valid = false;
        }
        if (newPw !== confirmPw) {
          setFieldError("fp-confirm-pw", "err-fp-confirm-pw", "Passwords do not match.");
          valid = false;
        }
        if (!valid) return;

        const btn = document.getElementById("btn-fp-reset");
        btn.disabled = true;
        btn.textContent = "Updating...";
        try {
          const res = await resetPassword({ email, token: resetToken, new_password: newPw });
          statusMessage = res.message;
          step = 3;
          render();
        } catch (err) {
          setBanner("forgot-status", err.message, "error");
        } finally {
          if (btn) {
            btn.disabled = false;
            btn.textContent = "Update Password";
          }
        }
      });
    } else if (step === 3) {
      document.getElementById("btn-fp-done").addEventListener("click", () => onNavigate("/login"));
    }
  }

  render();
}
