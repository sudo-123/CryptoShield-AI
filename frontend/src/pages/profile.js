// Protected Profile Page: /profile
import { changePassword, updateProfile } from "/src/services/api.js";
import { esc, getInitials, setBanner, setFieldError } from "/src/utils/ui.js";

export function renderProfilePage({ user, onUserUpdated, onLogout, onNavigate }) {
  const root = document.getElementById("app-view");
  const providerLabel = user.auth_provider.includes("google")
    ? user.auth_provider === "local+google"
      ? "Local + Google"
      : "Google OAuth"
    : "Local Email & Password";

  const avatarHtml = user.avatar_url
    ? `<img class="profile-avatar-lg" src="${esc(user.avatar_url)}" alt="" referrerpolicy="no-referrer" />`
    : `<div class="profile-avatar-lg">${esc(getInitials(user.display_name, user.email))}</div>`;

  root.innerHTML = `
    <div class="dashboard-layout">
      <aside class="sidebar card">
        <div class="sidebar-title">Account Menu</div>
        <button type="button" class="side-link" data-route="/dashboard">Security Dashboard</button>
        <button type="button" class="side-link active" data-route="/profile">Profile &amp; Security</button>
        <button type="button" class="side-link" data-route="/feedback">Send Feedback</button>
        <hr class="sidebar-sep" />
        <button type="button" class="side-link side-logout" id="profile-logout-btn">Logout</button>
      </aside>

      <div class="dashboard-main">
        <section class="card">
          <div class="profile-header">
            ${avatarHtml}
            <div>
              <h1 class="page-title" style="margin:0;">${esc(user.display_name)}</h1>
              <div class="hint">${esc(user.email)} &bull; <span class="user-provider-tag">${esc(providerLabel)}</span></div>
              <div class="hint" style="margin-top:4px;">Member since ${esc(String(user.created_at || "").slice(0, 10))}</div>
            </div>
          </div>
        </section>

        <div class="two-col">
          <section class="card">
            <h2 style="margin-top:0;font-size:17px;">Edit Profile Details</h2>
            <div id="profile-status" class="status-banner" style="display:none;margin-bottom:12px;" role="status"></div>
            <form id="profile-form" class="auth-stack" novalidate>
              <div class="field">
                <label for="prof-name">Display Name</label>
                <input type="text" id="prof-name" value="${esc(user.display_name)}" maxlength="80" required />
                <div id="err-prof-name" class="field-error"></div>
              </div>
              <div class="field">
                <label for="prof-email">Email Address (Read-only)</label>
                <input type="email" id="prof-email" value="${esc(user.email)}" disabled />
              </div>
              <button type="submit" class="btn btn-primary" id="btn-prof-save">Save Profile</button>
            </form>
          </section>

          <section class="card">
            <h2 style="margin-top:0;font-size:17px;">${user.has_local_password ? "Change Password" : "Set Local Password"}</h2>
            <div id="pw-status" class="status-banner" style="display:none;margin-bottom:12px;" role="status"></div>
            <form id="change-pw-form" class="auth-stack" novalidate>
              ${
                user.has_local_password
                  ? `
                <div class="field">
                  <label for="cp-current">Current Password</label>
                  <input type="password" id="cp-current" autocomplete="current-password" required />
                  <div id="err-cp-current" class="field-error"></div>
                </div>`
                  : `<p class="hint" style="margin:0;">Your account uses Google Sign-In. You can optionally set a local password below.</p>`
              }
              <div class="field">
                <label for="cp-new">New Password (min 8 characters)</label>
                <input type="password" id="cp-new" autocomplete="new-password" minlength="8" required />
                <div id="err-cp-new" class="field-error"></div>
              </div>
              <div class="field">
                <label for="cp-confirm">Confirm New Password</label>
                <input type="password" id="cp-confirm" autocomplete="new-password" minlength="8" required />
                <div id="err-cp-confirm" class="field-error"></div>
              </div>
              <button type="submit" class="btn btn-secondary" id="btn-cp-save">Update Password</button>
            </form>
          </section>
        </div>
      </div>
    </div>
  `;

  root.querySelectorAll(".side-link[data-route]").forEach((btn) => {
    btn.addEventListener("click", () => onNavigate(btn.dataset.route));
  });
  document.getElementById("profile-logout-btn").addEventListener("click", onLogout);

  document.getElementById("profile-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    setBanner("profile-status", "");
    const name = document.getElementById("prof-name").value.trim();
    setFieldError("prof-name", "err-prof-name", "");
    if (!name) {
      setFieldError("prof-name", "err-prof-name", "Display name is required.");
      return;
    }
    const btn = document.getElementById("btn-prof-save");
    btn.disabled = true;
    btn.textContent = "Saving...";
    try {
      const res = await updateProfile({ name });
      onUserUpdated(res.user);
      setBanner("profile-status", "Profile updated successfully.", "success");
    } catch (err) {
      setBanner("profile-status", err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Save Profile";
    }
  });

  document.getElementById("change-pw-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    setBanner("pw-status", "");
    const currentPw = document.getElementById("cp-current")?.value || "";
    const newPw = document.getElementById("cp-new").value;
    const confirmPw = document.getElementById("cp-confirm").value;

    if (user.has_local_password) setFieldError("cp-current", "err-cp-current", "");
    setFieldError("cp-new", "err-cp-new", "");
    setFieldError("cp-confirm", "err-cp-confirm", "");

    let valid = true;
    if (user.has_local_password && !currentPw) {
      setFieldError("cp-current", "err-cp-current", "Current password is required.");
      valid = false;
    }
    if (newPw.length < 8) {
      setFieldError("cp-new", "err-cp-new", "New password must be at least 8 characters.");
      valid = false;
    }
    if (newPw !== confirmPw) {
      setFieldError("cp-confirm", "err-cp-confirm", "Passwords do not match.");
      valid = false;
    }
    if (!valid) return;

    const btn = document.getElementById("btn-cp-save");
    btn.disabled = true;
    btn.textContent = "Updating...";
    try {
      const res = await changePassword({ current_password: currentPw, new_password: newPw });
      document.getElementById("change-pw-form").reset();
      setBanner("pw-status", res.message, "success");
    } catch (err) {
      setBanner("pw-status", err.message, "error");
    } finally {
      btn.disabled = false;
      btn.textContent = "Update Password";
    }
  });
}
