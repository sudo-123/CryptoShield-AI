// History API SPA Router, Auth Guard, and Hierarchical Breadcrumb Controller
import { renderBreadcrumbs, renderFooter, renderNavbar } from "/src/components/navbar.js";
import {
  renderForgotPasswordPage,
  renderLoginPage,
  renderSignUpPage,
} from "/src/pages/auth.js";
import { getActiveScanId, renderDashboardPage } from "/src/pages/dashboard.js";
import { renderFeedbackPage } from "/src/pages/feedback.js";
import { renderProfilePage } from "/src/pages/profile.js";
import {
  renderAboutPage,
  renderContactPage,
  renderHomePage,
  renderNotFoundPage,
  renderPrivacyPage,
  renderTermsPage,
} from "/src/pages/public.js";
import {
  fetchAuthConfig,
  fetchCurrentUser,
  fetchHealth,
  logout,
} from "/src/services/api.js";

const state = {
  user: null,
  authConfig: { google_enabled: false, redirect_uri: "" },
  health: null,
};

const BREADCRUMB_MAP = {
  "/": [{ label: "Home", path: "/" }],
  "/about": [{ label: "Home", path: "/" }, { label: "About", path: "/about" }],
  "/contact": [{ label: "Home", path: "/" }, { label: "Contact", path: "/contact" }],
  "/privacy": [{ label: "Home", path: "/" }, { label: "Privacy", path: "/privacy" }],
  "/terms": [{ label: "Home", path: "/" }, { label: "Terms", path: "/terms" }],
  "/login": [
    { label: "Home", path: "/" },
    { label: "Authentication" },
    { label: "Login", path: "/login" },
  ],
  "/signup": [
    { label: "Home", path: "/" },
    { label: "Authentication" },
    { label: "Sign Up", path: "/signup" },
  ],
  "/forgot-password": [
    { label: "Home", path: "/" },
    { label: "Authentication" },
    { label: "Forgot Password", path: "/forgot-password" },
  ],
  "/dashboard": [{ label: "Home", path: "/" }, { label: "Dashboard", path: "/dashboard" }],
  "/profile": [
    { label: "Home", path: "/" },
    { label: "Dashboard", path: "/dashboard" },
    { label: "Profile", path: "/profile" },
  ],
  "/feedback": [{ label: "Home", path: "/" }, { label: "Feedback", path: "/feedback" }],
};

function normalizePath(rawPath) {
  if (!rawPath) return "/";
  const clean = rawPath.split("?")[0].split("#")[0];
  if (clean.length > 1 && clean.endsWith("/")) {
    return clean.slice(0, -1);
  }
  return clean || "/";
}

function navigate(targetUrl, { replace = false } = {}) {
  const current = window.location.pathname + window.location.search;
  if (current !== targetUrl) {
    if (replace) {
      window.history.replaceState({}, "", targetUrl);
    } else {
      window.history.pushState({}, "", targetUrl);
    }
  }
  renderRoute();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

async function handleLogout() {
  try {
    await logout();
  } catch {
    // Clear client state even if session already expired
  }
  if (window.google?.accounts?.id) {
    try {
      window.google.accounts.id.disableAutoSelect();
    } catch {
      // Non-fatal
    }
  }
  state.user = null;
  navigate("/login");
}

async function renderRoute() {
  const path = normalizePath(window.location.pathname);
  const params = new URLSearchParams(window.location.search);

  // Protected routes guard
  if ((path === "/dashboard" || path === "/profile") && !state.user) {
    const nextTarget = encodeURIComponent(path);
    navigate(`/login?next=${nextTarget}`, { replace: true });
    return;
  }

  // Redirect already signed-in users away from login/signup
  if ((path === "/login" || path === "/signup") && state.user) {
    navigate("/dashboard", { replace: true });
    return;
  }

  renderNavbar({
    currentPath: path,
    user: state.user,
    onNavigate: (p) => navigate(p),
    onLogout: handleLogout,
  });

  renderBreadcrumbs(
    BREADCRUMB_MAP[path] || [{ label: "Home", path: "/" }, { label: "Not Found" }],
    (p) => navigate(p)
  );

  renderFooter({
    currentPath: path,
    health: state.health,
    onNavigate: (p) => navigate(p),
  });

  if (path === "/") {
    renderHomePage({ user: state.user, onNavigate: (p) => navigate(p) });
    return;
  }
  if (path === "/about") {
    renderAboutPage({ onNavigate: (p) => navigate(p) });
    return;
  }
  if (path === "/contact") {
    renderContactPage({ user: state.user });
    return;
  }
  if (path === "/privacy") {
    renderPrivacyPage();
    return;
  }
  if (path === "/terms") {
    renderTermsPage();
    return;
  }
  if (path === "/login") {
    const nextPath = params.get("next") || "/dashboard";
    const queryError = params.get("auth_error") || "";
    renderLoginPage({
      authConfig: state.authConfig,
      nextPath,
      queryError,
      onAuthSuccess: (user, dest) => {
        state.user = user;
        navigate(dest || "/dashboard");
      },
      onNavigate: (p) => navigate(p),
    });
    return;
  }
  if (path === "/signup") {
    renderSignUpPage({
      authConfig: state.authConfig,
      onAuthSuccess: (user, dest) => {
        state.user = user;
        navigate(dest || "/dashboard");
      },
      onNavigate: (p) => navigate(p),
    });
    return;
  }
  if (path === "/forgot-password") {
    renderForgotPasswordPage({ onNavigate: (p) => navigate(p) });
    return;
  }
  if (path === "/dashboard") {
    await renderDashboardPage({
      user: state.user,
      onNavigate: (p) => navigate(p),
      onLogout: handleLogout,
    });
    return;
  }
  if (path === "/profile") {
    renderProfilePage({
      user: state.user,
      onUserUpdated: (updatedUser) => {
        state.user = updatedUser;
        renderNavbar({
          currentPath: path,
          user: state.user,
          onNavigate: (p) => navigate(p),
          onLogout: handleLogout,
        });
      },
      onLogout: handleLogout,
      onNavigate: (p) => navigate(p),
    });
    return;
  }
  if (path === "/feedback") {
    await renderFeedbackPage({
      user: state.user,
      activeScanId: getActiveScanId(),
      onNavigate: (p) => navigate(p),
    });
    return;
  }

  renderNotFoundPage({ path, user: state.user, onNavigate: (p) => navigate(p) });
}

async function init() {
  try {
    const [health, authCfg, me] = await Promise.all([
      fetchHealth().catch(() => null),
      fetchAuthConfig().catch(() => state.authConfig),
      fetchCurrentUser().catch(() => ({ authenticated: false, user: null })),
    ]);
    state.health = health;
    state.authConfig = authCfg || state.authConfig;
    state.user = me?.authenticated ? me.user : null;
  } catch {
    state.user = null;
  }

  window.addEventListener("popstate", () => {
    renderRoute();
  });

  await renderRoute();
}

init();
