// Utility & Engagement Page: /feedback
import { fetchFeedback, submitFeedback } from "/src/services/api.js";
import { esc, isValidEmail, setBanner, setFieldError } from "/src/utils/ui.js";

export async function renderFeedbackPage({ user, activeScanId, onNavigate }) {
  const root = document.getElementById("app-view");
  let selectedRating = 5;
  let submitted = false;
  let lastSubmission = null;

  function render() {
    root.innerHTML = `
      <div class="two-col">
        <section class="card">
          <h1 class="page-title" style="margin-bottom:4px;">Share Feedback</h1>
          <p class="hint" style="margin-bottom:14px;">Help improve CryptoShield AI's scanner accuracy, PQC recommendations, and dashboard usability.</p>

          <div id="fb-page-status" class="status-banner" style="display:none;margin-bottom:12px;" role="status"></div>

          ${
            submitted && lastSubmission
              ? `
            <div class="subcard thank-you-box">
              <div class="hero-badge" style="margin-bottom:8px;">FEEDBACK RECEIVED</div>
              <h2 style="margin:0 0 6px;color:var(--emerald);">Thank You for Your Feedback!</h2>
              <p style="margin:0 0 12px;color:#cbd5e1;">
                Your <strong>${esc(lastSubmission.rating)}-star</strong> (${esc(lastSubmission.category)}) feedback
                "<em>${esc(lastSubmission.subject)}</em>" has been saved.
              </p>
              <div style="display:flex;gap:10px;flex-wrap:wrap;">
                <button type="button" class="btn btn-primary" id="btn-fb-another">Submit More Feedback</button>
                ${user ? '<button type="button" class="btn btn-secondary" id="btn-fb-dash">Back to Dashboard</button>' : '<button type="button" class="btn btn-secondary" id="btn-fb-home">Back to Home</button>'}
              </div>
            </div>
            `
              : `
            <form id="feedback-page-form" class="auth-stack" novalidate>
              <div class="form-row">
                <div class="field grow">
                  <label for="fbp-name">Your Name</label>
                  <input type="text" id="fbp-name" value="${esc(user?.display_name || "")}" placeholder="Optional" />
                </div>
                <div class="field grow">
                  <label for="fbp-email">Email</label>
                  <input type="email" id="fbp-email" value="${esc(user?.email || "")}" placeholder="Optional" />
                  <div id="err-fbp-email" class="field-error"></div>
                </div>
              </div>

              <div class="form-row">
                <div class="field grow">
                  <label for="fbp-category">Category</label>
                  <select id="fbp-category">
                    <option value="general">General</option>
                    <option value="suggestion">Suggestion</option>
                    <option value="bug">Bug</option>
                    <option value="accuracy">Scan / PQC Accuracy</option>
                    <option value="ux">UI / UX</option>
                  </select>
                </div>
                <div class="field grow">
                  <label>Star Rating (1–5)</label>
                  <div class="star-rating" id="fbp-stars" role="radiogroup" aria-label="Star rating">
                    ${[1, 2, 3, 4, 5]
                      .map(
                        (r) =>
                          `<button type="button" class="star-btn ${r <= selectedRating ? "active" : ""}" data-rating="${r}" aria-label="${r} stars">&#9733;</button>`
                      )
                      .join("")}
                  </div>
                </div>
              </div>

              <div class="field">
                <label for="fbp-subject">Subject</label>
                <input type="text" id="fbp-subject" maxlength="140" placeholder="Short summary (e.g. Suggestion for ML-KEM report)" required />
                <div id="err-fbp-subject" class="field-error"></div>
              </div>

              <div class="field">
                <label for="fbp-message">Message</label>
                <textarea id="fbp-message" rows="4" maxlength="2000" placeholder="Share details, steps to reproduce a bug, or feature suggestions..." required></textarea>
                <div id="err-fbp-message" class="field-error"></div>
              </div>

              ${
                activeScanId
                  ? `<div class="hint">Linked active scan: <code>${esc(activeScanId)}</code></div>`
                  : ""
              }

              <button type="submit" class="btn btn-primary" id="btn-fbp-submit">Submit Feedback</button>
            </form>
            `
          }
        </section>

        <section class="card">
          <h2 style="margin-top:0;font-size:17px;">Recent Community &amp; Reviewer Feedback</h2>
          <div id="fbp-list" class="feedback-list" style="max-height:460px;">Loading feedback...</div>
        </section>
      </div>
    `;

    if (submitted) {
      document.getElementById("btn-fb-another").addEventListener("click", () => {
        submitted = false;
        selectedRating = 5;
        render();
        loadFeedbackList();
      });
      const dashBtn = document.getElementById("btn-fb-dash");
      if (dashBtn) dashBtn.addEventListener("click", () => onNavigate("/dashboard"));
      const homeBtn = document.getElementById("btn-fb-home");
      if (homeBtn) homeBtn.addEventListener("click", () => onNavigate("/home"));
    } else {
      root.querySelectorAll("#fbp-stars .star-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          selectedRating = Number(btn.dataset.rating);
          root.querySelectorAll("#fbp-stars .star-btn").forEach((b) => {
            b.classList.toggle("active", Number(b.dataset.rating) <= selectedRating);
          });
        });
      });

      document.getElementById("feedback-page-form").addEventListener("submit", async (e) => {
        e.preventDefault();
        setBanner("fb-page-status", "");
        const name = document.getElementById("fbp-name").value.trim();
        const email = document.getElementById("fbp-email").value.trim();
        const category = document.getElementById("fbp-category").value;
        const subject = document.getElementById("fbp-subject").value.trim();
        const message = document.getElementById("fbp-message").value.trim();

        setFieldError("fbp-email", "err-fbp-email", "");
        setFieldError("fbp-subject", "err-fbp-subject", "");
        setFieldError("fbp-message", "err-fbp-message", "");

        let valid = true;
        if (email && !isValidEmail(email)) {
          setFieldError("fbp-email", "err-fbp-email", "Enter a valid email address or leave blank.");
          valid = false;
        }
        if (!subject) {
          setFieldError("fbp-subject", "err-fbp-subject", "Subject is required.");
          valid = false;
        }
        if (!message) {
          setFieldError("fbp-message", "err-fbp-message", "Feedback message is required.");
          valid = false;
        }
        if (!valid) return;

        const btn = document.getElementById("btn-fbp-submit");
        btn.disabled = true;
        btn.textContent = "Submitting...";
        try {
          const res = await submitFeedback({
            name,
            email,
            category,
            rating: selectedRating,
            subject,
            message,
            scan_id: activeScanId || null,
          });
          lastSubmission = res.feedback;
          submitted = true;
          render();
          await loadFeedbackList();
        } catch (err) {
          setBanner("fb-page-status", err.message, "error");
        } finally {
          if (btn) {
            btn.disabled = false;
            btn.textContent = "Submit Feedback";
          }
        }
      });
    }
  }

  async function loadFeedbackList() {
    const listEl = document.getElementById("fbp-list");
    if (!listEl) return;
    try {
      const { feedback } = await fetchFeedback();
      if (!feedback || !feedback.length) {
        listEl.innerHTML = '<div class="hint">No feedback entries recorded yet.</div>';
        return;
      }
      listEl.innerHTML = feedback
        .map((item) => {
          const stars = "\u2605".repeat(item.rating) + "\u2606".repeat(Math.max(0, 5 - item.rating));
          const when = String(item.created_at || "").slice(0, 16).replace("T", " ");
          return `
            <div class="feedback-item">
              <div class="feedback-item-top">
                <div><strong>${esc(item.subject)}</strong> <span class="badge b-inventory_gap">${esc(item.category)}</span></div>
                <div style="color:#fbbf24;font-weight:700;" aria-label="${item.rating} stars">${stars}</div>
              </div>
              <div style="color:#cbd5e1;margin-bottom:4px;">${esc(item.message)}</div>
              <div class="hint">By ${esc(item.name)} (${esc(item.author_provider)})${item.scan_id ? ` &bull; Scan <code>${esc(item.scan_id)}</code>` : ""} &bull; ${esc(when)}</div>
            </div>
          `;
        })
        .join("");
    } catch (err) {
      listEl.innerHTML = `<div class="hint" style="color:#fda4af;">Failed to load feedback: ${esc(err.message)}</div>`;
    }
  }

  render();
  await loadFeedbackList();
}
