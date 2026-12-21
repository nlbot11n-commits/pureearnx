/* =========================================================
   PUREEARNX ADMIN FRONTEND
   Separate static admin UI.
   Backend/API remains in worker.js.
========================================================= */

(function () {
  "use strict";

  const API = "/api";

  function $(selector) {
    return document.querySelector(selector);
  }

  function escapeHTML(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }

  function formatDate(value) {
    if (!value) return "—";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toLocaleString();
  }

  async function api(path, options = {}) {
    const response = await fetch(API + path, {
      credentials: "include",
      cache: "no-store",
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...(options.headers || {})
      }
    });

    let data = {};
    try {
      data = await response.json();
    } catch (_) {}

    if (!response.ok) {
      const message = data.message || data.error || "Request failed.";
      const error = new Error(message);
      error.status = response.status;
      error.data = data;
      throw error;
    }

    return data;
  }

  function showToast(message, type = "normal") {
    const toast = $("#toast");
    if (!toast) return;

    toast.textContent = message;
    toast.className = "toast show " + type;

    clearTimeout(showToast.timer);
    showToast.timer = setTimeout(() => {
      toast.className = "toast";
    }, 3200);
  }

  function showLoginMessage(message, type = "error") {
    const box = $("#loginMessage");
    if (!box) return;
    box.textContent = message;
    box.className = "form-message " + type;
  }

  async function initLogin() {
    const form = $("#adminLoginForm");
    if (!form) return;

    // If already logged in, go directly to dashboard.
    try {
      const me = await api("/admin/me");
      if (me && (me.admin || me.user || me.authenticated)) {
        window.location.href = "./admin-dashboard.html";
        return;
      }
    } catch (_) {}

    form.addEventListener("submit", async function (event) {
      event.preventDefault();

      const button = $("#loginBtn");
      const username = $("#username").value.trim();
      const password = $("#password").value;

      if (!username || !password) {
        showLoginMessage("Username and password are required.");
        return;
      }

      button.disabled = true;
      button.textContent = "Signing in...";
      showLoginMessage("");

      try {
        const result = await api("/admin/login", {
          method: "POST",
          body: JSON.stringify({ username, password })
        });

        if (result && result.success === false) {
          throw new Error(result.message || "Login failed.");
        }

        window.location.href = "./admin-dashboard.html";
      } catch (error) {
        showLoginMessage(error.message || "Login failed.");
        button.disabled = false;
        button.textContent = "Sign In";
      }
    });
  }

  async function getAdmin() {
    const result = await api("/admin/me");

    // Different safe response shapes are accepted because the
    // existing Worker may return the admin object directly or nested.
    const admin = result.admin || result.user || result;

    if (!admin || result.authenticated === false) {
      throw new Error("Admin session expired.");
    }

    return admin;
  }

  function getSubmissionId(item) {
    return item.id ?? item.submission_id ?? item.submissionId;
  }

  function renderSubmission(item) {
    const id = getSubmissionId(item);
    const taskName = item.task_title || item.task_name || item.title || item.task_id || "Task";
    const userName = item.mobile || item.user_mobile || item.user_id || item.customer || "User";
    const proof = item.proof || item.proof_url || item.screenshot || "";

    return `
      <article class="submission-card">
        <div class="submission-main">
          <div class="submission-title-row">
            <h3>${escapeHTML(taskName)}</h3>
            <span class="status-badge pending">${escapeHTML(item.status || "pending")}</span>
          </div>

          <div class="submission-meta">
            <span><b>User:</b> ${escapeHTML(userName)}</span>
            <span><b>Submitted:</b> ${escapeHTML(formatDate(item.created_at))}</span>
            <span><b>Reward:</b> ৳${escapeHTML(item.reward ?? 0)}</span>
          </div>

          ${
            proof
              ? `<div class="proof-box"><b>Proof:</b><div>${escapeHTML(proof)}</div></div>`
              : `<div class="proof-box muted">No proof text supplied.</div>`
          }
        </div>

        <div class="submission-actions">
          <button class="btn btn-success" data-action="approve" data-id="${escapeHTML(id)}">Approve</button>
          <button class="btn btn-danger" data-action="reject" data-id="${escapeHTML(id)}">Reject</button>
        </div>
      </article>
    `;
  }

  function bindSubmissionActions(container) {
    if (!container) return;

    container.querySelectorAll("[data-action]").forEach((button) => {
      button.addEventListener("click", async function () {
        const action = button.dataset.action;
        const id = button.dataset.id;

        if (!id) {
          showToast("Submission ID is missing.", "error");
          return;
        }

        const confirmText = action === "approve"
          ? "Approve this task submission?"
          : "Reject this task submission?";

        if (!window.confirm(confirmText)) return;

        button.disabled = true;
        const oldText = button.textContent;
        button.textContent = action === "approve" ? "Approving..." : "Rejecting...";

        try {
          const path = `/admin/task-submissions/${encodeURIComponent(id)}/${action}`;
          const result = await api(path, {
            method: "POST",
            body: JSON.stringify({})
          });

          if (result && result.success === false) {
            throw new Error(result.message || `Unable to ${action} submission.`);
          }

          showToast(
            action === "approve"
              ? "Submission approved."
              : "Submission rejected.",
            "success"
          );

          await loadSubmissions();
        } catch (error) {
          showToast(error.message || "Action failed.", "error");
          button.disabled = false;
          button.textContent = oldText;
        }
      });
    });
  }

  async function loadSubmissions() {
    const containers = [
      $("#submissionsOverview"),
      $("#submissionsPage")
    ].filter(Boolean);

    containers.forEach((container) => {
      container.innerHTML = `<div class="loading-state">Loading submissions...</div>`;
    });

    try {
      const result = await api("/admin/task-submissions");

      let items = [];
      if (Array.isArray(result)) {
        items = result;
      } else if (Array.isArray(result.submissions)) {
        items = result.submissions;
      } else if (Array.isArray(result.data)) {
        items = result.data;
      } else if (Array.isArray(result.items)) {
        items = result.items;
      }

      $("#pendingCount").textContent = items.length;

      if (!items.length) {
        containers.forEach((container) => {
          container.innerHTML = `
            <div class="empty-state compact">
              <div class="empty-icon">✓</div>
              <h3>No pending submissions</h3>
              <p>Everything is currently reviewed.</p>
            </div>
          `;
        });
        return;
      }

      containers.forEach((container) => {
        container.innerHTML = items.map(renderSubmission).join("");
        bindSubmissionActions(container);
      });
    } catch (error) {
      containers.forEach((container) => {
        container.innerHTML = `
          <div class="error-state">
            <strong>Could not load submissions.</strong>
            <p>${escapeHTML(error.message || "Unknown error")}</p>
          </div>
        `;
      });

      if (error.status === 401 || error.status === 403) {
        setTimeout(() => {
          window.location.href = "./admin.html";
        }, 700);
      }
    }
  }

  function setupNavigation() {
    document.querySelectorAll(".nav-item[data-section]").forEach((item) => {
      item.addEventListener("click", function (event) {
        event.preventDefault();

        const section = item.dataset.section;

        document.querySelectorAll(".nav-item").forEach((nav) => nav.classList.remove("active"));
        item.classList.add("active");

        const overview = $("#overviewSection");
        const submissions = $("#submissionsSection");
        const placeholder = $("#placeholderSection");

        overview.classList.add("hidden");
        submissions.classList.add("hidden");
        placeholder.classList.add("hidden");

        if (section === "overview") {
          overview.classList.remove("hidden");
        } else if (section === "submissions") {
          submissions.classList.remove("hidden");
        } else {
          placeholder.classList.remove("hidden");
        }
      });
    });
  }

  async function logout() {
    try {
      await api("/admin/logout", {
        method: "POST",
        body: JSON.stringify({})
      });
    } catch (_) {}

    window.location.href = "./admin.html";
  }

  async function initDashboard() {
    try {
      const admin = await getAdmin();

      const name =
        admin.username ||
        admin.name ||
        admin.mobile ||
        admin.id ||
        "Administrator";

      $("#adminName").textContent = name;
      $("#adminStatus").textContent = "Active";

      setupNavigation();

      $("#logoutBtn").addEventListener("click", logout);
      $("#refreshBtn").addEventListener("click", loadSubmissions);
      $("#refreshSubmissionsBtn").addEventListener("click", loadSubmissions);

      await loadSubmissions();
    } catch (error) {
      if ($("#adminName")) {
        $("#adminName").textContent = "Session expired";
      }

      window.location.href = "./admin.html";
    }
  }

  window.PureEarnXAdmin = {
    initLogin,
    initDashboard
  };
})();
