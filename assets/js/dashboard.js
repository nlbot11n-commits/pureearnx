/* =========================================================
   PUREEARNX DASHBOARD
========================================================= */

(function () {
  "use strict";


  /* =======================================================
     HELPERS
  ======================================================= */

  function money(value) {
    const number = Number(value || 0);

    return "৳" + number.toFixed(2);
  }


  function escapeHTML(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }


  async function api(url, options) {

    const config = options || {};

    config.credentials = "include";

    const response = await fetch(url, config);

    let data;

    try {
      data = await response.json();
    } catch (error) {
      throw new Error("Invalid server response.");
    }

    if (!response.ok || data.success === false) {
      throw new Error(
        data.error ||
        data.message ||
        "Request failed."
      );
    }

    return data;
  }


  /* =======================================================
     ELEMENTS
  ======================================================= */

  const loadingBox =
    document.getElementById("loadingBox");

  const dashboardContent =
    document.getElementById("dashboardContent");

  const errorBox =
    document.getElementById("errorBox");

  const errorText =
    document.getElementById("errorText");

  const welcomeText =
    document.getElementById("welcomeText");

  const balance =
    document.getElementById("balance");

  const totalEarned =
    document.getElementById("totalEarned");

  const totalWithdrawn =
    document.getElementById("totalWithdrawn");

  const vipBox =
    document.getElementById("vipBox");

  const tasksCompleted =
    document.getElementById("tasksCompleted");

  const tasksRemaining =
    document.getElementById("tasksRemaining");

  const taskLimit =
    document.getElementById("taskLimit");

  const logoutBtn =
    document.getElementById("logoutBtn");


  /* =======================================================
     SHOW ERROR
  ======================================================= */

  function showError(message) {

    loadingBox.classList.add("hidden");

    dashboardContent.classList.add("hidden");

    errorBox.classList.remove("hidden");

    errorText.textContent =
      message || "Please login again.";
  }


  /* =======================================================
     LOAD USER
  ======================================================= */

  async function loadUser() {

    const data = await api("/api/auth/me");

    if (!data.user) {
      throw new Error("Authentication required.");
    }

    return data.user;
  }


  /* =======================================================
     LOAD VIP
  ======================================================= */

  async function loadVIP() {

    try {

      const data = await api("/api/vip/me");

      if (!data.membership) {

        vipBox.innerHTML =
          '<div class="vip-inactive">' +
          "No active VIP membership." +
          "</div>";

        return null;
      }


      const membership =
        data.membership;


      const planName =
        escapeHTML(
          membership.plan_name ||
          membership.name ||
          "VIP"
        );


      const reward =
        money(
          membership.task_reward
        );


      const limit =
        Number(
          membership.task_limit || 0
        );


      let expiresText = "";

      if (membership.expires_at) {

        expiresText =
          "<br>Expires: " +
          escapeHTML(
            membership.expires_at
          );
      }


      vipBox.innerHTML =
        '<div class="vip-active">' +
          '<div class="vip-name">' +
            planName +
          "</div>" +

          '<div class="vip-info">' +
            "Daily tasks: " +
            limit +
            "<br>" +

            "Reward per task: " +
            reward +

            expiresText +

          "</div>" +
        "</div>";


      return membership;

    } catch (error) {

      vipBox.innerHTML =
        '<div class="vip-inactive">' +
        "Unable to load VIP information." +
        "</div>";

      return null;
    }
  }


  /* =======================================================
     LOAD TASK SUMMARY
  ======================================================= */

  async function loadTaskSummary() {

    try {

      const data =
        await api("/api/tasks");


      const summary =
        data.daily || {};


      const completed =
        Number(
          summary.completed ||
          summary.used ||
          0
        );


      const limit =
        Number(
          summary.limit ||
          summary.daily_limit ||
          0
        );


      const remaining =
        Math.max(
          0,
          limit - completed
        );


      tasksCompleted.textContent =
        completed;


      tasksRemaining.textContent =
        remaining;


      taskLimit.textContent =
        limit;


      return data;

    } catch (error) {

      tasksCompleted.textContent =
        "0";

      tasksRemaining.textContent =
        "0";

      taskLimit.textContent =
        "0";

      return null;
    }
  }


  /* =======================================================
     LOAD DASHBOARD
  ======================================================= */

  async function loadDashboard() {

    try {

      const user =
        await loadUser();


      /*
       * User information
       */

      const mobile =
        user.mobile ||
        user.phone ||
        "";


      welcomeText.textContent =
        mobile
          ? "Welcome, " + mobile
          : "Welcome";


      /*
       * Wallet information
       */

      balance.textContent =
        money(
          user.balance
        );


      totalEarned.textContent =
        money(
          user.total_earned
        );


      totalWithdrawn.textContent =
        money(
          user.total_withdrawn
        );


      /*
       * VIP
       */

      await loadVIP();


      /*
       * Tasks
       */

      await loadTaskSummary();


      /*
       * Show dashboard
       */

      loadingBox.classList.add("hidden");

      errorBox.classList.add("hidden");

      dashboardContent.classList.remove("hidden");

    } catch (error) {

      console.error(
        "Dashboard error:",
        error
      );

      showError(
        error.message ||
        "Unable to load dashboard."
      );
    }
  }


  /* =======================================================
     LOGOUT
  ======================================================= */

  if (logoutBtn) {

    logoutBtn.addEventListener(
      "click",
      async function () {

        logoutBtn.disabled = true;

        logoutBtn.textContent =
          "Logging out...";

        try {

          await api(
            "/api/auth/logout",
            {
              method: "POST"
            }
          );

        } catch (error) {

          console.error(
            "Logout error:",
            error
          );

        } finally {

          window.location.href = "/";
        }

      }
    );
  }


  /* =======================================================
     START
  ======================================================= */

  loadDashboard();

})();
