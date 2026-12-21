const APP_NAME = "PUREEARNX";

const SESSION_COOKIE = "pureearnx_session";
const SESSION_MAX_AGE = 60 * 60 * 24 * 7; // 7 days

const PBKDF2_ITERATIONS = 100000;
const PBKDF2_HASH = "SHA-256";
const PASSWORD_SALT_BYTES = 16;


/* =========================================================
   RESPONSE HELPERS
========================================================= */

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Credentials": "true",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
      ...extraHeaders
    }
  });
}

function html(content, status = 200) {
  return new Response(content, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8"
    }
  });
}

function errorResponse(message, status = 400) {
  return json({
    success: false,
    error: message
  }, status);
}


/* =========================================================
   CORS / PREFLIGHT
========================================================= */

function handleOptions() {
  return new Response(null, {
    status: 204,
    headers: {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Credentials": "true",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS"
    }
  });
}


/* =========================================================
   RANDOM / ID HELPERS
========================================================= */

function randomHex(bytes = 16) {
  const array = new Uint8Array(bytes);
  crypto.getRandomValues(array);

  return Array.from(array)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function createId(prefix = "") {
  return prefix + randomHex(16);
}


/* =========================================================
   DATE HELPERS
========================================================= */

function nowISO() {
  return new Date().toISOString();
}

function addDaysISO(date, days) {
  const d = new Date(date);
  d.setUTCDate(d.getUTCDate() + Number(days));
  return d.toISOString();
}


/* =========================================================
   PASSWORD HASHING
========================================================= */

function bytesToBase64(bytes) {
  let binary = "";

  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary);
}

function base64ToBytes(base64) {
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

async function derivePasswordHash(password, saltBytes) {
  const encoder = new TextEncoder();

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const derivedBits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt: saltBytes,
      iterations: PBKDF2_ITERATIONS,
      hash: PBKDF2_HASH
    },
    keyMaterial,
    256
  );

  return new Uint8Array(derivedBits);
}

async function hashPassword(password) {
  const salt = new Uint8Array(PASSWORD_SALT_BYTES);

  crypto.getRandomValues(salt);

  const hash = await derivePasswordHash(password, salt);

  return {
    salt: bytesToBase64(salt),
    hash: bytesToBase64(hash)
  };
}

async function verifyPassword(password, storedHash, storedSalt) {
  try {
    const salt = base64ToBytes(storedSalt);
    const expected = base64ToBytes(storedHash);

    const actual = await derivePasswordHash(password, salt);

    if (actual.length !== expected.length) {
      return false;
    }

    let difference = 0;

    for (let i = 0; i < actual.length; i++) {
      difference |= actual[i] ^ expected[i];
    }

    return difference === 0;
  } catch {
    return false;
  }
}


/* =========================================================
   DATABASE INITIALIZATION
========================================================= */

async function ensureAuthTables(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `).run();

  await env.DB.prepare(`
    CREATE INDEX IF NOT EXISTS idx_sessions_user
    ON sessions(user_id)
  `).run();

  await env.DB.prepare(`
    CREATE INDEX IF NOT EXISTS idx_sessions_expires
    ON sessions(expires_at)
  `).run();
}


/* =========================================================
   REQUEST BODY
========================================================= */

async function readJson(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}


/* =========================================================
   COOKIE HELPERS
========================================================= */

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";

  const cookies = cookieHeader.split(";");

  for (const cookie of cookies) {
    const [key, ...rest] = cookie.trim().split("=");

    if (key === name) {
      return rest.join("=");
    }
  }

  return null;
}

function sessionCookie(sessionId) {
  return [
    `${SESSION_COOKIE}=${sessionId}`,
    "HttpOnly",
    "Secure",
    "SameSite=Lax",
    "Path=/",
    `Max-Age=${SESSION_MAX_AGE}`
  ].join("; ");
}

function clearSessionCookie() {
  return [
    `${SESSION_COOKIE}=`,
    "HttpOnly",
    "Secure",
    "SameSite=Lax",
    "Path=/",
    "Max-Age=0"
  ].join("; ");
}


/* =========================================================
   SESSION MANAGEMENT
========================================================= */

async function createSession(env, userId) {
  const sessionId = createId("sess_");

  const expiresAt = new Date(
    Date.now() + SESSION_MAX_AGE * 1000
  ).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions (
      id,
      user_id,
      expires_at,
      created_at
    )
    VALUES (?, ?, ?, ?)
  `)
    .bind(
      sessionId,
      userId,
      expiresAt,
      nowISO()
    )
    .run();

  return {
    id: sessionId,
    expiresAt
  };
}

async function getCurrentUser(request, env) {
  const sessionId = getCookie(request, SESSION_COOKIE);

  if (!sessionId) {
    return null;
  }

  const result = await env.DB.prepare(`
    SELECT
      s.id AS session_id,
      s.user_id,
      s.expires_at,
      u.id,
      u.mobile,
      u.referral_id,
      u.referred_by,
      u.status,
      u.created_at,
      u.updated_at
    FROM sessions s
    JOIN users u
      ON u.id = s.user_id
    WHERE s.id = ?
    LIMIT 1
  `)
    .bind(sessionId)
    .first();

  if (!result) {
    return null;
  }

  if (new Date(result.expires_at).getTime() <= Date.now()) {
    await env.DB.prepare(`
      DELETE FROM sessions
      WHERE id = ?
    `)
      .bind(sessionId)
      .run();

    return null;
  }

  if (result.status !== "active") {
    return null;
  }

  return result;
}


/* =========================================================
   USER VALIDATION
========================================================= */

function validBangladeshMobile(mobile) {
  return /^01[3-9]\d{8}$/.test(mobile);
}

function validPassword(password) {
  return typeof password === "string" && password.length >= 6;
}


/* =========================================================
   REFERRAL HELPERS
========================================================= */

async function createReferralIfNeeded(
  env,
  newUserId,
  referralId
) {
  if (!referralId) {
    return null;
  }

  const referrer = await env.DB.prepare(`
    SELECT id
    FROM users
    WHERE id = ?
      AND status = 'active'
    LIMIT 1
  `)
    .bind(referralId)
    .first();

  if (!referrer) {
    return null;
  }

  if (referrer.id === newUserId) {
    return null;
  }

  const referralRecordId = createId("ref_");

  await env.DB.prepare(`
    INSERT OR IGNORE INTO referrals (
      id,
      referrer_id,
      referred_user_id,
      generation,
      status,
      valid_at,
      created_at
    )
    VALUES (?, ?, ?, 1, 'pending', NULL, ?)
  `)
    .bind(
      referralRecordId,
      referrer.id,
      newUserId,
      nowISO()
    )
    .run();

  return referralRecordId;
}


/* =========================================================
   WALLET
========================================================= */

async function createWallet(env, userId) {
  await env.DB.prepare(`
    INSERT OR IGNORE INTO wallets (
      user_id,
      balance,
      total_earned,
      total_withdrawn,
      updated_at
    )
    VALUES (?, 0, 0, 0, ?)
  `)
    .bind(userId, nowISO())
    .run();
}


/* =========================================================
   VIP HELPERS
========================================================= */

async function getActiveMembership(env, userId) {
  const membership = await env.DB.prepare(`
    SELECT
      id,
      user_id,
      vip_plan_id,
      plan_name,
      purchase_price,
      task_limit,
      task_reward,
      validity_days,
      started_at,
      expires_at,
      status,
      created_at
    FROM user_memberships
    WHERE user_id = ?
      AND status = 'active'
    ORDER BY expires_at DESC
    LIMIT 1
  `)
    .bind(userId)
    .first();

  if (!membership) {
    return null;
  }

  if (
    membership.expires_at &&
    new Date(membership.expires_at).getTime() <= Date.now()
  ) {
    await env.DB.prepare(`
      UPDATE user_memberships
      SET status = 'expired'
      WHERE id = ?
        AND status = 'active'
    `)
      .bind(membership.id)
      .run();

    return null;
  }

  return membership;
}

async function getVipPlans(env) {
  const result = await env.DB.prepare(`
    SELECT
      id,
      name,
      price,
      task_limit,
      task_reward,
      validity_days,
      description,
      active,
      created_at,
      updated_at
    FROM vip_plans
    WHERE active = 1
    ORDER BY price ASC, created_at ASC
  `).all();

  return result.results || [];
}

async function activateVipForTesting(env, userId, planId) {
  const plan = await env.DB.prepare(`
    SELECT
      id,
      name,
      price,
      task_limit,
      task_reward,
      validity_days,
      description,
      active
    FROM vip_plans
    WHERE id = ?
      AND active = 1
    LIMIT 1
  `)
    .bind(planId)
    .first();

  if (!plan) {
    return {
      success: false,
      error: "VIP plan not found."
    };
  }

  const existing = await getActiveMembership(env, userId);

  if (existing) {
    return {
      success: false,
      error: "You already have an active VIP membership.",
      membership: existing
    };
  }

  const membershipId = createId("vip_");

  const startedAt = nowISO();

  const expiresAt = addDaysISO(
    startedAt,
    Number(plan.validity_days)
  );

  /*
    IMPORTANT:
    The membership stores a snapshot of the plan rules.
    If the admin later changes VIP(0), an existing membership
    keeps its original task limit/reward/validity.
  */

  await env.DB.prepare(`
    INSERT INTO user_memberships (
      id,
      user_id,
      vip_plan_id,
      plan_name,
      purchase_price,
      task_limit,
      task_reward,
      validity_days,
      started_at,
      expires_at,
      status,
      created_at
    )
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?)
  `)
    .bind(
      membershipId,
      userId,
      plan.id,
      plan.name,
      plan.price,
      plan.task_limit,
      plan.task_reward,
      plan.validity_days,
      startedAt,
      expiresAt,
      startedAt
    )
    .run();

  return {
    success: true,
    membership: {
      id: membershipId,
      user_id: userId,
      vip_plan_id: plan.id,
      plan_name: plan.name,
      purchase_price: plan.price,
      task_limit: plan.task_limit,
      task_reward: plan.task_reward,
      validity_days: plan.validity_days,
      started_at: startedAt,
      expires_at: expiresAt,
      status: "active"
    }
  };
}


/* =========================================================
   DASHBOARD HTML
========================================================= */

function dashboardHTML() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">

  <meta
    name="viewport"
    content="width=device-width,initial-scale=1,viewport-fit=cover"
  >

  <meta
    name="theme-color"
    content="#0b3b35"
  >

  <title>${APP_NAME} Dashboard</title>

  <style>
    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    body {
      font-family: Arial, sans-serif;
      background: #f4f7f6;
      color: #17201e;
      min-height: 100vh;
    }

    .topbar {
      background: #0b3b35;
      color: white;
      padding: 18px 16px;
      position: sticky;
      top: 0;
      z-index: 10;
    }

    .topbar-inner {
      max-width: 700px;
      margin: auto;
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
    }

    .brand {
      font-size: 21px;
      font-weight: 800;
      letter-spacing: .5px;
    }

    .menu {
      border: 0;
      background: rgba(255,255,255,.12);
      color: white;
      width: 42px;
      height: 42px;
      border-radius: 12px;
      font-size: 22px;
    }

    main {
      width: min(100%, 700px);
      margin: auto;
      padding: 18px 14px 40px;
    }

    .welcome {
      margin-bottom: 16px;
    }

    .welcome h1 {
      font-size: 25px;
      margin-bottom: 5px;
    }

    .welcome p {
      color: #65716e;
      font-size: 14px;
    }

    .card {
      background: white;
      border-radius: 18px;
      padding: 18px;
      margin-bottom: 14px;
      box-shadow: 0 4px 18px rgba(0,0,0,.06);
    }

    .balance-card {
      background: #0b3b35;
      color: white;
    }

    .balance-label {
      font-size: 13px;
      opacity: .8;
    }

    .balance {
      font-size: 34px;
      font-weight: 800;
      margin-top: 7px;
    }

    .grid {
      display: grid;
      grid-template-columns: repeat(2,1fr);
      gap: 10px;
    }

    .stat {
      background: #f7faf9;
      border-radius: 14px;
      padding: 14px;
    }

    .stat small {
      display: block;
      color: #71807c;
      margin-bottom: 5px;
    }

    .stat strong {
      font-size: 20px;
    }

    .vip-title {
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
      margin-bottom: 12px;
    }

    .vip-title h2 {
      font-size: 19px;
    }

    .badge {
      padding: 6px 10px;
      border-radius: 999px;
      background: #e8f4ef;
      color: #0b3b35;
      font-size: 12px;
      font-weight: 700;
    }

    .vip-row {
      display: flex;
      justify-content: space-between;
      padding: 9px 0;
      border-bottom: 1px solid #edf0ef;
      font-size: 14px;
    }

    .vip-row:last-child {
      border-bottom: 0;
    }

    .muted {
      color: #73807d;
    }

    .actions {
      display: grid;
      grid-template-columns: repeat(2,1fr);
      gap: 10px;
    }

    .action {
      padding: 15px;
      background: #f7faf9;
      border-radius: 14px;
      font-weight: 700;
      text-align: center;
    }

    button.logout {
      width: 100%;
      border: 0;
      background: #b42318;
      color: white;
      padding: 14px;
      border-radius: 13px;
      font-weight: 700;
      font-size: 15px;
      margin-top: 8px;
    }

    .loading {
      color: #71807c;
      font-size: 14px;
    }
  </style>
</head>

<body>

  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">PUREEARNX</div>
      <button class="menu">⋮</button>
    </div>
  </header>

  <main>

    <section class="welcome">
      <h1>Dashboard</h1>
      <p id="userMobile">Loading...</p>
    </section>

    <section class="card balance-card">
      <div class="balance-label">Wallet Balance</div>
      <div class="balance" id="balance">৳0.00</div>
    </section>

    <section class="card">
      <div class="grid">

        <div class="stat">
          <small>Total Earned</small>
          <strong id="totalEarned">৳0</strong>
        </div>

        <div class="stat">
          <small>Total Withdrawn</small>
          <strong id="totalWithdrawn">৳0</strong>
        </div>

        <div class="stat">
          <small>Valid Referrals</small>
          <strong id="validReferrals">0</strong>
        </div>

        <div class="stat">
          <small>VIP</small>
          <strong id="vipShort">None</strong>
        </div>

      </div>
    </section>

    <section class="card">

      <div class="vip-title">
        <h2>VIP Membership</h2>
        <span class="badge" id="vipStatus">Loading</span>
      </div>

      <div id="vipBox" class="loading">
        Loading VIP information...
      </div>

    </section>

    <section class="card">

      <div class="vip-title">
        <h2>Quick Actions</h2>
      </div>

      <div class="actions">
        <div class="action">Tasks</div>
        <div class="action">Referral</div>
        <div class="action">Wallet</div>
        <div class="action">Support</div>
      </div>

    </section>

    <button class="logout" onclick="logout()">
      Logout
    </button>

  </main>

<script>

async function api(url, options = {}) {

  const response = await fetch(url, {
    credentials: "include",
    ...options
  });

  let data = null;

  try {
    data = await response.json();
  } catch {
    data = {
      success: false,
      error: "Invalid server response."
    };
  }

  return data;
}


function money(value) {
  return "৳" + Number(value || 0).toFixed(2);
}


function formatDate(value) {

  if (!value) {
    return "-";
  }

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return value;
  }

  return date.toLocaleDateString("en-BD", {
    year: "numeric",
    month: "short",
    day: "numeric"
  });
}


async function loadDashboard() {

  const me = await api("/api/auth/me");

  if (!me.success || !me.user) {
    location.href = "/";
    return;
  }

  document.getElementById("userMobile").textContent =
    "User ID: " + me.user.mobile;

  /*
    Wallet data comes from the dashboard endpoint.
  */

  const dashboard = await api("/api/dashboard");

  if (dashboard.success) {

    const wallet = dashboard.wallet || {};

    document.getElementById("balance").textContent =
      money(wallet.balance);

    document.getElementById("totalEarned").textContent =
      money(wallet.total_earned);

    document.getElementById("totalWithdrawn").textContent =
      money(wallet.total_withdrawn);

    document.getElementById("validReferrals").textContent =
      Number(dashboard.valid_referrals || 0);

  }

  await loadVip();
}


async function loadVip() {

  const result = await api("/api/vip/me");

  const box = document.getElementById("vipBox");
  const status = document.getElementById("vipStatus");
  const short = document.getElementById("vipShort");

  if (!result.success) {

    box.textContent =
      result.error || "Unable to load VIP information.";

    status.textContent = "Error";
    short.textContent = "Error";

    return;
  }

  if (!result.membership) {

    status.textContent = "Not Active";
    short.textContent = "None";

    box.innerHTML = `
      <div>
        <p class="muted">
          You currently do not have an active VIP membership.
        </p>
        <br>
        <p>
          VIP(0): 2 tasks/day × ৳5 per task.
        </p>
        <p>
          Validity: 50 days.
        </p>
      </div>
    `;

    return;
  }

  const m = result.membership;

  status.textContent = "Active";
  short.textContent = m.plan_name;

  box.innerHTML = `
    <div class="vip-row">
      <span class="muted">Plan</span>
      <strong>${escapeHtml(m.plan_name)}</strong>
    </div>

    <div class="vip-row">
      <span class="muted">Daily Tasks</span>
      <strong>${Number(m.task_limit)}</strong>
    </div>

    <div class="vip-row">
      <span class="muted">Reward / Task</span>
      <strong>${money(m.task_reward)}</strong>
    </div>

    <div class="vip-row">
      <span class="muted">Started</span>
      <strong>${formatDate(m.started_at)}</strong>
    </div>

    <div class="vip-row">
      <span class="muted">Expires</span>
      <strong>${formatDate(m.expires_at)}</strong>
    </div>

    <div class="vip-row">
      <span class="muted">Status</span>
      <strong>${escapeHtml(m.status)}</strong>
    </div>
  `;
}


function escapeHtml(value) {

  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}


async function logout() {

  await api("/api/auth/logout", {
    method: "POST"
  });

  location.href = "/";
}


loadDashboard();

</script>

</body>
</html>`;
}


/* =========================================================
   HOME HTML
========================================================= */

function homeHTML() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">

  <meta
    name="viewport"
    content="width=device-width,initial-scale=1,viewport-fit=cover"
  >

  <meta
    name="theme-color"
    content="#0b3b35"
  >

  <title>${APP_NAME}</title>

  <style>

    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    body {
      font-family: Arial, sans-serif;
      background: #f4f7f6;
      color: #17201e;
      min-height: 100vh;
    }

    .hero {
      background: #0b3b35;
      color: white;
      padding: 45px 18px 38px;
      text-align: center;
    }

    .hero h1 {
      font-size: 35px;
      margin-bottom: 9px;
    }

    .hero p {
      opacity: .85;
      line-height: 1.5;
    }

    main {
      width: min(100%, 520px);
      margin: auto;
      padding: 20px 15px 40px;
    }

    .card {
      background: white;
      border-radius: 18px;
      padding: 20px;
      margin-bottom: 15px;
      box-shadow: 0 4px 18px rgba(0,0,0,.06);
    }

    h2 {
      margin-bottom: 15px;
      font-size: 21px;
    }

    label {
      display: block;
      font-size: 13px;
      font-weight: 700;
      margin-bottom: 6px;
    }

    input {
      width: 100%;
      padding: 13px;
      border: 1px solid #d9e1df;
      border-radius: 11px;
      outline: none;
      margin-bottom: 13px;
      font-size: 15px;
    }

    input:focus {
      border-color: #0b3b35;
    }

    button {
      width: 100%;
      border: 0;
      border-radius: 11px;
      padding: 14px;
      background: #0b3b35;
      color: white;
      font-size: 15px;
      font-weight: 700;
    }

    .switch {
      text-align: center;
      margin-top: 12px;
      color: #0b3b35;
      font-size: 14px;
      cursor: pointer;
    }

    .message {
      margin-top: 12px;
      font-size: 14px;
      line-height: 1.5;
    }

    .hidden {
      display: none;
    }

    .vip-info {
      background: #f7faf9;
      padding: 14px;
      border-radius: 12px;
      line-height: 1.7;
      font-size: 14px;
    }

  </style>
</head>

<body>

  <section class="hero">
    <h1>PUREEARNX</h1>
    <p>
      Complete tasks, build your network and earn rewards.
    </p>
  </section>

  <main>

    <section class="card">

      <div id="loginBox">

        <h2>Login</h2>

        <form id="loginForm">

          <label>Mobile Number</label>
          <input
            id="loginMobile"
            type="tel"
            inputmode="numeric"
            placeholder="01XXXXXXXXX"
            required
          >

          <label>Password</label>
          <input
            id="loginPassword"
            type="password"
            placeholder="Password"
            required
          >

          <button type="submit">
            Login
          </button>

        </form>

        <div class="switch" onclick="showRegister()">
          Create a new account
        </div>

        <div id="loginMessage" class="message"></div>

      </div>


      <div id="registerBox" class="hidden">

        <h2>Create Account</h2>

        <form id="registerForm">

          <label>Mobile Number</label>
          <input
            id="registerMobile"
            type="tel"
            inputmode="numeric"
            placeholder="01XXXXXXXXX"
            required
          >

          <label>Password</label>
          <input
            id="registerPassword"
            type="password"
            placeholder="Minimum 6 characters"
            required
          >

          <label>Confirm Password</label>
          <input
            id="registerConfirm"
            type="password"
            placeholder="Confirm password"
            required
          >

          <label>Referral ID</label>
          <input
            id="registerReferral"
            type="tel"
            inputmode="numeric"
            placeholder="Optional"
          >

          <button type="submit">
            Register
          </button>

        </form>

        <div class="switch" onclick="showLogin()">
          Already have an account? Login
        </div>

        <div id="registerMessage" class="message"></div>

      </div>

    </section>


    <section class="card">

      <h2>VIP(0)</h2>

      <div class="vip-info">
        <strong>2 tasks per day</strong><br>
        Reward: <strong>৳5 per task</strong><br>
        Maximum daily earning: <strong>৳10</strong><br>
        Validity: <strong>50 days</strong>
      </div>

    </section>

  </main>


<script>

function showRegister() {

  document.getElementById("loginBox")
    .classList.add("hidden");

  document.getElementById("registerBox")
    .classList.remove("hidden");

}


function showLogin() {

  document.getElementById("registerBox")
    .classList.add("hidden");

  document.getElementById("loginBox")
    .classList.remove("hidden");

}


async function api(url, options = {}) {

  const response = await fetch(url, {
    credentials: "include",
    ...options
  });

  let data;

  try {
    data = await response.json();
  } catch {
    data = {
      success: false,
      error: "Invalid server response."
    };
  }

  return data;
}


function showMessage(id, text, success = false) {

  const element = document.getElementById(id);

  element.textContent = text;

  element.style.color =
    success ? "#087443" : "#b42318";
}


document
  .getElementById("loginForm")
  .addEventListener("submit", async function(event) {

    event.preventDefault();

    const mobile =
      document.getElementById("loginMobile").value.trim();

    const password =
      document.getElementById("loginPassword").value;

    showMessage(
      "loginMessage",
      "Logging in...",
      true
    );

    const result = await api("/api/auth/login", {

      method: "POST",

      headers: {
        "Content-Type": "application/json"
      },

      body: JSON.stringify({
        mobile,
        password
      })

    });

    if (!result.success) {

      showMessage(
        "loginMessage",
        result.error || "Login failed."
      );

      return;
    }

    location.href = "/dashboard";

  });


document
  .getElementById("registerForm")
  .addEventListener("submit", async function(event) {

    event.preventDefault();

    const mobile =
      document.getElementById("registerMobile").value.trim();

    const password =
      document.getElementById("registerPassword").value;

    const confirmPassword =
      document.getElementById("registerConfirm").value;

    const referralId =
      document.getElementById("registerReferral").value.trim();

    if (password !== confirmPassword) {

      showMessage(
        "registerMessage",
        "Passwords do not match."
      );

      return;
    }

    showMessage(
      "registerMessage",
      "Creating account...",
      true
    );

    const result = await api("/api/auth/register", {

      method: "POST",

      headers: {
        "Content-Type": "application/json"
      },

      body: JSON.stringify({
        mobile,
        password,
        confirm_password: confirmPassword,
        referral_id: referralId || null
      })

    });

    if (!result.success) {

      showMessage(
        "registerMessage",
        result.error || "Registration failed."
      );

      return;
    }

    showMessage(
      "registerMessage",
      "Account created successfully. Redirecting to login...",
      true
    );

    setTimeout(() => {
      showLogin();

      document.getElementById("loginMobile").value =
        mobile;

    }, 900);

  });


async function checkExistingSession() {

  const result = await api("/api/auth/me");

  if (result.success && result.user) {
    location.href = "/dashboard";
  }

}


checkExistingSession();

</script>

</body>
</html>`;
}


/* =========================================================
   ROUTER
========================================================= */

export default {
  async fetch(request, env) {

    try {

      if (request.method === "OPTIONS") {
        return handleOptions();
      }

      await ensureAuthTables(env);

      const url = new URL(request.url);
      const path = url.pathname;

      /* -----------------------------------------------
         STATUS
      ------------------------------------------------ */

      if (
        path === "/api/status" &&
        request.method === "GET"
      ) {

        let database = false;
        let databaseError = null;

        try {

          await env.DB.prepare(
            "SELECT 1 AS ok"
          ).first();

          database = true;

        } catch (error) {

          databaseError = String(
            error?.message || error
          );

        }

        return json({
          success: true,
          service: APP_NAME,
          worker: "online",
          database,
          databaseError
        });

      }


      /* -----------------------------------------------
         API ROOT
      ------------------------------------------------ */

      if (
        path === "/api" &&
        request.method === "GET"
      ) {

        return json({
          success: true,
          service: APP_NAME,
          status: "online"
        });

      }


      /* -----------------------------------------------
         REGISTER
      ------------------------------------------------ */

      if (
        path === "/api/auth/register" &&
        request.method === "POST"
      ) {

        const body = await readJson(request);

        if (!body) {
          return errorResponse(
            "Invalid JSON body."
          );
        }

        const mobile =
          String(body.mobile || "").trim();

        const password =
          String(body.password || "");

        const confirmPassword =
          String(
            body.confirm_password ||
            body.confirmPassword ||
            ""
          );

        const referralId =
          body.referral_id
            ? String(body.referral_id).trim()
            : "";


        if (!validBangladeshMobile(mobile)) {

          return errorResponse(
            "Enter a valid Bangladesh mobile number."
          );

        }

        if (!validPassword(password)) {

          return errorResponse(
            "Password must contain at least 6 characters."
          );

        }

        if (password !== confirmPassword) {

          return errorResponse(
            "Passwords do not match."
          );

        }


        const existing = await env.DB.prepare(`
          SELECT id
          FROM users
          WHERE id = ?
          LIMIT 1
        `)
          .bind(mobile)
          .first();

        if (existing) {

          return errorResponse(
            "An account with this mobile number already exists."
          );

        }


        if (referralId && referralId === mobile) {

          return errorResponse(
            "You cannot use your own mobile number as referral ID."
          );

        }


        if (referralId) {

          const referrer =
            await env.DB.prepare(`
              SELECT id
              FROM users
              WHERE id = ?
                AND status = 'active'
              LIMIT 1
            `)
              .bind(referralId)
              .first();

          if (!referrer) {

            return errorResponse(
              "Referral ID does not exist."
            );

          }

        }


        const passwordData =
          await hashPassword(password);

        const userId = mobile;

        const createdAt = nowISO();


        await env.DB.prepare(`
          INSERT INTO users (
            id,
            mobile,
            password_hash,
            referral_id,
            referred_by,
            status,
            created_at,
            updated_at
          )
          VALUES (?, ?, ?, ?, ?, 'active', ?, ?)
        `)
          .bind(
            userId,
            mobile,
            passwordData.hash,
            userId,
            referralId || null,
            createdAt,
            createdAt
          )
          .run();


        await createWallet(env, userId);


        if (referralId) {

          await createReferralIfNeeded(
            env,
            userId,
            referralId
          );

        }


        return json({
          success: true,
          message: "Account created successfully.",
          user: {
            id: userId,
            mobile,
            referral_id: userId,
            referred_by: referralId || null
          }
        }, 201);

      }


      /* -----------------------------------------------
         LOGIN
      ------------------------------------------------ */

      if (
        path === "/api/auth/login" &&
        request.method === "POST"
      ) {

        const body = await readJson(request);

        if (!body) {
          return errorResponse(
            "Invalid JSON body."
          );
        }

        const mobile =
          String(body.mobile || "").trim();

        const password =
          String(body.password || "");


        const user =
          await env.DB.prepare(`
            SELECT
              id,
              mobile,
              password_hash,
              referral_id,
              referred_by,
              status,
              created_at,
              updated_at
            FROM users
            WHERE id = ?
            LIMIT 1
          `)
            .bind(mobile)
            .first();


        if (!user) {

          return errorResponse(
            "Invalid mobile number or password.",
            401
          );

        }


        if (user.status !== "active") {

          return errorResponse(
            "Your account is not active.",
            403
          );

        }


        const passwordParts =
          String(user.password_hash || "")
            .split(":");


        if (passwordParts.length !== 2) {

          return errorResponse(
            "Account password data is invalid.",
            500
          );

        }


        const passwordValid =
          await verifyPassword(
            password,
            passwordParts[0],
            passwordParts[1]
          );


        if (!passwordValid) {

          return errorResponse(
            "Invalid mobile number or password.",
            401
          );

        }


        const session =
          await createSession(
            env,
            user.id
          );


        return json({
          success: true,
          message: "Login successful.",
          user: {
            id: user.id,
            mobile: user.mobile,
            referral_id: user.referral_id,
            referred_by: user.referred_by
          }
        }, 200, {
          "Set-Cookie": sessionCookie(session.id)
        });

      }


      /* -----------------------------------------------
         CURRENT USER
      ------------------------------------------------ */

      if (
        path === "/api/auth/me" &&
        request.method === "GET"
      ) {

        const user =
          await getCurrentUser(
            request,
            env
          );

        if (!user) {

          return json({
            success: false,
            authenticated: false
          }, 401);

        }


        return json({
          success: true,
          authenticated: true,
          user: {
            id: user.id,
            mobile: user.mobile,
            referral_id: user.referral_id,
            referred_by: user.referred_by,
            status: user.status,
            created_at: user.created_at
          }
        });

      }


      /* -----------------------------------------------
         LOGOUT
      ------------------------------------------------ */

      if (
        path === "/api/auth/logout" &&
        request.method === "POST"
      ) {

        const sessionId =
          getCookie(
            request,
            SESSION_COOKIE
          );

        if (sessionId) {

          await env.DB.prepare(`
            DELETE FROM sessions
            WHERE id = ?
          `)
            .bind(sessionId)
            .run();

        }


        return json({
          success: true,
          message: "Logged out successfully."
        }, 200, {
          "Set-Cookie": clearSessionCookie()
        });

      }


      /* -----------------------------------------------
         DASHBOARD
      ------------------------------------------------ */

      if (
        path === "/api/dashboard" &&
        request.method === "GET"
      ) {

        const user =
          await getCurrentUser(
            request,
            env
          );

        if (!user) {

          return errorResponse(
            "Authentication required.",
            401
          );

        }


        const wallet =
          await env.DB.prepare(`
            SELECT
              balance,
              total_earned,
              total_withdrawn
            FROM wallets
            WHERE user_id = ?
            LIMIT 1
          `)
            .bind(user.id)
            .first();


        const validReferralResult =
          await env.DB.prepare(`
            SELECT COUNT(*) AS total
            FROM referrals
            WHERE referrer_id = ?
              AND status = 'valid'
          `)
            .bind(user.id)
            .first();


        const membership =
          await getActiveMembership(
            env,
            user.id
          );


        return json({
          success: true,

          user: {
            id: user.id,
            mobile: user.mobile,
            referral_id: user.referral_id,
            referred_by: user.referred_by
          },

          wallet: wallet || {
            balance: 0,
            total_earned: 0,
            total_withdrawn: 0
          },

          valid_referrals:
            Number(
              validReferralResult?.total || 0
            ),

          vip: membership || null
        });

      }


      /* -----------------------------------------------
         VIP PLANS
      ------------------------------------------------ */

      if (
        path === "/api/vip/plans" &&
        request.method === "GET"
      ) {

        const user =
          await getCurrentUser(
            request,
            env
          );

        if (!user) {

          return errorResponse(
            "Authentication required.",
            401
          );

        }


        const plans =
          await getVipPlans(env);


        return json({
          success: true,
          plans
        });

      }


      /* -----------------------------------------------
         MY VIP
      ------------------------------------------------ */

      if (
        path === "/api/vip/me" &&
        request.method === "GET"
      ) {

        const user =
          await getCurrentUser(
            request,
            env
          );

        if (!user) {

          return errorResponse(
            "Authentication required.",
            401
          );

        }


        const membership =
          await getActiveMembership(
            env,
            user.id
          );


        return json({
          success: true,
          membership: membership || null
        });

      }


      /* -----------------------------------------------
         VIP ACTIVATION - TESTING ONLY
      ------------------------------------------------ */

      if (
        path === "/api/vip/activate" &&
        request.method === "POST"
      ) {

        const user =
          await getCurrentUser(
            request,
            env
          );

        if (!user) {

          return errorResponse(
            "Authentication required.",
            401
          );

        }


        const body =
          await readJson(request);


        const planId =
          String(
            body?.plan_id || "vip0"
          );


        const result =
          await activateVipForTesting(
            env,
            user.id,
            planId
          );


        if (!result.success) {

          return json(
            result,
            400
          );

        }


        return json({
          success: true,
          message:
            "VIP membership activated for testing.",
          membership: result.membership
        });

      }


      /* -----------------------------------------------
         DASHBOARD PAGE
      ------------------------------------------------ */

      if (
        path === "/dashboard" ||
        path === "/dashboard/"
      ) {

        const user =
          await getCurrentUser(
            request,
            env
          );

        if (!user) {

          return new Response(null, {
            status: 302,
            headers: {
              Location: "/"
            }
          });

        }


        return html(
          dashboardHTML()
        );

      }


      /* -----------------------------------------------
         HOME
      ------------------------------------------------ */

      if (
        path === "/" ||
        path === "/index.html"
      ) {

        return html(
          homeHTML()
        );

      }


      /* -----------------------------------------------
         NOT FOUND
      ------------------------------------------------ */

      return json({
        success: false,
        error: "Route not found"
      }, 404);


    } catch (error) {

      console.error(
        "Worker error:",
        error
      );

      return json({
        success: false,
        error:
          error?.message ||
          String(error)
      }, 500);

    }

  }
};
