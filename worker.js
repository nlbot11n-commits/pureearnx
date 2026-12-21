const SESSION_COOKIE = "pureearnx_session";
const SESSION_MAX_AGE = 60 * 60 * 24 * 7; // 7 days

/* =========================================================
   BASIC HELPERS
========================================================= */

function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
      ...extraHeaders
    }
  });
}

function html(content, status = 200, extraHeaders = {}) {
  return new Response(content, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      ...extraHeaders
    }
  });
}

function nowISO() {
  return new Date().toISOString();
}

function randomId(prefix = "") {
  return prefix + crypto.randomUUID().replaceAll("-", "");
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";

  const parts = cookie.split(";");

  for (const part of parts) {
    const trimmed = part.trim();

    if (!trimmed) continue;

    const index = trimmed.indexOf("=");

    if (index === -1) continue;

    const key = trimmed.slice(0, index);
    const value = trimmed.slice(index + 1);

    if (key === name) {
      return decodeURIComponent(value);
    }
  }

  return null;
}

function sessionCookie(value) {
  return [
    `${SESSION_COOKIE}=${encodeURIComponent(value)}`,
    `Max-Age=${SESSION_MAX_AGE}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax"
  ].join("; ");
}

function clearSessionCookie() {
  return [
    `${SESSION_COOKIE}=`,
    "Max-Age=0",
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax"
  ].join("; ");
}

/* =========================================================
   PASSWORD HASHING
========================================================= */

const PBKDF2_ITERATIONS = 100000;

function bytesToBase64(bytes) {
  let binary = "";

  const chunkSize = 0x8000;

  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(
      ...bytes.subarray(i, i + chunkSize)
    );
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

async function hashPassword(password) {
  const encoder = new TextEncoder();

  const salt = crypto.getRandomValues(new Uint8Array(16));

  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: PBKDF2_ITERATIONS,
      hash: "SHA-256"
    },
    keyMaterial,
    256
  );

  const hash = new Uint8Array(bits);

  return [
    "pbkdf2",
    "sha256",
    PBKDF2_ITERATIONS,
    bytesToBase64(salt),
    bytesToBase64(hash)
  ].join("$");
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = String(storedHash || "").split("$");

    if (parts.length !== 5) {
      return false;
    }

    const algorithm = parts[0];
    const hashName = parts[1];
    const iterations = Number(parts[2]);
    const salt = base64ToBytes(parts[3]);
    const expected = base64ToBytes(parts[4]);

    if (algorithm !== "pbkdf2") {
      return false;
    }

    if (hashName !== "sha256") {
      return false;
    }

    if (!Number.isInteger(iterations) || iterations <= 0) {
      return false;
    }

    if (iterations > 100000) {
      return false;
    }

    const encoder = new TextEncoder();

    const keyMaterial = await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        salt,
        iterations,
        hash: "SHA-256"
      },
      keyMaterial,
      256
    );

    const actual = new Uint8Array(bits);

    if (actual.length !== expected.length) {
      return false;
    }

    let difference = 0;

    for (let i = 0; i < actual.length; i++) {
      difference |= actual[i] ^ expected[i];
    }

    return difference === 0;
  } catch (error) {
    return false;
  }
}

/* =========================================================
   REQUEST HELPERS
========================================================= */

async function readJSON(request) {
  try {
    return await request.json();
  } catch {
    throw new Error("Invalid JSON request.");
  }
}

function clean(value) {
  if (value === undefined || value === null) {
    return "";
  }

  return String(value).trim();
}

function validBangladeshMobile(mobile) {
  return /^01[3-9]\d{8}$/.test(mobile);
}

/* =========================================================
   AUTH TABLE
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
   SESSION
========================================================= */

async function createSession(env, userId) {
  const sessionId = randomId("sess_");

  const expiresAt = new Date(
    Date.now() + SESSION_MAX_AGE * 1000
  ).toISOString();

  try {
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
  } catch (error) {
    throw new Error(
      "SESSION CREATION FAILED: " + error.message
    );
  }

  return sessionId;
}

async function getCurrentUser(request, env) {
  const sessionId = getCookie(
    request,
    SESSION_COOKIE
  );

  if (!sessionId) {
    return null;
  }

  await ensureAuthTables(env);

  const row = await env.DB.prepare(`
    SELECT
      s.id AS session_id,
      s.user_id,
      s.expires_at,
      u.id,
      u.mobile,
      u.referral_id,
      u.referred_by,
      u.status,
      u.created_at
    FROM sessions s
    INNER JOIN users u
      ON u.id = s.user_id
    WHERE s.id = ?
    LIMIT 1
  `)
    .bind(sessionId)
    .first();

  if (!row) {
    return null;
  }

  if (
    !row.expires_at ||
    new Date(row.expires_at).getTime() <= Date.now()
  ) {
    await env.DB.prepare(`
      DELETE FROM sessions
      WHERE id = ?
    `)
      .bind(sessionId)
      .run();

    return null;
  }

  if (row.status !== "active") {
    return null;
  }

  return row;
}

/* =========================================================
   MAIN PAGE
========================================================= */

function mainPage() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">

  <meta
    name="viewport"
    content="width=device-width, initial-scale=1, viewport-fit=cover"
  >

  <meta
    name="theme-color"
    content="#ff6b00"
  >

  <meta
    name="description"
    content="PUREEARNX - Earn, Refer and Grow."
  >

  <title>PUREEARNX</title>

  <style>
    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    body {
      min-height: 100vh;
      font-family:
        Inter,
        Arial,
        Helvetica,
        sans-serif;
      background:
        linear-gradient(
          180deg,
          #fff7f0 0%,
          #ffffff 45%,
          #fff8f2 100%
        );
      color: #202020;
    }

    .app {
      width: 100%;
      max-width: 480px;
      margin: 0 auto;
      min-height: 100vh;
      padding: 22px 16px 40px;
    }

    .brand {
      text-align: center;
      padding: 20px 0 25px;
    }

    .logo {
      width: 70px;
      height: 70px;
      border-radius: 22px;
      margin: 0 auto 13px;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #ff6b00;
      color: #fff;
      font-size: 24px;
      font-weight: 900;
      box-shadow: 0 14px 30px rgba(255,107,0,.25);
    }

    .brand h1 {
      font-size: 30px;
      font-weight: 900;
      letter-spacing: -1px;
    }

    .brand p {
      margin-top: 6px;
      color: #777;
      font-size: 14px;
    }

    .card {
      background: #fff;
      border-radius: 22px;
      padding: 20px;
      box-shadow:
        0 12px 35px rgba(0,0,0,.07);
      border: 1px solid #f1f1f1;
    }

    .tabs {
      display: grid;
      grid-template-columns: 1fr 1fr;
      background: #f5f5f5;
      padding: 4px;
      border-radius: 14px;
      margin-bottom: 20px;
    }

    .tab {
      border: 0;
      background: transparent;
      padding: 12px;
      border-radius: 11px;
      font-size: 14px;
      font-weight: 800;
      cursor: pointer;
    }

    .tab.active {
      background: #ff6b00;
      color: #fff;
    }

    .form {
      display: none;
    }

    .form.active {
      display: block;
    }

    .form h2 {
      font-size: 22px;
      margin-bottom: 6px;
    }

    .form-desc {
      color: #777;
      font-size: 13px;
      margin-bottom: 18px;
      line-height: 1.5;
    }

    .field {
      margin-bottom: 14px;
    }

    label {
      display: block;
      font-size: 13px;
      font-weight: 800;
      margin-bottom: 7px;
    }

    input {
      width: 100%;
      border: 1px solid #ddd;
      background: #fafafa;
      border-radius: 13px;
      padding: 14px;
      font-size: 15px;
      outline: none;
    }

    input:focus {
      border-color: #ff6b00;
      background: #fff;
      box-shadow:
        0 0 0 3px rgba(255,107,0,.09);
    }

    .button {
      width: 100%;
      border: 0;
      border-radius: 14px;
      padding: 15px;
      background: #ff6b00;
      color: #fff;
      font-size: 15px;
      font-weight: 900;
      cursor: pointer;
      margin-top: 5px;
    }

    .button:disabled {
      opacity: .6;
      cursor: wait;
    }

    .message {
      display: none;
      margin-bottom: 15px;
      border-radius: 12px;
      padding: 12px;
      font-size: 13px;
      line-height: 1.5;
    }

    .message.show {
      display: block;
    }

    .message.error {
      background: #fff0f0;
      color: #b42318;
      border: 1px solid #ffd1d1;
    }

    .message.success {
      background: #effcf3;
      color: #147a32;
      border: 1px solid #ccefd5;
    }

    .footer {
      text-align: center;
      color: #999;
      font-size: 12px;
      padding: 25px 0 0;
    }

    .small-note {
      text-align: center;
      color: #888;
      font-size: 12px;
      line-height: 1.5;
      margin-top: 15px;
    }
  </style>
</head>

<body>

<div class="app">

  <div class="brand">
    <div class="logo">PX</div>
    <h1>PUREEARNX</h1>
    <p>Earn • Refer • Grow</p>
  </div>

  <div class="card">

    <div class="tabs">
      <button
        class="tab active"
        id="loginTab"
        type="button"
      >
        Login
      </button>

      <button
        class="tab"
        id="registerTab"
        type="button"
      >
        Register
      </button>
    </div>

    <div
      id="loginMessage"
      class="message"
    ></div>

    <div
      id="registerMessage"
      class="message"
    ></div>

    <!-- LOGIN -->

    <form
      id="loginForm"
      class="form active"
    >

      <h2>Welcome back</h2>

      <p class="form-desc">
        Login to continue to your PUREEARNX account.
      </p>

      <div class="field">
        <label for="loginMobile">
          Mobile Number
        </label>

        <input
          id="loginMobile"
          type="tel"
          inputmode="numeric"
          autocomplete="tel"
          placeholder="01XXXXXXXXX"
          maxlength="11"
          required
        >
      </div>

      <div class="field">
        <label for="loginPassword">
          Password
        </label>

        <input
          id="loginPassword"
          type="password"
          autocomplete="current-password"
          placeholder="Enter password"
          required
        >
      </div>

      <button
        class="button"
        id="loginButton"
        type="submit"
      >
        Login
      </button>

    </form>

    <!-- REGISTER -->

    <form
      id="registerForm"
      class="form"
    >

      <h2>Create account</h2>

      <p class="form-desc">
        Join PUREEARNX and start building your earning network.
      </p>

      <div class="field">
        <label for="registerMobile">
          Mobile Number
        </label>

        <input
          id="registerMobile"
          type="tel"
          inputmode="numeric"
          autocomplete="tel"
          placeholder="01XXXXXXXXX"
          maxlength="11"
          required
        >
      </div>

      <div class="field">
        <label for="registerPassword">
          Password
        </label>

        <input
          id="registerPassword"
          type="password"
          autocomplete="new-password"
          placeholder="Minimum 6 characters"
          required
        >
      </div>

      <div class="field">
        <label for="registerConfirmPassword">
          Confirm Password
        </label>

        <input
          id="registerConfirmPassword"
          type="password"
          autocomplete="new-password"
          placeholder="Re-enter password"
          required
        >
      </div>

      <div class="field">
        <label for="registerReferral">
          Referral ID
          <span
            style="
              color:#999;
              font-weight:600;
            "
          >
            (Optional)
          </span>
        </label>

        <input
          id="registerReferral"
          type="tel"
          inputmode="numeric"
          placeholder="Referral mobile number"
          maxlength="11"
        >
      </div>

      <button
        class="button"
        id="registerButton"
        type="submit"
      >
        Create Account
      </button>

      <p class="small-note">
        By creating an account, you agree to use
        PUREEARNX responsibly and follow the platform rules.
      </p>

    </form>

  </div>

  <div class="footer">
    © 2026 PUREEARNX
  </div>

</div>

<script>

const loginTab =
  document.getElementById("loginTab");

const registerTab =
  document.getElementById("registerTab");

const loginForm =
  document.getElementById("loginForm");

const registerForm =
  document.getElementById("registerForm");

const loginMessage =
  document.getElementById("loginMessage");

const registerMessage =
  document.getElementById("registerMessage");

function switchTab(tab) {

  if (tab === "login") {

    loginTab.classList.add("active");
    registerTab.classList.remove("active");

    loginForm.classList.add("active");
    registerForm.classList.remove("active");

    clearMessage(registerMessage);

  } else {

    registerTab.classList.add("active");
    loginTab.classList.remove("active");

    registerForm.classList.add("active");
    loginForm.classList.remove("active");

    clearMessage(loginMessage);
  }
}

loginTab.addEventListener(
  "click",
  () => switchTab("login")
);

registerTab.addEventListener(
  "click",
  () => switchTab("register")
);

function showMessage(element, text, type) {

  element.textContent = text;

  element.className =
    "message show " + type;
}

function clearMessage(element) {

  element.textContent = "";

  element.className = "message";
}

function validMobile(mobile) {

  return /^01[3-9]\\d{8}$/.test(mobile);
}

/* =========================================================
   LOGIN
========================================================= */

loginForm.addEventListener(
  "submit",
  async function(event) {

    event.preventDefault();

    clearMessage(loginMessage);

    const mobile =
      document
        .getElementById("loginMobile")
        .value
        .trim();

    const password =
      document
        .getElementById("loginPassword")
        .value;

    if (!validMobile(mobile)) {

      showMessage(
        loginMessage,
        "Please enter a valid Bangladesh mobile number.",
        "error"
      );

      return;
    }

    if (!password) {

      showMessage(
        loginMessage,
        "Please enter your password.",
        "error"
      );

      return;
    }

    const button =
      document.getElementById("loginButton");

    button.disabled = true;
    button.textContent = "Logging in...";

    try {

      const response =
        await fetch("/api/auth/login", {
          method: "POST",
          headers: {
            "Content-Type": "application/json"
          },
          credentials: "include",
          body: JSON.stringify({
            mobile,
            password
          })
        });

      const data =
        await response.json();

      if (!response.ok || !data.success) {

        showMessage(
          loginMessage,
          data.detail ||
          data.error ||
          "Login failed.",
          "error"
        );

        return;
      }

      showMessage(
        loginMessage,
        "Login successful. Opening your dashboard...",
        "success"
      );

      setTimeout(() => {

        window.location.href =
          "/dashboard";

      }, 700);

    } catch (error) {

      showMessage(
        loginMessage,
        "Network error. Please try again.",
        "error"
      );

    } finally {

      button.disabled = false;
      button.textContent = "Login";
    }
  }
);

/* =========================================================
   REGISTER
========================================================= */

registerForm.addEventListener(
  "submit",
  async function(event) {

    event.preventDefault();

    clearMessage(registerMessage);

    const mobile =
      document
        .getElementById("registerMobile")
        .value
        .trim();

    const password =
      document
        .getElementById("registerPassword")
        .value;

    const confirmPassword =
      document
        .getElementById("registerConfirmPassword")
        .value;

    const referralId =
      document
        .getElementById("registerReferral")
        .value
        .trim();

    if (!validMobile(mobile)) {

      showMessage(
        registerMessage,
        "Please enter a valid Bangladesh mobile number.",
        "error"
      );

      return;
    }

    if (password.length < 6) {

      showMessage(
        registerMessage,
        "Password must be at least 6 characters.",
        "error"
      );

      return;
    }

    if (password !== confirmPassword) {

      showMessage(
        registerMessage,
        "Passwords do not match.",
        "error"
      );

      return;
    }

    if (
      referralId &&
      !validMobile(referralId)
    ) {

      showMessage(
        registerMessage,
        "Referral ID must be a valid mobile number.",
        "error"
      );

      return;
    }

    const button =
      document.getElementById("registerButton");

    button.disabled = true;
    button.textContent = "Creating account...";

    try {

      const response =
        await fetch("/api/auth/register", {
          method: "POST",
          headers: {
            "Content-Type": "application/json"
          },
          credentials: "include",
          body: JSON.stringify({
            mobile,
            password,
            confirm_password: confirmPassword,
            referral_id: referralId
          })
        });

      const data =
        await response.json();

      if (!response.ok || !data.success) {

        showMessage(
          registerMessage,
          data.detail ||
          data.error ||
          "Registration failed.",
          "error"
        );

        return;
      }

      showMessage(
        registerMessage,
        "Account created successfully. You can now login.",
        "success"
      );

      registerForm.reset();

      setTimeout(() => {

        switchTab("login");

        document
          .getElementById("loginMobile")
          .value = mobile;

      }, 900);

    } catch (error) {

      showMessage(
        registerMessage,
        "Network error. Please try again.",
        "error"
      );

    } finally {

      button.disabled = false;
      button.textContent = "Create Account";
    }
  }
);

/* =========================================================
   CHECK EXISTING SESSION
========================================================= */

(async function checkSession() {

  try {

    const response =
      await fetch("/api/auth/me", {
        credentials: "include"
      });

    const data =
      await response.json();

    if (
      response.ok &&
      data.success &&
      data.user
    ) {

      window.location.href =
        "/dashboard";
    }

  } catch (error) {
    // Ignore initial session check errors.
  }

})();

</script>

</body>
</html>`;
}

/* =========================================================
   REGISTER
========================================================= */

async function registerUser(request, env) {

  const body = await readJSON(request);

  const mobile = clean(body.mobile);
  const password = String(body.password || "");
  const confirmPassword =
    String(
      body.confirm_password ??
      body.confirmPassword ??
      ""
    );

  const referralId =
    clean(
      body.referral_id ??
      body.referralId
    );

  if (!validBangladeshMobile(mobile)) {
    return json(
      {
        success: false,
        error:
          "Please enter a valid Bangladesh mobile number."
      },
      400
    );
  }

  if (password.length < 6) {
    return json(
      {
        success: false,
        error:
          "Password must be at least 6 characters."
      },
      400
    );
  }

  if (password !== confirmPassword) {
    return json(
      {
        success: false,
        error:
          "Passwords do not match."
      },
      400
    );
  }

  if (
    referralId &&
    !validBangladeshMobile(referralId)
  ) {
    return json(
      {
        success: false,
        error:
          "Invalid referral ID."
      },
      400
    );
  }

  if (referralId === mobile) {
    return json(
      {
        success: false,
        error:
          "You cannot use your own mobile number as referral ID."
      },
      400
    );
  }

  /* =======================================================
     CHECK EXISTING USER
  ======================================================= */

  let existingUser;

  try {

    existingUser =
      await env.DB.prepare(`
        SELECT
          id,
          mobile,
          status
        FROM users
        WHERE mobile = ?
        LIMIT 1
      `)
        .bind(mobile)
        .first();

  } catch (error) {

    return json(
      {
        success: false,
        error: "Internal server error.",
        detail:
          "USER CHECK FAILED: " +
          error.message
      },
      500
    );
  }

  if (existingUser) {

    return json(
      {
        success: false,
        error:
          "An account already exists with this mobile number."
      },
      409
    );
  }

  /* =======================================================
     CHECK REFERRER
  ======================================================= */

  let referrer = null;

  if (referralId) {

    try {

      referrer =
        await env.DB.prepare(`
          SELECT
            id,
            mobile,
            status
          FROM users
          WHERE mobile = ?
          AND status = 'active'
          LIMIT 1
        `)
          .bind(referralId)
          .first();

    } catch (error) {

      return json(
        {
          success: false,
          error: "Internal server error.",
          detail:
            "REFERRAL CHECK FAILED: " +
            error.message
        },
        500
      );
    }

    if (!referrer) {

      return json(
        {
          success: false,
          error:
            "Referral ID was not found or is inactive."
        },
        400
      );
    }
  }

  /* =======================================================
     PASSWORD
  ======================================================= */

  let passwordHash;

  try {

    passwordHash =
      await hashPassword(password);

  } catch (error) {

    return json(
      {
        success: false,
        error: "Internal server error.",
        detail:
          "PASSWORD HASH FAILED: " +
          error.message
      },
      500
    );
  }

  const userId = mobile;
  const timestamp = nowISO();

  /* =======================================================
     CREATE USER
  ======================================================= */

  try {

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
        passwordHash,
        mobile,
        referrer ? referrer.id : null,
        timestamp,
        timestamp
      )
      .run();

  } catch (error) {

    return json(
      {
        success: false,
        error: "Internal server error.",
        detail:
          "USER CREATION FAILED: " +
          error.message
      },
      500
    );
  }

  /* =======================================================
     CREATE WALLET
  ======================================================= */

  try {

    await env.DB.prepare(`
      INSERT INTO wallets (
        user_id,
        balance,
        total_earned,
        total_withdrawn,
        updated_at
      )
      VALUES (?, 0, 0, 0, ?)
    `)
      .bind(
        userId,
        timestamp
      )
      .run();

  } catch (error) {

    return json(
      {
        success: false,
        error: "Internal server error.",
        detail:
          "WALLET CREATION FAILED: " +
          error.message
      },
      500
    );
  }

  /* =======================================================
     CREATE REFERRAL RECORD
  ======================================================= */

  if (referrer) {

    try {

      await env.DB.prepare(`
        INSERT INTO referrals (
          id,
          referrer_id,
          referred_user_id,
          generation,
          status,
          created_at
        )
        VALUES (?, ?, ?, 1, 'pending', ?)
      `)
        .bind(
          randomId("ref_"),
          referrer.id,
          userId,
          timestamp
        )
        .run();

    } catch (error) {

      return json(
        {
          success: false,
          error: "Internal server error.",
          detail:
            "REFERRAL CREATION FAILED: " +
            error.message
        },
        500
      );
    }
  }

  /* =======================================================
     SUCCESS
  ======================================================= */

  return json(
    {
      success: true,
      message:
        "Account created successfully.",
      user: {
        id: userId,
        mobile,
        referral_id: mobile,
        referred_by:
          referrer ? referrer.id : null
      }
    },
    201
  );
}

/* =========================================================
   LOGIN
========================================================= */

async function loginUser(request, env) {

  const body = await readJSON(request);

  const mobile = clean(body.mobile);
  const password = String(body.password || "");

  if (!validBangladeshMobile(mobile)) {

    return json(
      {
        success: false,
        error:
          "Please enter a valid Bangladesh mobile number."
      },
      400
    );
  }

  if (!password) {

    return json(
      {
        success: false,
        error:
          "Please enter your password."
      },
      400
    );
  }

  let user;

  try {

    user =
      await env.DB.prepare(`
        SELECT
          id,
          mobile,
          password_hash,
          referral_id,
          referred_by,
          status,
          created_at
        FROM users
        WHERE mobile = ?
        LIMIT 1
      `)
        .bind(mobile)
        .first();

  } catch (error) {

    return json(
      {
        success: false,
        error: "Internal server error.",
        detail:
          "LOGIN USER LOOKUP FAILED: " +
          error.message
      },
      500
    );
  }

  if (!user) {

    return json(
      {
        success: false,
        error:
          "Invalid mobile number or password."
      },
      401
    );
  }

  if (user.status !== "active") {

    return json(
      {
        success: false,
        error:
          "This account is currently inactive."
      },
      403
    );
  }

  const valid =
    await verifyPassword(
      password,
      user.password_hash
    );

  if (!valid) {

    return json(
      {
        success: false,
        error:
          "Invalid mobile number or password."
      },
      401
    );
  }

  let sessionId;

  try {

    sessionId =
      await createSession(
        env,
        user.id
      );

  } catch (error) {

    return json(
      {
        success: false,
        error: "Internal server error.",
        detail: error.message
      },
      500
    );
  }

  return json(
    {
      success: true,
      message: "Login successful.",
      user: {
        id: user.id,
        mobile: user.mobile,
        referral_id: user.referral_id,
        referred_by: user.referred_by,
        status: user.status,
        created_at: user.created_at
      }
    },
    200,
    {
      "Set-Cookie":
        sessionCookie(sessionId)
    }
  );
}

/* =========================================================
   CURRENT USER
========================================================= */

async function currentUser(request, env) {

  const user =
    await getCurrentUser(
      request,
      env
    );

  if (!user) {

    return json(
      {
        success: false,
        authenticated: false,
        error: "Not logged in."
      },
      401
    );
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

/* =========================================================
   LOGOUT
========================================================= */

async function logoutUser(request, env) {

  const sessionId =
    getCookie(
      request,
      SESSION_COOKIE
    );

  if (sessionId) {

    await ensureAuthTables(env);

    await env.DB.prepare(`
      DELETE FROM sessions
      WHERE id = ?
    `)
      .bind(sessionId)
      .run();
  }

  return json(
    {
      success: true,
      message: "Logged out."
    },
    200,
    {
      "Set-Cookie":
        clearSessionCookie()
    }
  );
}

/* =========================================================
   DASHBOARD
========================================================= */

async function dashboard(request, env) {

  const user =
    await getCurrentUser(
      request,
      env
    );

  if (!user) {

    return html(
      `
      <!doctype html>
      <html>
      <head>
        <meta
          name="viewport"
          content="width=device-width,initial-scale=1"
        >
        <title>Login Required</title>
        <style>
          body {
            font-family:Arial,sans-serif;
            background:#fff7f0;
            margin:0;
            padding:30px 16px;
            text-align:center;
          }

          .box {
            max-width:420px;
            margin:70px auto;
            background:#fff;
            padding:30px;
            border-radius:20px;
            box-shadow:0 10px 30px rgba(0,0,0,.08);
          }

          a {
            display:inline-block;
            margin-top:15px;
            background:#ff6b00;
            color:white;
            text-decoration:none;
            padding:13px 20px;
            border-radius:12px;
            font-weight:800;
          }
        </style>
      </head>
      <body>
        <div class="box">
          <h2>Login Required</h2>
          <p>Please login to access your dashboard.</p>
          <a href="/">Go to Login</a>
        </div>
      </body>
      </html>
      `,
      401
    );
  }

  let wallet = {
    balance: 0,
    total_earned: 0,
    total_withdrawn: 0
  };

  try {

    const walletRow =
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

    if (walletRow) {
      wallet = walletRow;
    }

  } catch {
    // Keep default wallet values.
  }

  let validReferrals = 0;

  try {

    const referralRow =
      await env.DB.prepare(`
        SELECT COUNT(*) AS total
        FROM referrals r
        INNER JOIN user_memberships m
          ON m.user_id = r.referred_user_id
        WHERE r.referrer_id = ?
        AND r.status = 'valid'
        AND m.status = 'active'
      `)
        .bind(user.id)
        .first();

    validReferrals =
      Number(
        referralRow?.total || 0
      );

  } catch {
    validReferrals = 0;
  }

  return html(`
<!doctype html>
<html lang="en">
<head>

<meta charset="utf-8">

<meta
  name="viewport"
  content="width=device-width,initial-scale=1"
>

<meta
  name="theme-color"
  content="#ff6b00"
>

<title>PUREEARNX Dashboard</title>

<style>

* {
  box-sizing:border-box;
  margin:0;
  padding:0;
}

body {
  font-family:
    Inter,
    Arial,
    sans-serif;

  background:#f7f7f7;
  color:#202020;
}

.app {
  max-width:480px;
  margin:auto;
  min-height:100vh;
  padding-bottom:30px;
}

.header {
  background:#ff6b00;
  color:#fff;
  padding:
    24px
    18px
    30px;

  border-radius:
    0 0 28px 28px;
}

.header-top {
  display:flex;
  justify-content:space-between;
  align-items:center;
}

.logo {
  font-size:23px;
  font-weight:900;
}

.menu {
  width:42px;
  height:42px;
  border:0;
  border-radius:13px;
  background:rgba(255,255,255,.18);
  color:#fff;
  font-size:23px;
}

.welcome {
  margin-top:25px;
}

.welcome small {
  opacity:.85;
}

.welcome h1 {
  margin-top:5px;
  font-size:25px;
}

.content {
  padding:16px;
  margin-top:-15px;
}

.card {
  background:#fff;
  border-radius:20px;
  padding:18px;
  margin-bottom:14px;
  box-shadow:
    0 8px 25px rgba(0,0,0,.06);
}

.balance-label {
  color:#777;
  font-size:13px;
}

.balance {
  font-size:32px;
  font-weight:900;
  margin-top:5px;
}

.balance span {
  font-size:16px;
  color:#777;
}

.stats {
  display:grid;
  grid-template-columns:
    repeat(2,1fr);
  gap:12px;
}

.stat {
  background:#fafafa;
  border-radius:15px;
  padding:15px;
}

.stat b {
  display:block;
  font-size:20px;
  margin-top:4px;
}

.stat small {
  color:#777;
}

.menu-grid {
  display:grid;
  grid-template-columns:
    repeat(2,1fr);
  gap:12px;
}

.action {
  border:1px solid #eee;
  background:#fff;
  border-radius:15px;
  padding:17px;
  text-align:left;
  cursor:pointer;
}

.action strong {
  display:block;
  margin-bottom:5px;
}

.action span {
  color:#888;
  font-size:12px;
}

.logout {
  width:100%;
  border:0;
  background:#222;
  color:#fff;
  border-radius:14px;
  padding:14px;
  font-weight:800;
}

</style>

</head>

<body>

<div class="app">

<header class="header">

  <div class="header-top">

    <div class="logo">
      PUREEARNX
    </div>

    <button
      class="menu"
      onclick="alert('Menu will be expanded next.')"
    >
      ☰
    </button>

  </div>

  <div class="welcome">

    <small>
      Welcome back
    </small>

    <h1>
      ${escapeHtml(user.mobile)}
    </h1>

  </div>

</header>

<main class="content">

  <section class="card">

    <div class="balance-label">
      Available Balance
    </div>

    <div class="balance">
      ${Number(wallet.balance || 0).toFixed(2)}
      <span>BDT</span>
    </div>

  </section>

  <section class="card">

    <div class="stats">

      <div class="stat">
        <small>Total Earned</small>
        <b>
          ${Number(
            wallet.total_earned || 0
          ).toFixed(2)}
        </b>
      </div>

      <div class="stat">
        <small>Total Withdrawn</small>
        <b>
          ${Number(
            wallet.total_withdrawn || 0
          ).toFixed(2)}
        </b>
      </div>

      <div class="stat">
        <small>Valid Referrals</small>
        <b>
          ${validReferrals}/7
        </b>
      </div>

      <div class="stat">
        <small>VIP</small>
        <b>
          VIP(0)
        </b>
      </div>

    </div>

  </section>

  <section class="card">

    <div class="menu-grid">

      <button
        class="action"
        onclick="location.href='/tasks'"
      >
        <strong>Tasks</strong>
        <span>Complete available tasks</span>
      </button>

      <button
        class="action"
        onclick="location.href='/referral'"
      >
        <strong>Referral</strong>
        <span>Invite and grow</span>
      </button>

      <button
        class="action"
        onclick="location.href='/wallet'"
      >
        <strong>Wallet</strong>
        <span>Balance and transactions</span>
      </button>

      <button
        class="action"
        onclick="location.href='/support'"
      >
        <strong>Support</strong>
        <span>Contact support team</span>
      </button>

    </div>

  </section>

  <button
    class="logout"
    onclick="logout()"
  >
    Logout
  </button>

</main>

</div>

<script>

async function logout() {

  try {

    await fetch(
      "/api/auth/logout",
      {
        method:"POST",
        credentials:"include"
      }
    );

  } catch {}

  location.href="/";
}

</script>

</body>
</html>
`);
}

/* =========================================================
   HTML ESCAPE
========================================================= */

function escapeHtml(value) {

  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#039;");
}

/* =========================================================
   STATUS
========================================================= */

async function status(env) {

  let database = false;

  try {

    await env.DB.prepare(
      "SELECT 1"
    ).first();

    database = true;

  } catch {
    database = false;
  }

  return json({
    success: true,
    service: "PUREEARNX API",
    database,
    status: database
      ? "online"
      : "database_error"
  });
}

/* =========================================================
   API ROOT
========================================================= */

function apiRoot() {

  return json({
    success: true,
    service: "PUREEARNX API",
    version: "1.0.0",
    status: "online"
  });
}

/* =========================================================
   ROUTER
========================================================= */

export default {

  async fetch(request, env) {

    try {

      if (
        request.method === "OPTIONS"
      ) {

        return new Response(
          null,
          {
            status: 204,
            headers: {
              "Access-Control-Allow-Origin": "*",
              "Access-Control-Allow-Headers":
                "Content-Type",
              "Access-Control-Allow-Methods":
                "GET,POST,PUT,PATCH,DELETE,OPTIONS"
            }
          }
        );
      }

      const url =
        new URL(request.url);

      const path =
        url.pathname.replace(/\/+$/, "") || "/";

      /* ===================================================
         PUBLIC HTML
      =================================================== */

      if (
        path === "/" ||
        path === "/index.html"
      ) {

        return mainPage();
      }

      if (path === "/dashboard") {

        return dashboard(
          request,
          env
        );
      }

      /* ===================================================
         API
      =================================================== */

      if (path === "/api") {

        return apiRoot();
      }

      if (path === "/api/status") {

        return status(env);
      }

      /* ===================================================
         AUTH
      =================================================== */

      if (
        path === "/api/auth/register" &&
        request.method === "POST"
      ) {

        return registerUser(
          request,
          env
        );
      }

      if (
        path === "/api/auth/login" &&
        request.method === "POST"
      ) {

        return loginUser(
          request,
          env
        );
      }

      if (
        path === "/api/auth/me" &&
        request.method === "GET"
      ) {

        return currentUser(
          request,
          env
        );
      }

      if (
        path === "/api/auth/logout" &&
        request.method === "POST"
      ) {

        return logoutUser(
          request,
          env
        );
      }

      /* ===================================================
         UNKNOWN API ROUTE
      =================================================== */

      if (path.startsWith("/api/")) {

        return json(
          {
            success: false,
            error: "Route not found"
          },
          404
        );
      }

      /* ===================================================
         UNKNOWN PAGE
      =================================================== */

      return json(
        {
          success: false,
          error: "Route not found"
        },
        404
      );

    } catch (error) {

      return json(
        {
          success: false,
          error: "Internal server error.",
          detail: error.message
        },
        500
      );
    }
  }

};
