const SESSION_COOKIE = "pureearnx_session";
const SESSION_MAX_AGE = 60 * 60 * 24 * 7; // 7 days
const PBKDF2_ITERATIONS = 100000;

/* =========================================================
   RESPONSE HELPERS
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

function html(content, status = 200) {
  return new Response(content, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8"
    }
  });
}

function nowISO() {
  return new Date().toISOString();
}

function randomId(prefix = "") {
  return prefix + crypto.randomUUID().replaceAll("-", "");
}

function clean(value) {
  if (value === null || value === undefined) {
    return "";
  }

  return String(value).trim();
}

/* =========================================================
   COOKIE HELPERS
========================================================= */

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie") || "";

  for (const part of cookieHeader.split(";")) {
    const item = part.trim();

    const index = item.indexOf("=");

    if (index === -1) {
      continue;
    }

    const key = item.slice(0, index);
    const value = item.slice(index + 1);

    if (key === name) {
      return decodeURIComponent(value);
    }
  }

  return null;
}

function makeSessionCookie(sessionId) {
  return [
    `${SESSION_COOKIE}=${encodeURIComponent(sessionId)}`,
    `Max-Age=${SESSION_MAX_AGE}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax"
  ].join("; ");
}

function makeClearCookie() {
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

function base64ToBytes(value) {
  const binary = atob(value);

  const bytes = new Uint8Array(binary.length);

  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  return bytes;
}

async function hashPassword(password) {
  const encoder = new TextEncoder();

  const salt = crypto.getRandomValues(
    new Uint8Array(16)
  );

  const keyMaterial =
    await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

  const bits =
    await crypto.subtle.deriveBits(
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

    if (!Number.isInteger(iterations)) {
      return false;
    }

    if (iterations <= 0 || iterations > 100000) {
      return false;
    }

    const encoder = new TextEncoder();

    const keyMaterial =
      await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveBits"]
      );

    const bits =
      await crypto.subtle.deriveBits(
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

  } catch {
    return false;
  }
}

/* =========================================================
   DATABASE / SESSION TABLE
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

async function readJSON(request) {
  try {
    return await request.json();
  } catch {
    throw new Error("Invalid JSON request.");
  }
}

/* =========================================================
   MOBILE VALIDATION
========================================================= */

function validMobile(mobile) {
  return /^01[3-9]\d{8}$/.test(mobile);
}

/* =========================================================
   SESSION CREATION
========================================================= */

async function createSession(env, userId) {
  await ensureAuthTables(env);

  const sessionId = randomId("sess_");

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

  return sessionId;
}

/* =========================================================
   CURRENT USER
========================================================= */

async function getCurrentUser(request, env) {
  const sessionId =
    getCookie(
      request,
      SESSION_COOKIE
    );

  if (!sessionId) {
    return null;
  }

  await ensureAuthTables(env);

  const row =
    await env.DB.prepare(`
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
   REGISTER
========================================================= */

async function registerUser(request, env) {
  const body = await readJSON(request);

  const mobile = clean(body.mobile);
  const password = String(body.password || "");

  const confirmPassword = String(
    body.confirm_password ??
    body.confirmPassword ??
    ""
  );

  const referralId = clean(
    body.referral_id ??
    body.referralId
  );

  if (!validMobile(mobile)) {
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
    !validMobile(referralId)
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

  /* CHECK USER */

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

  /* CHECK REFERRER */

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

  /* HASH */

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

  const timestamp = nowISO();

  /* CREATE USER */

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
        mobile,
        mobile,
        passwordHash,
        mobile,
        referrer
          ? referrer.id
          : null,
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

  /* CREATE WALLET */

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
        mobile,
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

  /* CREATE REFERRAL */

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
          mobile,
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

  return json(
    {
      success: true,
      message:
        "Account created successfully.",
      user: {
        id: mobile,
        mobile,
        referral_id: mobile,
        referred_by:
          referrer
            ? referrer.id
            : null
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

  if (!validMobile(mobile)) {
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
        detail:
          "SESSION CREATION FAILED: " +
          error.message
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
        makeSessionCookie(sessionId)
    }
  );
}

/* =========================================================
   CURRENT USER API
========================================================= */

async function authMe(request, env) {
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
        makeClearCookie()
    }
  );
}

/* =========================================================
   ESCAPE HTML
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
   HOME PAGE
========================================================= */

function homePage() {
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

<title>PUREEARNX</title>

<style>

* {
  box-sizing:border-box;
  margin:0;
  padding:0;
}

body {
  min-height:100vh;
  font-family:
    Arial,
    Helvetica,
    sans-serif;

  background:
    linear-gradient(
      180deg,
      #fff6ee,
      #ffffff
    );

  color:#222;
}

.app {
  width:100%;
  max-width:480px;
  min-height:100vh;
  margin:auto;
  padding:22px 16px 35px;
}

.brand {
  text-align:center;
  padding:20px 0 25px;
}

.logo {
  width:72px;
  height:72px;
  margin:auto;
  display:flex;
  align-items:center;
  justify-content:center;

  background:#ff6b00;
  color:white;

  border-radius:22px;

  font-size:24px;
  font-weight:900;

  box-shadow:
    0 14px 30px
    rgba(255,107,0,.25);
}

.brand h1 {
  margin-top:13px;
  font-size:30px;
  font-weight:900;
}

.brand p {
  margin-top:6px;
  color:#777;
  font-size:14px;
}

.card {
  background:#fff;
  border-radius:22px;
  padding:20px;

  border:1px solid #eee;

  box-shadow:
    0 12px 35px
    rgba(0,0,0,.07);
}

.tabs {
  display:grid;
  grid-template-columns:1fr 1fr;

  background:#f3f3f3;
  padding:4px;

  border-radius:14px;

  margin-bottom:20px;
}

.tab {
  border:0;
  background:transparent;

  padding:12px;

  border-radius:11px;

  font-size:14px;
  font-weight:800;
}

.tab.active {
  background:#ff6b00;
  color:white;
}

.form {
  display:none;
}

.form.active {
  display:block;
}

.form h2 {
  font-size:22px;
  margin-bottom:6px;
}

.description {
  color:#777;
  font-size:13px;
  line-height:1.5;
  margin-bottom:18px;
}

.field {
  margin-bottom:14px;
}

label {
  display:block;
  margin-bottom:7px;

  font-size:13px;
  font-weight:800;
}

input {
  width:100%;

  border:1px solid #ddd;
  background:#fafafa;

  border-radius:13px;

  padding:14px;

  font-size:15px;

  outline:none;
}

input:focus {
  border-color:#ff6b00;
  background:#fff;

  box-shadow:
    0 0 0 3px
    rgba(255,107,0,.09);
}

.button {
  width:100%;

  border:0;
  border-radius:14px;

  padding:15px;

  background:#ff6b00;
  color:white;

  font-size:15px;
  font-weight:900;
}

.button:disabled {
  opacity:.6;
}

.message {
  display:none;

  margin-bottom:15px;

  padding:12px;

  border-radius:12px;

  font-size:13px;
  line-height:1.5;
}

.message.show {
  display:block;
}

.message.error {
  color:#a61b1b;
  background:#fff0f0;
  border:1px solid #ffd0d0;
}

.message.success {
  color:#157333;
  background:#effbf2;
  border:1px solid #cdebd5;
}

.note {
  margin-top:15px;

  text-align:center;

  color:#888;

  font-size:12px;
  line-height:1.5;
}

.footer {
  text-align:center;

  padding-top:25px;

  color:#999;

  font-size:12px;
}

</style>

</head>

<body>

<div class="app">

  <div class="brand">

    <div class="logo">
      PX
    </div>

    <h1>
      PUREEARNX
    </h1>

    <p>
      Earn • Refer • Grow
    </p>

  </div>

  <div class="card">

    <div class="tabs">

      <button
        id="loginTab"
        class="tab active"
        type="button"
      >
        Login
      </button>

      <button
        id="registerTab"
        class="tab"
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

      <h2>
        Welcome back
      </h2>

      <p class="description">
        Login to continue to your PUREEARNX account.
      </p>

      <div class="field">

        <label>
          Mobile Number
        </label>

        <input
          id="loginMobile"
          type="tel"
          inputmode="numeric"
          maxlength="11"
          placeholder="01XXXXXXXXX"
          required
        >

      </div>

      <div class="field">

        <label>
          Password
        </label>

        <input
          id="loginPassword"
          type="password"
          placeholder="Enter password"
          required
        >

      </div>

      <button
        id="loginButton"
        class="button"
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

      <h2>
        Create account
      </h2>

      <p class="description">
        Join PUREEARNX and start building your earning network.
      </p>

      <div class="field">

        <label>
          Mobile Number
        </label>

        <input
          id="registerMobile"
          type="tel"
          inputmode="numeric"
          maxlength="11"
          placeholder="01XXXXXXXXX"
          required
        >

      </div>

      <div class="field">

        <label>
          Password
        </label>

        <input
          id="registerPassword"
          type="password"
          placeholder="Minimum 6 characters"
          required
        >

      </div>

      <div class="field">

        <label>
          Confirm Password
        </label>

        <input
          id="registerConfirm"
          type="password"
          placeholder="Re-enter password"
          required
        >

      </div>

      <div class="field">

        <label>
          Referral ID
          <span style="color:#999;">
            (Optional)
          </span>
        </label>

        <input
          id="registerReferral"
          type="tel"
          inputmode="numeric"
          maxlength="11"
          placeholder="Referral mobile number"
        >

      </div>

      <button
        id="registerButton"
        class="button"
        type="submit"
      >
        Create Account
      </button>

      <p class="note">
        Use PUREEARNX responsibly and follow the platform rules.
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

function showMessage(element,text,type) {

  element.textContent = text;

  element.className =
    "message show " + type;
}

function clearMessage(element) {

  element.textContent = "";

  element.className = "message";
}

function validMobile(value) {
  return /^01[3-9]\\d{8}$/.test(value);
}

function switchTab(type) {

  clearMessage(loginMessage);
  clearMessage(registerMessage);

  if (type === "login") {

    loginTab.classList.add("active");
    registerTab.classList.remove("active");

    loginForm.classList.add("active");
    registerForm.classList.remove("active");

  } else {

    registerTab.classList.add("active");
    loginTab.classList.remove("active");

    registerForm.classList.add("active");
    loginForm.classList.remove("active");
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

/* LOGIN */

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
        "Enter a valid Bangladesh mobile number.",
        "error"
      );

      return;
    }

    if (!password) {

      showMessage(
        loginMessage,
        "Enter your password.",
        "error"
      );

      return;
    }

    const button =
      document.getElementById(
        "loginButton"
      );

    button.disabled = true;
    button.textContent = "Logging in...";

    try {

      const response =
        await fetch(
          "/api/auth/login",
          {
            method:"POST",
            headers:{
              "Content-Type":
                "application/json"
            },
            credentials:"include",
            body:JSON.stringify({
              mobile,
              password
            })
          }
        );

      const data =
        await response.json();

      if (
        !response.ok ||
        !data.success
      ) {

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
        "Login successful.",
        "success"
      );

      setTimeout(
        () => {
          location.href =
            "/dashboard";
        },
        600
      );

    } catch {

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

/* REGISTER */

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
        .getElementById("registerConfirm")
        .value;

    const referralId =
      document
        .getElementById("registerReferral")
        .value
        .trim();

    if (!validMobile(mobile)) {

      showMessage(
        registerMessage,
        "Enter a valid Bangladesh mobile number.",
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

    if (
      password !==
      confirmPassword
    ) {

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
        "Referral ID is invalid.",
        "error"
      );

      return;
    }

    const button =
      document.getElementById(
        "registerButton"
      );

    button.disabled = true;
    button.textContent =
      "Creating account...";

    try {

      const response =
        await fetch(
          "/api/auth/register",
          {
            method:"POST",
            headers:{
              "Content-Type":
                "application/json"
            },
            credentials:"include",
            body:JSON.stringify({
              mobile,
              password,
              confirm_password:
                confirmPassword,
              referral_id:
                referralId
            })
          }
        );

      const data =
        await response.json();

      if (
        !response.ok ||
        !data.success
      ) {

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
        "Account created successfully. Please login.",
        "success"
      );

      registerForm.reset();

      setTimeout(
        () => {

          switchTab("login");

          document
            .getElementById(
              "loginMobile"
            )
            .value = mobile;

        },
        900
      );

    } catch {

      showMessage(
        registerMessage,
        "Network error. Please try again.",
        "error"
      );

    } finally {

      button.disabled = false;
      button.textContent =
        "Create Account";
    }
  }
);

/* CHECK SESSION */

(async function() {

  try {

    const response =
      await fetch(
        "/api/auth/me",
        {
          credentials:"include"
        }
      );

    const data =
      await response.json();

    if (
      response.ok &&
      data.success &&
      data.user
    ) {

      location.href =
        "/dashboard";
    }

  } catch {}

})();

</script>

</body>
</html>
`);
}

/* =========================================================
   DASHBOARD
========================================================= */

async function dashboardPage(request, env) {

  const user =
    await getCurrentUser(
      request,
      env
    );

  if (!user) {

    return html(`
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
  margin:0;
  min-height:100vh;

  display:flex;
  align-items:center;
  justify-content:center;

  font-family:Arial,sans-serif;

  background:#fff7f0;
}

.box {
  width:
    calc(100% - 32px);

  max-width:400px;

  background:#fff;

  padding:30px;

  border-radius:20px;

  text-align:center;

  box-shadow:
    0 10px 30px
    rgba(0,0,0,.08);
}

a {
  display:inline-block;

  margin-top:15px;

  padding:13px 20px;

  background:#ff6b00;

  color:white;

  text-decoration:none;

  border-radius:12px;

  font-weight:800;
}

</style>

</head>

<body>

<div class="box">

<h2>
Login Required
</h2>

<p>
Please login to access your dashboard.
</p>

<a href="/">
Go to Login
</a>

</div>

</body>

</html>
    `, 401);
  }

  let wallet = {
    balance: 0,
    total_earned: 0,
    total_withdrawn: 0
  };

  try {

    const row =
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

    if (row) {
      wallet = row;
    }

  } catch {}

  let validReferrals = 0;

  try {

    const row =
      await env.DB.prepare(`
        SELECT
          COUNT(*) AS total
        FROM referrals
        WHERE referrer_id = ?
        AND status = 'valid'
      `)
        .bind(user.id)
        .first();

    validReferrals =
      Number(row?.total || 0);

  } catch {}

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

<title>
PUREEARNX Dashboard
</title>

<style>

* {
  box-sizing:border-box;
  margin:0;
  padding:0;
}

body {
  background:#f7f7f7;
  color:#222;

  font-family:
    Arial,
    Helvetica,
    sans-serif;
}

.app {
  max-width:480px;
  margin:auto;
  min-height:100vh;
}

.header {
  padding:24px 18px 30px;

  color:white;

  background:#ff6b00;

  border-radius:
    0 0 28px 28px;
}

.top {
  display:flex;
  align-items:center;
  justify-content:space-between;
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

  color:white;
  background:
    rgba(255,255,255,.18);

  font-size:22px;
}

.welcome {
  margin-top:24px;
}

.welcome small {
  opacity:.8;
}

.welcome h1 {
  margin-top:5px;
  font-size:24px;
}

.content {
  padding:16px;
  margin-top:-15px;
}

.card {
  background:white;

  border-radius:20px;

  padding:18px;

  margin-bottom:14px;

  box-shadow:
    0 8px 25px
    rgba(0,0,0,.06);
}

.balance-label {
  color:#777;
  font-size:13px;
}

.balance {
  margin-top:5px;

  font-size:32px;
  font-weight:900;
}

.balance span {
  color:#777;
  font-size:15px;
}

.stats {
  display:grid;

  grid-template-columns:
    repeat(2,1fr);

  gap:12px;
}

.stat {
  padding:15px;

  background:#fafafa;

  border-radius:15px;
}

.stat small {
  color:#777;
}

.stat strong {
  display:block;

  margin-top:5px;

  font-size:19px;
}

.actions {
  display:grid;

  grid-template-columns:
    repeat(2,1fr);

  gap:12px;
}

.action {
  padding:16px;

  text-align:left;

  border:1px solid #eee;

  background:white;

  border-radius:15px;
}

.action strong {
  display:block;
}

.action small {
  display:block;

  margin-top:5px;

  color:#888;
}

.logout {
  width:100%;

  padding:14px;

  border:0;

  border-radius:14px;

  background:#222;

  color:white;

  font-weight:800;
}

</style>

</head>

<body>

<div class="app">

<header class="header">

<div class="top">

<div class="logo">
PUREEARNX
</div>

<button
  class="menu"
  onclick="alert('More dashboard features will be added next.')"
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

<div class="card">

<div class="balance-label">
Available Balance
</div>

<div class="balance">
${Number(wallet.balance || 0).toFixed(2)}
<span>BDT</span>
</div>

</div>

<div class="card">

<div class="stats">

<div class="stat">
<small>Total Earned</small>
<strong>
${Number(wallet.total_earned || 0).toFixed(2)}
</strong>
</div>

<div class="stat">
<small>Total Withdrawn</small>
<strong>
${Number(wallet.total_withdrawn || 0).toFixed(2)}
</strong>
</div>

<div class="stat">
<small>Valid Referrals</small>
<strong>
${validReferrals}/7
</strong>
</div>

<div class="stat">
<small>Membership</small>
<strong>
VIP(0)
</strong>
</div>

</div>

</div>

<div class="card">

<div class="actions">

<button
  class="action"
  onclick="alert('Tasks module will be added next.')"
>
<strong>Tasks</strong>
<small>
Complete available tasks
</small>
</button>

<button
  class="action"
  onclick="alert('Referral module will be added next.')"
>
<strong>Referral</strong>
<small>
Invite and grow
</small>
</button>

<button
  class="action"
  onclick="alert('Wallet module will be added next.')"
>
<strong>Wallet</strong>
<small>
Balance and transactions
</small>
</button>

<button
  class="action"
  onclick="alert('Support module will be added next.')"
>
<strong>Support</strong>
<small>
Contact support
</small>
</button>

</div>

</div>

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
   STATUS
========================================================= */

async function apiStatus(env) {

  let database = false;
  let databaseError = null;

  try {

    await env.DB.prepare(
      "SELECT 1"
    ).first();

    database = true;

  } catch (error) {

    databaseError =
      error.message;
  }

  return json({
    success: true,
    service: "PUREEARNX",
    worker: "online",
    database,
    databaseError
  });
}

/* =========================================================
   MAIN ROUTER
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
            status:204,
            headers:{
              "Access-Control-Allow-Origin":"*",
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
        url.pathname.replace(
          /\/+$/,
          ""
        ) || "/";

      /* HOME */

      if (
        path === "/" ||
        path === "/index.html"
      ) {

        return homePage();
      }

      /* DASHBOARD */

      if (
        path === "/dashboard"
      ) {

        return dashboardPage(
          request,
          env
        );
      }

      /* API ROOT */

      if (
        path === "/api"
      ) {

        return json({
          success:true,
          service:"PUREEARNX API",
          version:"1.0.0",
          status:"online"
        });
      }

      /* STATUS */

      if (
        path === "/api/status"
      ) {

        return apiStatus(env);
      }

      /* REGISTER */

      if (
        path === "/api/auth/register" &&
        request.method === "POST"
      ) {

        return registerUser(
          request,
          env
        );
      }

      /* LOGIN */

      if (
        path === "/api/auth/login" &&
        request.method === "POST"
      ) {

        return loginUser(
          request,
          env
        );
      }

      /* CURRENT USER */

      if (
        path === "/api/auth/me" &&
        request.method === "GET"
      ) {

        return authMe(
          request,
          env
        );
      }

      /* LOGOUT */

      if (
        path === "/api/auth/logout" &&
        request.method === "POST"
      ) {

        return logoutUser(
          request,
          env
        );
      }

      /* UNKNOWN API */

      if (
        path.startsWith("/api/")
      ) {

        return json(
          {
            success:false,
            error:"Route not found"
          },
          404
        );
      }

      /* UNKNOWN PAGE */

      return json(
        {
          success:false,
          error:"Route not found"
        },
        404
      );

    } catch (error) {

      return json(
        {
          success:false,
          error:"Internal server error.",
          detail:error.message
        },
        500
      );
    }
  }
};
