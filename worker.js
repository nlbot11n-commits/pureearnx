const SESSION_COOKIE = "pureearnx_session";
const SESSION_MAX_AGE = 60 * 60 * 24 * 7;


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
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      ...extraHeaders
    }
  });
}

function html(content, status = 200) {
  return new Response(content, {
    status,
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store"
    }
  });
}


/* =========================================================
   UTILITIES
========================================================= */

function normalizeMobile(value) {
  return String(value || "")
    .trim()
    .replace(/\s+/g, "");
}

function validMobile(mobile) {
  return /^01[3-9]\d{8}$/.test(mobile);
}

function randomId(prefix = "") {
  return prefix + crypto.randomUUID().replace(/-/g, "");
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex) {
  const bytes = new Uint8Array(hex.length / 2);

  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(
      hex.substring(i * 2, i * 2 + 2),
      16
    );
  }

  return bytes;
}


/* =========================================================
   PASSWORD HASHING
========================================================= */

async function hashPassword(password, saltHex = null) {

  const salt = saltHex
    ? hexToBytes(saltHex)
    : crypto.getRandomValues(
        new Uint8Array(16)
      );

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      salt,
      iterations: 120000,
      hash: "SHA-256"
    },
    key,
    256
  );

  return {
    salt: bytesToHex(salt),
    hash: bytesToHex(
      new Uint8Array(bits)
    )
  };
}

async function verifyPassword(
  password,
  storedHash,
  storedSalt
) {

  const result = await hashPassword(
    password,
    storedSalt
  );

  return result.hash === storedHash;
}


/* =========================================================
   COOKIE
========================================================= */

function makeCookie(
  name,
  value,
  maxAge
) {

  return [
    `${name}=${value}`,
    `Max-Age=${maxAge}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax"
  ].join("; ");
}

function getCookie(request, name) {

  const header =
    request.headers.get("Cookie") || "";

  const cookies = header.split(";");

  for (const cookie of cookies) {

    const parts =
      cookie.trim().split("=");

    const key = parts.shift();

    if (key === name) {
      return parts.join("=");
    }
  }

  return null;
}


/* =========================================================
   DATABASE SETUP
========================================================= */

async function ensureAuthTables(env) {

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      user_id TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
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

async function createSession(
  env,
  userId
) {

  const sessionId =
    randomId("sess_");

  const expiresAt =
    new Date(
      Date.now() +
      SESSION_MAX_AGE * 1000
    ).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions (
      id,
      user_id,
      expires_at
    )
    VALUES (?, ?, ?)
  `)
    .bind(
      sessionId,
      userId,
      expiresAt
    )
    .run();

  return {
    sessionId,
    expiresAt
  };
}


async function getCurrentUser(
  request,
  env
) {

  const sessionId =
    getCookie(
      request,
      SESSION_COOKIE
    );

  if (!sessionId) {
    return null;
  }

  const user =
    await env.DB.prepare(`
      SELECT
        u.id,
        u.mobile,
        u.referral_id,
        u.referred_by,
        u.status,
        u.created_at,
        s.expires_at
      FROM sessions s
      INNER JOIN users u
        ON u.id = s.user_id
      WHERE s.id = ?
        AND s.expires_at > CURRENT_TIMESTAMP
        AND u.status = 'active'
      LIMIT 1
    `)
      .bind(sessionId)
      .first();

  return user || null;
}


/* =========================================================
   REQUEST JSON
========================================================= */

async function readJSON(request) {

  try {
    return await request.json();
  } catch {
    return null;
  }
}


/* =========================================================
   REGISTER
========================================================= */

async function register(
  request,
  env
) {

  const body =
    await readJSON(request);

  if (!body) {
    return json(
      {
        success: false,
        error: "Invalid request"
      },
      400
    );
  }

  const mobile =
    normalizeMobile(body.mobile);

  const password =
    String(body.password || "");

  const confirmPassword =
    String(body.confirm_password || "");

  const referralId =
    normalizeMobile(
      body.referral_id
    );


  if (!validMobile(mobile)) {

    return json(
      {
        success: false,
        error:
          "Enter a valid Bangladesh mobile number"
      },
      400
    );
  }


  if (password.length < 6) {

    return json(
      {
        success: false,
        error:
          "Password must be at least 6 characters"
      },
      400
    );
  }


  if (password !== confirmPassword) {

    return json(
      {
        success: false,
        error:
          "Passwords do not match"
      },
      400
    );
  }


  /* CHECK EXISTING USER */

  let existing;

  try {

    existing =
      await env.DB.prepare(`
        SELECT id
        FROM users
        WHERE id = ?
        LIMIT 1
      `)
        .bind(mobile)
        .first();

  } catch (error) {

    throw new Error(
      "USER CHECK FAILED: " +
      error.message
    );
  }


  if (existing) {

    return json(
      {
        success: false,
        error:
          "This mobile number is already registered"
      },
      409
    );
  }


  /* REFERRAL */

  let referrer = null;


  if (referralId) {

    if (referralId === mobile) {

      return json(
        {
          success: false,
          error:
            "You cannot use your own mobile number as referral ID"
        },
        400
      );
    }


    try {

      referrer =
        await env.DB.prepare(`
          SELECT id, mobile
          FROM users
          WHERE id = ?
            AND status = 'active'
          LIMIT 1
        `)
          .bind(referralId)
          .first();

    } catch (error) {

      throw new Error(
        "REFERRAL CHECK FAILED: " +
        error.message
      );
    }


    if (!referrer) {

      return json(
        {
          success: false,
          error:
            "Referral ID not found"
        },
        400
      );
    }
  }


  /* PASSWORD */

  const passwordData =
    await hashPassword(password);

  const now =
    new Date().toISOString();

  const userId = mobile;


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
        userId,
        mobile,
        `${passwordData.salt}:${passwordData.hash}`,
        referralId || null,
        referrer
          ? referrer.id
          : null,
        now,
        now
      )
      .run();

  } catch (error) {

    throw new Error(
      "USER CREATION FAILED: " +
      error.message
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
        userId,
        now
      )
      .run();

  } catch (error) {

    throw new Error(
      "WALLET CREATION FAILED: " +
      error.message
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
          userId,
          now
        )
        .run();

    } catch (error) {

      throw new Error(
        "REFERRAL CREATION FAILED: " +
        error.message
      );
    }
  }


  return json({
    success: true,
    message:
      "Registration successful",
    user: {
      id: userId,
      mobile
    }
  });
}


/* =========================================================
   LOGIN
========================================================= */

async function login(
  request,
  env
) {

  const body =
    await readJSON(request);

  if (!body) {

    return json(
      {
        success: false,
        error: "Invalid request"
      },
      400
    );
  }


  const mobile =
    normalizeMobile(body.mobile);

  const password =
    String(body.password || "");


  let user;

  try {

    user =
      await env.DB.prepare(`
        SELECT *
        FROM users
        WHERE id = ?
        LIMIT 1
      `)
        .bind(mobile)
        .first();

  } catch (error) {

    throw new Error(
      "LOGIN USER LOOKUP FAILED: " +
      error.message
    );
  }


  if (!user) {

    return json(
      {
        success: false,
        error:
          "Invalid mobile number or password"
      },
      401
    );
  }


  if (user.status !== "active") {

    return json(
      {
        success: false,
        error:
          "Your account is blocked or inactive"
      },
      403
    );
  }


  const stored =
    String(
      user.password_hash || ""
    );

  const separator =
    stored.indexOf(":");


  if (separator === -1) {

    return json(
      {
        success: false,
        error:
          "Invalid account password data"
      },
      500
    );
  }


  const salt =
    stored.substring(
      0,
      separator
    );

  const hash =
    stored.substring(
      separator + 1
    );


  const correct =
    await verifyPassword(
      password,
      hash,
      salt
    );


  if (!correct) {

    return json(
      {
        success: false,
        error:
          "Invalid mobile number or password"
      },
      401
    );
  }


  let session;

  try {

    session =
      await createSession(
        env,
        user.id
      );

  } catch (error) {

    throw new Error(
      "SESSION CREATION FAILED: " +
      error.message
    );
  }


  return json(
    {
      success: true,
      message:
        "Login successful",
      user: {
        id: user.id,
        mobile: user.mobile,
        referral_id:
          user.referral_id,
        status: user.status
      }
    },
    200,
    {
      "Set-Cookie":
        makeCookie(
          SESSION_COOKIE,
          session.sessionId,
          SESSION_MAX_AGE
        )
    }
  );
}


/* =========================================================
   CURRENT USER
========================================================= */

async function me(
  request,
  env
) {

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
        error:
          "Not logged in"
      },
      401
    );
  }


  return json({
    success: true,
    authenticated: true,
    user
  });
}


/* =========================================================
   LOGOUT
========================================================= */

async function logout(
  request,
  env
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


  return json(
    {
      success: true,
      message:
        "Logged out"
    },
    200,
    {
      "Set-Cookie":
        makeCookie(
          SESSION_COOKIE,
          "",
          0
        )
    }
  );
}


/* =========================================================
   PUREEARNX CUSTOMER PAGE
========================================================= */

function appPage() {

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
  content="#ff6a00"
>

<title>
PUREEARNX
</title>


<style>

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  min-height: 100vh;

  font-family:
    Arial,
    sans-serif;

  background:
    linear-gradient(
      135deg,
      #fff7f0,
      #f5f7fa
    );

  color: #222;

  padding: 20px;
}

.page {
  width: 100%;
  max-width: 430px;

  min-height:
    calc(100vh - 40px);

  margin: 0 auto;

  display: flex;

  align-items: center;

  justify-content: center;
}

.card {
  width: 100%;

  background: #fff;

  border-radius: 24px;

  padding: 28px 22px;

  box-shadow:
    0 15px 45px
    rgba(0,0,0,.09);
}

.brand {
  text-align: center;

  margin-bottom: 24px;
}

.logo {
  font-size: 32px;

  font-weight: 900;

  letter-spacing: -1px;

  color: #ff6a00;
}

.tagline {
  margin-top: 6px;

  color: #777;

  font-size: 14px;
}

.tabs {
  display: grid;

  grid-template-columns:
    1fr 1fr;

  background: #f1f2f4;

  padding: 4px;

  border-radius: 12px;

  margin-bottom: 22px;
}

.tab {
  border: 0;

  background: transparent;

  padding: 12px;

  border-radius: 9px;

  font-size: 15px;

  font-weight: 700;

  cursor: pointer;

  color: #777;
}

.tab.active {
  background: #fff;

  color: #ff6a00;

  box-shadow:
    0 2px 8px
    rgba(0,0,0,.06);
}

.form {
  display: none;
}

.form.active {
  display: block;
}

.field {
  margin-bottom: 15px;
}

label {
  display: block;

  margin-bottom: 7px;

  font-size: 13px;

  font-weight: 700;

  color: #444;
}

input {
  width: 100%;

  border:
    1px solid #ddd;

  border-radius: 12px;

  padding: 14px;

  font-size: 15px;

  outline: none;

  background: #fff;
}

input:focus {
  border-color: #ff6a00;

  box-shadow:
    0 0 0 3px
    rgba(255,106,0,.10);
}

.btn {
  width: 100%;

  border: 0;

  border-radius: 12px;

  padding: 15px;

  background: #ff6a00;

  color: #fff;

  font-size: 16px;

  font-weight: 800;

  cursor: pointer;

  margin-top: 5px;
}

.btn:disabled {
  opacity: .6;

  cursor: not-allowed;
}

.message {
  display: none;

  margin-bottom: 15px;

  padding: 12px;

  border-radius: 10px;

  font-size: 13px;

  line-height: 1.5;

  word-break: break-word;
}

.message.show {
  display: block;
}

.message.error {
  background: #fff0f0;

  color: #b00020;
}

.message.success {
  background: #effaf2;

  color: #16753b;
}

.small {
  margin-top: 18px;

  text-align: center;

  color: #999;

  font-size: 12px;

  line-height: 1.5;
}

</style>

</head>


<body>


<div class="page">

<main class="card">


<div class="brand">

<div class="logo">
PUREEARNX
</div>

<div class="tagline">
Earn • Refer • Grow
</div>

</div>


<div class="tabs">

<button
  type="button"
  class="tab active"
  id="loginTab"
>
Login
</button>

<button
  type="button"
  class="tab"
  id="registerTab"
>
Register
</button>

</div>


<div
  id="message"
  class="message"
></div>


<!-- LOGIN -->

<form
  id="loginForm"
  class="form active"
>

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
  autocomplete="tel"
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
  placeholder="Enter your password"
  autocomplete="current-password"
  required
>

</div>


<button
  id="loginButton"
  class="btn"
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
  autocomplete="tel"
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
  autocomplete="new-password"
  minlength="6"
  required
>

</div>


<div class="field">

<label>
Confirm Password
</label>

<input
  id="confirmPassword"
  type="password"
  placeholder="Enter password again"
  autocomplete="new-password"
  minlength="6"
  required
>

</div>


<div class="field">

<label>
Referral ID
<span
  style="font-weight:400;color:#999;"
>
(optional)
</span>
</label>

<input
  id="referralId"
  type="tel"
  inputmode="numeric"
  maxlength="11"
  placeholder="01XXXXXXXXX"
>

</div>


<button
  id="registerButton"
  class="btn"
  type="submit"
>
Create Account
</button>

</form>


<div class="small">
PUREEARNX account system
</div>


</main>

</div>


<script>

const loginTab =
document.getElementById(
  "loginTab"
);

const registerTab =
document.getElementById(
  "registerTab"
);

const loginForm =
document.getElementById(
  "loginForm"
);

const registerForm =
document.getElementById(
  "registerForm"
);

const message =
document.getElementById(
  "message"
);

const loginButton =
document.getElementById(
  "loginButton"
);

const registerButton =
document.getElementById(
  "registerButton"
);


function showMessage(
  text,
  type = "error"
) {

  message.textContent = text;

  message.className =
    "message show " + type;
}


function clearMessage() {

  message.textContent = "";

  message.className =
    "message";
}


function showLogin() {

  loginTab.classList.add(
    "active"
  );

  registerTab.classList.remove(
    "active"
  );

  loginForm.classList.add(
    "active"
  );

  registerForm.classList.remove(
    "active"
  );

  clearMessage();
}


function showRegister() {

  registerTab.classList.add(
    "active"
  );

  loginTab.classList.remove(
    "active"
  );

  registerForm.classList.add(
    "active"
  );

  loginForm.classList.remove(
    "active"
  );

  clearMessage();
}


loginTab.addEventListener(
  "click",
  showLogin
);


registerTab.addEventListener(
  "click",
  showRegister
);


/* =====================================================
   LOGIN
===================================================== */

loginForm.addEventListener(
  "submit",
  async function(event) {

    event.preventDefault();

    clearMessage();

    const mobile =
      document
      .getElementById(
        "loginMobile"
      )
      .value
      .trim();

    const password =
      document
      .getElementById(
        "loginPassword"
      )
      .value;


    loginButton.disabled =
      true;

    loginButton.textContent =
      "Logging in...";


    try {

      const response =
        await fetch(
          "/api/auth/login",
          {
            method: "POST",

            headers: {
              "Content-Type":
                "application/json"
            },

            credentials:
              "include",

            body:
              JSON.stringify({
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
          data.detail ||
          data.error ||
          "Login failed"
        );

        return;
      }


      showMessage(
        "Login successful.",
        "success"
      );


    } catch (error) {

      showMessage(
        error.message ||
        "Unable to connect to PUREEARNX."
      );

    } finally {

      loginButton.disabled =
        false;

      loginButton.textContent =
        "Login";
    }

  }
);


/* =====================================================
   REGISTER
===================================================== */

registerForm.addEventListener(
  "submit",
  async function(event) {

    event.preventDefault();

    clearMessage();


    const mobile =
      document
      .getElementById(
        "registerMobile"
      )
      .value
      .trim();


    const password =
      document
      .getElementById(
        "registerPassword"
      )
      .value;


    const confirmPassword =
      document
      .getElementById(
        "confirmPassword"
      )
      .value;


    const referralId =
      document
      .getElementById(
        "referralId"
      )
      .value
      .trim();


    if (
      password !==
      confirmPassword
    ) {

      showMessage(
        "Passwords do not match."
      );

      return;
    }


    registerButton.disabled =
      true;

    registerButton.textContent =
      "Creating account...";


    try {

      const response =
        await fetch(
          "/api/auth/register",
          {
            method: "POST",

            headers: {
              "Content-Type":
                "application/json"
            },

            credentials:
              "include",

            body:
              JSON.stringify({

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
          data.detail ||
          data.error ||
          "Registration failed"
        );

        return;
      }


      showMessage(
        "Account created successfully. You can now login.",
        "success"
      );


      registerForm.reset();


      setTimeout(
        function() {

          showLogin();

          document
          .getElementById(
            "loginMobile"
          )
          .value = mobile;

        },
        1000
      );


    } catch (error) {

      showMessage(
        error.message ||
        "Unable to connect to PUREEARNX."
      );

    } finally {

      registerButton.disabled =
        false;

      registerButton.textContent =
        "Create Account";
    }

  }
);

</script>


</body>

</html>`;
}


/* =========================================================
   ROUTER
========================================================= */

async function handleRequest(
  request,
  env
) {

  if (
    request.method === "OPTIONS"
  ) {

    return new Response(null, {
      status: 204,

      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers":
          "Content-Type",
        "Access-Control-Allow-Methods":
          "GET,POST,OPTIONS"
      }
    });
  }


  /*
    Do not let database initialization
    prevent the public page from opening.
  */

  if (
    env &&
    env.DB
  ) {

    await ensureAuthTables(env);
  }


  const url =
    new URL(request.url);

  const path =
    url.pathname;


  /* =====================================================
     CUSTOMER PAGE
  ===================================================== */

  if (
    path === "/" ||
    path === "" ||
    path === "/index.html"
  ) {

    return html(
      appPage()
    );
  }


  /* =====================================================
     API
  ===================================================== */

  if (
    path === "/api" ||
    path === "/api/"
  ) {

    return json({
      success: true,
      service:
        "PUREEARNX API",
      database:
        !!env.DB,
      status:
        "online"
    });
  }


  if (
    path === "/api/status"
  ) {

    return json({
      success: true,
      service:
        "PUREEARNX",
      database:
        !!env.DB,
      status:
        "online"
    });
  }


  /* =====================================================
     AUTH REGISTER
  ===================================================== */

  if (
    path ===
      "/api/auth/register" &&
    request.method === "POST"
  ) {

    return register(
      request,
      env
    );
  }


  /* =====================================================
     AUTH LOGIN
  ===================================================== */

  if (
    path ===
      "/api/auth/login" &&
    request.method === "POST"
  ) {

    return login(
      request,
      env
    );
  }


  /* =====================================================
     AUTH ME
  ===================================================== */

  if (
    path ===
      "/api/auth/me" &&
    request.method === "GET"
  ) {

    return me(
      request,
      env
    );
  }


  /* =====================================================
     AUTH LOGOUT
  ===================================================== */

  if (
    path ===
      "/api/auth/logout" &&
    request.method === "POST"
  ) {

    return logout(
      request,
      env
    );
  }


  /* =====================================================
     404
  ===================================================== */

  return json(
    {
      success: false,
      error:
        "Route not found"
    },
    404
  );
}


/* =========================================================
   WORKER ENTRY
========================================================= */

export default {

  async fetch(
    request,
    env
  ) {

    try {

      return await handleRequest(
        request,
        env
      );

    } catch (error) {

      console.error(
        "PUREEARNX ERROR:",
        error
      );

      return json(
        {
          success: false,
          error:
            "Internal server error",
          detail:
            String(
              error?.message ||
              error
            )
        },
        500
      );
    }
  }

};
