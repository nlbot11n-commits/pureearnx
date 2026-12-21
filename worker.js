const APP_NAME = "PUREEARNX";
const SESSION_COOKIE = "pureearnx_session";
const SESSION_DAYS = 7;

/* =========================================================
   RESPONSE HELPERS
========================================================= */

function json(data, status = 200, request = null) {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store"
  };

  if (request) {
    const origin = request.headers.get("Origin");

    if (origin) {
      headers["Access-Control-Allow-Origin"] = origin;
      headers["Access-Control-Allow-Credentials"] = "true";
      headers["Vary"] = "Origin";
    }
  }

  return new Response(JSON.stringify(data), {
    status,
    headers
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
   SECURITY HELPERS
========================================================= */

function randomId(prefix = "") {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);

  const value = Array.from(bytes)
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");

  return prefix + value;
}

function normalizeMobile(value) {
  return String(value || "")
    .trim()
    .replace(/\s+/g, "");
}

function validMobile(mobile) {
  return /^01[3-9]\d{8}$/.test(mobile);
}

function validPassword(password) {
  return typeof password === "string" && password.length >= 6;
}

function safeUser(user) {
  if (!user) return null;

  return {
    id: user.id,
    mobile: user.mobile,
    referral_id: user.referral_id,
    referred_by: user.referred_by,
    status: user.status,
    created_at: user.created_at
  };
}

/* =========================================================
   PASSWORD HASHING
   PBKDF2 + SHA-256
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

async function derivePasswordKey(password, saltBytes) {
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
      salt: saltBytes,
      iterations: 120000,
      hash: "SHA-256"
    },
    keyMaterial,
    256
  );

  return new Uint8Array(bits);
}

async function hashPassword(password) {
  const salt = new Uint8Array(16);
  crypto.getRandomValues(salt);

  const hash = await derivePasswordKey(password, salt);

  return [
    "pbkdf2",
    "sha256",
    "120000",
    bytesToBase64(salt),
    bytesToBase64(hash)
  ].join("$");
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;

  let result = 0;

  for (let i = 0; i < a.length; i++) {
    result |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }

  return result === 0;
}

async function verifyPassword(password, storedHash) {
  try {
    const parts = storedHash.split("$");

    if (parts.length !== 5) {
      return false;
    }

    const [
      algorithm,
      hashAlgorithm,
      iterations,
      saltBase64,
      storedBase64
    ] = parts;

    if (
      algorithm !== "pbkdf2" ||
      hashAlgorithm !== "sha256" ||
      iterations !== "120000"
    ) {
      return false;
    }

    const salt = base64ToBytes(saltBase64);

    const calculated = await derivePasswordKey(
      password,
      salt
    );

    const calculatedBase64 = bytesToBase64(calculated);

    return constantTimeEqual(
      calculatedBase64,
      storedBase64
    );
  } catch {
    return false;
  }
}

/* =========================================================
   COOKIE HELPERS
========================================================= */

function getCookie(request, name) {
  const cookieHeader = request.headers.get("Cookie");

  if (!cookieHeader) {
    return null;
  }

  const cookies = cookieHeader.split(";");

  for (const cookie of cookies) {
    const index = cookie.indexOf("=");

    if (index === -1) continue;

    const key = cookie.slice(0, index).trim();
    const value = cookie.slice(index + 1).trim();

    if (key === name) {
      return decodeURIComponent(value);
    }
  }

  return null;
}

function sessionCookie(token) {
  return [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    `Max-Age=${SESSION_DAYS * 24 * 60 * 60}`,
    "HttpOnly",
    "Secure",
    "SameSite=Lax"
  ].join("; ");
}

function clearSessionCookie() {
  return [
    `${SESSION_COOKIE}=`,
    "Path=/",
    "Max-Age=0",
    "HttpOnly",
    "Secure",
    "SameSite=Lax"
  ].join("; ");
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
   SESSION FUNCTIONS
========================================================= */

async function createSession(env, userId) {
  const sessionId = randomId("ses_");

  const expiresAt = new Date(
    Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000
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

  const session = await env.DB.prepare(`
    SELECT
      s.id,
      s.user_id,
      s.expires_at,
      u.id AS user_id_real,
      u.mobile,
      u.referral_id,
      u.referred_by,
      u.status,
      u.created_at
    FROM sessions s
    JOIN users u
      ON u.id = s.user_id
    WHERE s.id = ?
    LIMIT 1
  `)
    .bind(sessionId)
    .first();

  if (!session) {
    return null;
  }

  if (
    new Date(session.expires_at).getTime() <= Date.now()
  ) {
    await env.DB.prepare(`
      DELETE FROM sessions
      WHERE id = ?
    `)
      .bind(sessionId)
      .run();

    return null;
  }

  if (session.status !== "active") {
    return null;
  }

  return {
    sessionId,
    user: {
      id: session.user_id_real,
      mobile: session.mobile,
      referral_id: session.referral_id,
      referred_by: session.referred_by,
      status: session.status,
      created_at: session.created_at
    }
  };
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
   AUTH - REGISTER
========================================================= */

async function register(request, env) {
  const body = await readJson(request);

  if (!body) {
    return json({
      success: false,
      error: "Invalid request."
    }, 400, request);
  }

  const mobile = normalizeMobile(body.mobile);
  const password = body.password;
  const confirmPassword = body.confirm_password;
  const referralId = normalizeMobile(body.referral_id);

  if (!validMobile(mobile)) {
    return json({
      success: false,
      error: "Enter a valid Bangladesh mobile number."
    }, 400, request);
  }

  if (!validPassword(password)) {
    return json({
      success: false,
      error: "Password must contain at least 6 characters."
    }, 400, request);
  }

  if (password !== confirmPassword) {
    return json({
      success: false,
      error: "Passwords do not match."
    }, 400, request);
  }

  const existingUser = await env.DB.prepare(`
    SELECT id
    FROM users
    WHERE mobile = ?
    LIMIT 1
  `)
    .bind(mobile)
    .first();

  if (existingUser) {
    return json({
      success: false,
      error: "This mobile number is already registered."
    }, 409, request);
  }

  let referredBy = null;
  let referralUser = null;

  if (referralId) {
    referralUser = await env.DB.prepare(`
      SELECT id, mobile, status
      FROM users
      WHERE mobile = ?
      LIMIT 1
    `)
      .bind(referralId)
      .first();

    if (!referralUser) {
      return json({
        success: false,
        error: "Referral ID was not found."
      }, 400, request);
    }

    if (referralUser.status !== "active") {
      return json({
        success: false,
        error: "This referral account is not active."
      }, 400, request);
    }

    if (referralUser.mobile === mobile) {
      return json({
        success: false,
        error: "You cannot refer yourself."
      }, 400, request);
    }

    referredBy = referralUser.id;
  }

  const userId = mobile;
  const passwordHash = await hashPassword(password);

  const now = new Date().toISOString();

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
        referredBy,
        now,
        now
      )
      .run();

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

    if (referredBy) {
      const referralRecordId = randomId("ref_");

      await env.DB.prepare(`
        INSERT INTO referrals (
          id,
          referrer_id,
          referred_user_id,
          generation,
          status
        )
        VALUES (?, ?, ?, 1, 'pending')
      `)
        .bind(
          referralRecordId,
          referredBy,
          userId
        )
        .run();
    }

    return json({
      success: true,
      message: "Registration successful.",
      user: {
        id: userId,
        mobile,
        referral_id: mobile
      }
    }, 201, request);

  } catch (error) {
    return json({
      success: false,
      error: "Registration failed.",
      detail: error.message
    }, 500, request);
  }
}

/* =========================================================
   AUTH - LOGIN
========================================================= */

async function login(request, env) {
  const body = await readJson(request);

  if (!body) {
    return json({
      success: false,
      error: "Invalid request."
    }, 400, request);
  }

  const mobile = normalizeMobile(body.mobile);
  const password = body.password;

  if (!validMobile(mobile)) {
    return json({
      success: false,
      error: "Enter a valid mobile number."
    }, 400, request);
  }

  if (!password) {
    return json({
      success: false,
      error: "Password is required."
    }, 400, request);
  }

  const user = await env.DB.prepare(`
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

  if (!user) {
    return json({
      success: false,
      error: "Invalid mobile number or password."
    }, 401, request);
  }

  if (user.status !== "active") {
    return json({
      success: false,
      error: "Your account is currently blocked."
    }, 403, request);
  }

  const passwordCorrect = await verifyPassword(
    password,
    user.password_hash
  );

  if (!passwordCorrect) {
    return json({
      success: false,
      error: "Invalid mobile number or password."
    }, 401, request);
  }

  await ensureAuthTables(env);

  const sessionId = await createSession(
    env,
    user.id
  );

  const response = json({
    success: true,
    message: "Login successful.",
    user: safeUser(user)
  }, 200, request);

  response.headers.set(
    "Set-Cookie",
    sessionCookie(sessionId)
  );

  return response;
}

/* =========================================================
   AUTH - CURRENT USER
========================================================= */

async function me(request, env) {
  const current = await getCurrentUser(
    request,
    env
  );

  if (!current) {
    return json({
      success: false,
      authenticated: false
    }, 401, request);
  }

  return json({
    success: true,
    authenticated: true,
    user: current.user
  }, 200, request);
}

/* =========================================================
   AUTH - LOGOUT
========================================================= */

async function logout(request, env) {
  const sessionId = getCookie(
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

  const response = json({
    success: true,
    message: "Logged out successfully."
  }, 200, request);

  response.headers.set(
    "Set-Cookie",
    clearSessionCookie()
  );

  return response;
}

/* =========================================================
   DATABASE STATUS
========================================================= */

async function databaseStatus(env, request) {
  try {
    await env.DB.prepare(
      "SELECT 1"
    ).first();

    return json({
      success: true,
      service: `${APP_NAME} API`,
      database: true,
      status: "online"
    }, 200, request);

  } catch (error) {
    return json({
      success: false,
      service: `${APP_NAME} API`,
      database: false,
      status: "database_error"
    }, 500, request);
  }
}

/* =========================================================
   HOME PAGE
========================================================= */

function homePage() {
  return `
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
    content="#ff7a00"
  >

  <title>PUREEARNX</title>

  <style>

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      min-height: 100vh;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
      font-family:
        Arial,
        Helvetica,
        sans-serif;
      background:
        linear-gradient(
          135deg,
          #f7f8fc,
          #eef2f7
        );
      color: #172033;
    }

    .card {
      width: 100%;
      max-width: 480px;
      background: #ffffff;
      border-radius: 24px;
      padding: 34px 24px;
      text-align: center;
      box-shadow:
        0 18px 50px
        rgba(0,0,0,.08);
    }

    .logo {
      width: 76px;
      height: 76px;
      margin: 0 auto 18px;
      border-radius: 22px;
      display: flex;
      align-items: center;
      justify-content: center;
      background: #ff7a00;
      color: #ffffff;
      font-size: 28px;
      font-weight: 800;
    }

    h1 {
      margin: 0 0 10px;
      font-size: 30px;
    }

    p {
      margin: 8px 0;
      color: #667085;
      line-height: 1.6;
    }

    .status {
      display: inline-block;
      margin-top: 18px;
      padding: 10px 18px;
      border-radius: 999px;
      background: #ecfdf3;
      color: #067647;
      font-weight: 700;
    }

  </style>

</head>

<body>

  <main class="card">

    <div class="logo">
      PX
    </div>

    <h1>
      PUREEARNX
    </h1>

    <p>
      Community earning and task platform.
    </p>

    <p>
      Registration and login API are now available.
    </p>

    <div class="status">
      System Online
    </div>

  </main>

</body>

</html>
`;
}

/* =========================================================
   MAIN WORKER
========================================================= */

export default {

  async fetch(request, env) {

    const url = new URL(request.url);

    /*
      Keep the authentication tables available.
      This also makes the first login automatically
      create the sessions table if it does not exist.
    */
    try {
      await ensureAuthTables(env);
    } catch (error) {
      // Do not expose database internals to users.
    }

    /* -------------------------------------------------------
       CORS PREFLIGHT
    ------------------------------------------------------- */

    if (request.method === "OPTIONS") {

      const origin =
        request.headers.get("Origin");

      const headers = {
        "Access-Control-Allow-Methods":
          "GET,POST,PUT,DELETE,OPTIONS",

        "Access-Control-Allow-Headers":
          "Content-Type",

        "Access-Control-Allow-Credentials":
          "true"
      };

      if (origin) {
        headers["Access-Control-Allow-Origin"] =
          origin;

        headers["Vary"] = "Origin";
      }

      return new Response(null, {
        status: 204,
        headers
      });
    }

    /* -------------------------------------------------------
       API STATUS
    ------------------------------------------------------- */

    if (
      url.pathname === "/api/status" &&
      request.method === "GET"
    ) {
      return databaseStatus(
        env,
        request
      );
    }

    /* -------------------------------------------------------
       API INFO
    ------------------------------------------------------- */

    if (
      url.pathname === "/api" &&
      request.method === "GET"
    ) {
      return json({
        success: true,
        app: APP_NAME,
        version: "1.0.0",
        status: "online"
      }, 200, request);
    }

    /* -------------------------------------------------------
       REGISTER
    ------------------------------------------------------- */

    if (
      url.pathname === "/api/auth/register" &&
      request.method === "POST"
    ) {
      return register(
        request,
        env
      );
    }

    /* -------------------------------------------------------
       LOGIN
    ------------------------------------------------------- */

    if (
      url.pathname === "/api/auth/login" &&
      request.method === "POST"
    ) {
      return login(
        request,
        env
      );
    }

    /* -------------------------------------------------------
       CURRENT USER
    ------------------------------------------------------- */

    if (
      url.pathname === "/api/auth/me" &&
      request.method === "GET"
    ) {
      return me(
        request,
        env
      );
    }

    /* -------------------------------------------------------
       LOGOUT
    ------------------------------------------------------- */

    if (
      url.pathname === "/api/auth/logout" &&
      request.method === "POST"
    ) {
      return logout(
        request,
        env
      );
    }

    /* -------------------------------------------------------
       HOME
    ------------------------------------------------------- */

    if (
      url.pathname === "/" &&
      request.method === "GET"
    ) {
      return html(
        homePage()
      );
    }

    /* -------------------------------------------------------
       404
    ------------------------------------------------------- */

    return json({
      success: false,
      error: "Route not found"
    }, 404, request);
  }
};
