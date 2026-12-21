const SESSION_COOKIE = "pureearnx_session";
const SESSION_MAX_AGE = 60 * 60 * 24 * 7; // 7 days

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
      ...headers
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

function normalizeMobile(value) {
  return String(value || "").trim().replace(/\s+/g, "");
}

function validMobile(mobile) {
  return /^01[3-9]\d{8}$/.test(mobile);
}

function randomId(prefix = "") {
  return prefix + crypto.randomUUID().replace(/-/g, "");
}

function bytesToHex(bytes) {
  return [...bytes]
    .map(b => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex) {
  const result = new Uint8Array(hex.length / 2);

  for (let i = 0; i < result.length; i++) {
    result[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }

  return result;
}

async function hashPassword(password, saltHex = null) {
  const salt = saltHex
    ? hexToBytes(saltHex)
    : crypto.getRandomValues(new Uint8Array(16));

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
    hash: bytesToHex(new Uint8Array(bits))
  };
}

async function verifyPassword(password, storedHash, storedSalt) {
  const result = await hashPassword(password, storedSalt);
  return result.hash === storedHash;
}

function cookieHeader(name, value, maxAge) {
  return [
    `${name}=${value}`,
    `Max-Age=${maxAge}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax"
  ].join("; ");
}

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

async function createSession(env, userId) {
  const sessionId = randomId("sess_");

  const expires = new Date(
    Date.now() + SESSION_MAX_AGE * 1000
  ).toISOString();

  await env.DB.prepare(`
    INSERT INTO sessions (
      id,
      user_id,
      expires_at
    )
    VALUES (?, ?, ?)
  `)
    .bind(sessionId, userId, expires)
    .run();

  return {
    sessionId,
    expires
  };
}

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

async function getCurrentUser(request, env) {
  const sessionId = getCookie(request, SESSION_COOKIE);

  if (!sessionId) {
    return null;
  }

  const row = await env.DB.prepare(`
    SELECT
      u.id,
      u.mobile,
      u.referral_id,
      u.referred_by,
      u.status,
      u.created_at,
      s.expires_at
    FROM sessions s
    JOIN users u
      ON u.id = s.user_id
    WHERE s.id = ?
      AND s.expires_at > CURRENT_TIMESTAMP
      AND u.status = 'active'
    LIMIT 1
  `)
    .bind(sessionId)
    .first();

  return row || null;
}

async function readJSON(request) {
  try {
    return await request.json();
  } catch {
    return null;
  }
}

async function register(request, env) {
  const body = await readJSON(request);

  if (!body) {
    return json(
      {
        success: false,
        error: "Invalid JSON request"
      },
      400
    );
  }

  const mobile = normalizeMobile(body.mobile);
  const password = String(body.password || "");
  const confirmPassword = String(body.confirm_password || "");
  const referralId = normalizeMobile(body.referral_id);

  if (!validMobile(mobile)) {
    return json(
      {
        success: false,
        error: "Enter a valid Bangladesh mobile number"
      },
      400
    );
  }

  if (password.length < 6) {
    return json(
      {
        success: false,
        error: "Password must be at least 6 characters"
      },
      400
    );
  }

  if (password !== confirmPassword) {
    return json(
      {
        success: false,
        error: "Passwords do not match"
      },
      400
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
    return json(
      {
        success: false,
        error: "This mobile number is already registered"
      },
      409
    );
  }

  let referrer = null;

  if (referralId) {
    if (referralId === mobile) {
      return json(
        {
          success: false,
          error: "You cannot use your own mobile number as referral ID"
        },
        400
      );
    }

    referrer = await env.DB.prepare(`
      SELECT id, mobile
      FROM users
      WHERE id = ?
        AND status = 'active'
      LIMIT 1
    `)
      .bind(referralId)
      .first();

    if (!referrer) {
      return json(
        {
          success: false,
          error: "Referral ID not found"
        },
        400
      );
    }
  }

  const passwordData = await hashPassword(password);

  const userId = mobile;
  const now = new Date().toISOString();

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
      referrer ? referrer.id : null,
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
    .bind(userId, now)
    .run();

  if (referrer) {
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
  }

  return json({
    success: true,
    message: "Registration successful",
    user: {
      id: userId,
      mobile
    }
  });
}

async function login(request, env) {
  const body = await readJSON(request);

  if (!body) {
    return json(
      {
        success: false,
        error: "Invalid JSON request"
      },
      400
    );
  }

  const mobile = normalizeMobile(body.mobile);
  const password = String(body.password || "");

  const user = await env.DB.prepare(`
    SELECT *
    FROM users
    WHERE id = ?
    LIMIT 1
  `)
    .bind(mobile)
    .first();

  if (!user) {
    return json(
      {
        success: false,
        error: "Invalid mobile number or password"
      },
      401
    );
  }

  if (user.status !== "active") {
    return json(
      {
        success: false,
        error: "Your account is blocked or inactive"
      },
      403
    );
  }

  const stored = String(user.password_hash || "");

  const separator = stored.indexOf(":");

  if (separator === -1) {
    return json(
      {
        success: false,
        error: "Account password data is invalid"
      },
      500
    );
  }

  const salt = stored.slice(0, separator);
  const hash = stored.slice(separator + 1);

  const correct = await verifyPassword(
    password,
    hash,
    salt
  );

  if (!correct) {
    return json(
      {
        success: false,
        error: "Invalid mobile number or password"
      },
      401
    );
  }

  const session = await createSession(env, user.id);

  return json(
    {
      success: true,
      message: "Login successful",
      user: {
        id: user.id,
        mobile: user.mobile,
        referral_id: user.referral_id,
        status: user.status
      }
    },
    200,
    {
      "Set-Cookie": cookieHeader(
        SESSION_COOKIE,
        session.sessionId,
        SESSION_MAX_AGE
      )
    }
  );
}

async function me(request, env) {
  const user = await getCurrentUser(request, env);

  if (!user) {
    return json(
      {
        success: false,
        authenticated: false,
        error: "Not logged in"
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

async function logout(request, env) {
  const sessionId = getCookie(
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
      message: "Logged out"
    },
    200,
    {
      "Set-Cookie": cookieHeader(
        SESSION_COOKIE,
        "",
        0
      )
    }
  );
}

function homePage() {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">

  <meta
    name="viewport"
    content="width=device-width, initial-scale=1"
  >

  <meta
    name="theme-color"
    content="#ff6a00"
  >

  <title>PUREEARNX</title>

  <style>
    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      min-height: 100vh;
      font-family: Arial, sans-serif;
      background: #f6f7f9;
      color: #222;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }

    .box {
      width: 100%;
      max-width: 430px;
      background: #fff;
      border-radius: 20px;
      padding: 30px 22px;
      box-shadow: 0 12px 40px rgba(0,0,0,.08);
      text-align: center;
    }

    .logo {
      font-size: 30px;
      font-weight: 800;
      color: #ff6a00;
      margin-bottom: 8px;
    }

    .sub {
      color: #777;
      margin-bottom: 25px;
    }

    a {
      display: block;
      text-decoration: none;
      background: #ff6a00;
      color: white;
      padding: 14px;
      border-radius: 12px;
      font-weight: 700;
    }

    .status {
      margin-top: 18px;
      font-size: 13px;
      color: #888;
    }
  </style>
</head>

<body>

  <main class="box">
    <div class="logo">PUREEARNX</div>

    <div class="sub">
      Earn • Refer • Grow
    </div>

    <a href="/index.html">
      Login / Register
    </a>

    <div class="status">
      Platform is online
    </div>
  </main>

</body>
</html>`;
}

async function handleRequest(request, env) {
  if (request.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Allow-Methods": "GET,POST,OPTIONS"
      }
    });
  }

  await ensureAuthTables(env);

  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/" || path === "") {
    return html(homePage());
  }

  if (path === "/api" || path === "/api/") {
    return json({
      success: true,
      service: "PUREEARNX API",
      database: true,
      status: "online"
    });
  }

  if (path === "/api/status") {
    return json({
      success: true,
      service: "PUREEARNX",
      database: true,
      status: "online"
    });
  }

  if (
    path === "/index.html" &&
    request.method === "GET"
  ) {
    return html(homePage());
  }

  if (
    path === "/api/auth/register" &&
    request.method === "POST"
  ) {
    return register(request, env);
  }

  if (
    path === "/api/auth/login" &&
    request.method === "POST"
  ) {
    return login(request, env);
  }

  if (
    path === "/api/auth/me" &&
    request.method === "GET"
  ) {
    return me(request, env);
  }

  if (
    path === "/api/auth/logout" &&
    request.method === "POST"
  ) {
    return logout(request, env);
  }

  return json(
    {
      success: false,
      error: "Route not found"
    },
    404
  );
}

export default {
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch (error) {
      console.error(error);

      return json(
        {
          success: false,
          error: "Internal server error",
          detail: error.message
        },
        500
      );
    }
  }
};
