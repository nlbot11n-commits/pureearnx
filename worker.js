const SESSION_COOKIE = "pureearnx_session";
const SESSION_MAX_AGE = 60 * 60 * 24 * 7;

const ADMIN_SESSION_COOKIE = "pureearnx_admin_session";
const ADMIN_SESSION_MAX_AGE = 60 * 60 * 24 * 7;

const PBKDF2_ITERATIONS = 100000;


/* =========================================================
   JSON HELPERS
========================================================= */

function json(data, status = 200, extraHeaders = {}) {

  return new Response(
    JSON.stringify(data),
    {
      status,
      headers: {
        "Content-Type": "application/json; charset=utf-8",

        "Cache-Control":
          "no-store, no-cache, must-revalidate, proxy-revalidate",

        "Pragma": "no-cache",

        "Expires": "0",

        "Access-Control-Allow-Origin": "*",

        "Access-Control-Allow-Headers":
          "Content-Type, Authorization",

        "Access-Control-Allow-Methods":
          "GET, POST, PUT, PATCH, DELETE, OPTIONS",

        ...extraHeaders
      }
    }
  );
}


/* =========================================================
   HTML HELPER
========================================================= */

function html(content, status = 200) {

  return new Response(
    content,
    {
      status,
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store"
      }
    }
  );
}


/* =========================================================
   BASIC HELPERS
========================================================= */

function nowISO() {
  return new Date().toISOString();
}


function randomId(prefix = "") {

  return (
    prefix +
    crypto.randomUUID().replaceAll("-", "")
  );
}


function clean(value) {

  if (value === undefined || value === null) {
    return "";
  }

  return String(value).trim();
}


/* =========================================================
   COOKIE HELPERS
========================================================= */

function getCookie(request, name) {

  const cookieHeader =
    request.headers.get("Cookie") || "";

  const cookies =
    cookieHeader.split(";");

  for (const cookie of cookies) {

    const [key, ...rest] =
      cookie.trim().split("=");

    if (key === name) {

      return decodeURIComponent(
        rest.join("=")
      );
    }
  }

  return null;
}


function sessionCookie(token) {

  return [
    `${SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax",
    `Max-Age=${SESSION_MAX_AGE}`
  ].join("; ");
}


function clearSessionCookie() {

  return [
    `${SESSION_COOKIE}=`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax",
    "Max-Age=0"
  ].join("; ");
}


function adminSessionCookie(token) {

  return [
    `${ADMIN_SESSION_COOKIE}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax",
    `Max-Age=${ADMIN_SESSION_MAX_AGE}`
  ].join("; ");
}


function clearAdminSessionCookie() {

  return [
    `${ADMIN_SESSION_COOKIE}=`,
    "Path=/",
    "HttpOnly",
    "Secure",
    "SameSite=Lax",
    "Max-Age=0"
  ].join("; ");
}


/* =========================================================
   PASSWORD HASHING
========================================================= */

function bytesToHex(buffer) {

  return Array.from(
    new Uint8Array(buffer)
  )
    .map(
      b =>
        b.toString(16).padStart(2, "0")
    )
    .join("");
}


function hexToBytes(hex) {

  const bytes =
    new Uint8Array(
      hex.length / 2
    );

  for (
    let i = 0;
    i < bytes.length;
    i++
  ) {

    bytes[i] =
      parseInt(
        hex.substr(i * 2, 2),
        16
      );
  }

  return bytes;
}


async function hashPassword(password) {

  const encoder =
    new TextEncoder();

  const salt =
    crypto.getRandomValues(
      new Uint8Array(16)
    );

  const key =
    await crypto.subtle.importKey(
      "raw",
      encoder.encode(password),
      {
        name: "PBKDF2"
      },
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
      key,
      256
    );

  return [
    "pbkdf2",
    "sha256",
    PBKDF2_ITERATIONS,
    bytesToHex(salt),
    bytesToHex(bits)
  ].join("$");
}


async function verifyPassword(
  password,
  storedHash
) {

  try {

    const parts =
      storedHash.split("$");

    if (parts.length !== 5) {
      return false;
    }

    const algorithm = parts[0];
    const hashName = parts[1];

    const iterations =
      Number(parts[2]);

    const saltHex = parts[3];
    const expectedHash = parts[4];

    if (
      algorithm !== "pbkdf2" ||
      hashName !== "sha256"
    ) {
      return false;
    }

    if (
      !Number.isFinite(iterations) ||
      iterations <= 0 ||
      iterations > 100000
    ) {
      return false;
    }

    const encoder =
      new TextEncoder();

    const key =
      await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        {
          name: "PBKDF2"
        },
        false,
        ["deriveBits"]
      );

    const bits =
      await crypto.subtle.deriveBits(
        {
          name: "PBKDF2",
          salt: hexToBytes(saltHex),
          iterations,
          hash: "SHA-256"
        },
        key,
        256
      );

    const actualHash =
      bytesToHex(bits);

    return actualHash === expectedHash;

  } catch {

    return false;
  }
}


/* =========================================================
   CUSTOMER AUTH TABLES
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
    CREATE INDEX IF NOT EXISTS idx_sessions_user_id
    ON sessions(user_id)
  `).run();

  await env.DB.prepare(`
    CREATE INDEX IF NOT EXISTS idx_sessions_expires_at
    ON sessions(expires_at)
  `).run();
}


/* =========================================================
   ADMIN AUTH TABLES
========================================================= */

async function ensureAdminAuthTables(env) {

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS admin_sessions (
      id TEXT PRIMARY KEY,
      admin_id TEXT NOT NULL,
      expires_at TEXT NOT NULL,
      created_at TEXT NOT NULL
    )
  `).run();

  await env.DB.prepare(`
    CREATE INDEX IF NOT EXISTS idx_admin_sessions_admin_id
    ON admin_sessions(admin_id)
  `).run();

  await env.DB.prepare(`
    CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires_at
    ON admin_sessions(expires_at)
  `).run();
}


/* =========================================================
   ADMIN REVIEW TABLE STRUCTURE
========================================================= */

async function ensureAdminReviewTables(env) {

  await ensureAdminAuthTables(env);

  const columns =
    await env.DB.prepare(`
      PRAGMA table_info(task_submissions)
    `).all();

  const results =
    columns.results || [];

  const hasAdminNote =
    results.some(
      column =>
        column.name === "admin_note"
    );

  if (!hasAdminNote) {

    await env.DB.prepare(`
      ALTER TABLE task_submissions
      ADD COLUMN admin_note TEXT
    `).run();
  }
}


/* =========================================================
   REQUEST JSON
========================================================= */

async function readJSON(request) {

  const text =
    await request.text();

  if (!text) {
    return {};
  }

  return JSON.parse(text);
}


/* =========================================================
   BANGLADESH MOBILE VALIDATION
========================================================= */

function isValidBangladeshMobile(
  mobile
) {

  return /^01[3-9]\d{8}$/.test(
    mobile
  );
}


/* =========================================================
   CREATE CUSTOMER SESSION
========================================================= */

async function createSession(
  env,
  userId
) {

  await ensureAuthTables(env);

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
   CURRENT CUSTOMER
========================================================= */

async function getCurrentUser(
  request,
  env
) {

  await ensureAuthTables(env);

  const sessionId =
    getCookie(
      request,
      SESSION_COOKIE
    );

  if (!sessionId) {
    return null;
  }

  const session =
    await env.DB.prepare(`
      SELECT
        s.id,
        s.user_id,
        s.expires_at,

        u.id AS user_id_real,
        u.mobile,
        u.referral_id,
        u.referred_by,
        u.status,
        u.created_at,

        COALESCE(
          w.balance,
          0
        ) AS balance,

        COALESCE(
          w.total_earned,
          0
        ) AS total_earned,

        COALESCE(
          w.total_withdrawn,
          0
        ) AS total_withdrawn

      FROM sessions s

      JOIN users u
        ON u.id = s.user_id

      LEFT JOIN wallets w
        ON w.user_id = u.id

      WHERE s.id = ?

      LIMIT 1
    `)
      .bind(sessionId)
      .first();

  if (!session) {
    return null;
  }

  if (
    new Date(
      session.expires_at
    ).getTime() <= Date.now()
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
    id: session.user_id_real,

    mobile:
      session.mobile,

    referral_id:
      session.referral_id,

    referred_by:
      session.referred_by,

    status:
      session.status,

    created_at:
      session.created_at,

    balance:
      Number(
        session.balance || 0
      ),

    total_earned:
      Number(
        session.total_earned || 0
      ),

    total_withdrawn:
      Number(
        session.total_withdrawn || 0
      )
  };
}


/* =========================================================
   CREATE ADMIN SESSION
========================================================= */

async function createAdminSession(
  env,
  adminId
) {

  await ensureAdminAuthTables(env);

  const sessionId =
    randomId("admin_sess_");

  const expiresAt =
    new Date(
      Date.now() +
      ADMIN_SESSION_MAX_AGE * 1000
    ).toISOString();

  await env.DB.prepare(`
    INSERT INTO admin_sessions (
      id,
      admin_id,
      expires_at,
      created_at
    )
    VALUES (?, ?, ?, ?)
  `)
    .bind(
      sessionId,
      adminId,
      expiresAt,
      nowISO()
    )
    .run();

  return sessionId;
}


/* =========================================================
   CURRENT ADMIN
========================================================= */

async function getCurrentAdmin(
  request,
  env
) {

  await ensureAdminAuthTables(env);

  const sessionId =
    getCookie(
      request,
      ADMIN_SESSION_COOKIE
    );

  if (!sessionId) {
    return null;
  }

  const session =
    await env.DB.prepare(`
      SELECT
        s.id,
        s.admin_id,
        s.expires_at,
        a.id AS admin_id_real,
        a.username,
        a.status,
        a.created_at
      FROM admin_sessions s
      JOIN admin_users a
        ON a.id = s.admin_id
      WHERE s.id = ?
      LIMIT 1
    `)
      .bind(sessionId)
      .first();

  if (!session) {
    return null;
  }

  if (
    new Date(
      session.expires_at
    ).getTime() <= Date.now()
  ) {

    await env.DB.prepare(`
      DELETE FROM admin_sessions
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
    id: session.admin_id_real,
    username: session.username,
    status: session.status,
    created_at: session.created_at
  };
}


/* =========================================================
   ADMIN LOGIN
========================================================= */

async function loginAdmin(
  env,
  body
) {

  const username =
    clean(body.username);

  const password =
    String(body.password || "");

  if (!username) {

    return {
      success: false,
      error:
        "Username is required."
    };
  }

  if (!password) {

    return {
      success: false,
      error:
        "Password is required."
    };
  }

  const admin =
    await env.DB.prepare(`
      SELECT
        id,
        username,
        password_hash,
        status,
        created_at
      FROM admin_users
      WHERE username = ?
      LIMIT 1
    `)
      .bind(username)
      .first();

  if (!admin) {

    return {
      success: false,
      error:
        "Invalid username or password."
    };
  }

  if (admin.status !== "active") {

    return {
      success: false,
      error:
        "This admin account is not active."
    };
  }

  const valid =
    await verifyPassword(
      password,
      admin.password_hash
    );

  if (!valid) {

    return {
      success: false,
      error:
        "Invalid username or password."
    };
  }

  const sessionId =
    await createAdminSession(
      env,
      admin.id
    );

  return {
    success: true,
    sessionId,
    admin: {
      id: admin.id,
      username: admin.username,
      status: admin.status,
      created_at: admin.created_at
    }
  };
}


/* =========================================================
   REGISTER USER
========================================================= */

async function registerUser(
  env,
  body
) {

  const mobile =
    clean(body.mobile);

  const password =
    String(body.password || "");

  const confirmPassword =
    String(
      body.confirm_password ||
      body.confirmPassword ||
      ""
    );

  const referralId =
    clean(
      body.referral_id ||
      body.referralId
    );

  if (!isValidBangladeshMobile(mobile)) {

    return {
      success: false,
      error:
        "Enter a valid Bangladesh mobile number."
    };
  }

  if (password.length < 6) {

    return {
      success: false,
      error:
        "Password must be at least 6 characters."
    };
  }

  if (password !== confirmPassword) {

    return {
      success: false,
      error:
        "Passwords do not match."
    };
  }

  const existing =
    await env.DB.prepare(`
      SELECT id
      FROM users
      WHERE mobile = ?
      LIMIT 1
    `)
      .bind(mobile)
      .first();

  if (existing) {

    return {
      success: false,
      error:
        "This mobile number is already registered."
    };
  }

  let referredBy = null;

  if (referralId) {

    if (referralId === mobile) {

      return {
        success: false,
        error:
          "You cannot use your own referral ID."
      };
    }

    const referrer =
      await env.DB.prepare(`
        SELECT
          id,
          status
        FROM users
        WHERE id = ?
        LIMIT 1
      `)
        .bind(referralId)
        .first();

    if (!referrer) {

      return {
        success: false,
        error:
          "Referral ID was not found."
      };
    }

    if (referrer.status !== "active") {

      return {
        success: false,
        error:
          "This referral account is not active."
      };
    }

    referredBy =
      referrer.id;
  }

  const passwordHash =
    await hashPassword(password);

  const createdAt =
    nowISO();

  const userId =
    mobile;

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
        userId,
        referredBy,
        createdAt,
        createdAt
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
        createdAt
      )
      .run();

    if (referredBy) {

      await env.DB.prepare(`
        INSERT INTO referrals (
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
          randomId("ref_"),
          referredBy,
          userId,
          createdAt
        )
        .run();
    }

    return {
      success: true,
      message:
        "Registration successful.",
      user: {
        id: userId,
        mobile,
        referral_id: userId,
        referred_by: referredBy
      }
    };

  } catch (error) {

    return {
      success: false,
      error:
        error?.message ||
        "Registration failed."
    };
  }
}


/* =========================================================
   LOGIN USER
========================================================= */

async function loginUser(
  env,
  body
) {

  const mobile =
    clean(body.mobile);

  const password =
    String(body.password || "");

  if (!isValidBangladeshMobile(mobile)) {

    return {
      success: false,
      error:
        "Enter a valid Bangladesh mobile number."
    };
  }

  if (!password) {

    return {
      success: false,
      error:
        "Password is required."
    };
  }

  const user =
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

  if (!user) {

    return {
      success: false,
      error:
        "Invalid mobile number or password."
    };
  }

  if (user.status !== "active") {

    return {
      success: false,
      error:
        "Your account is not active."
    };
  }

  const valid =
    await verifyPassword(
      password,
      user.password_hash
    );

  if (!valid) {

    return {
      success: false,
      error:
        "Invalid mobile number or password."
    };
  }

  const sessionId =
    await createSession(
      env,
      user.id
    );

  return {
    success: true,
    sessionId,
    user: {
      id: user.id,
      mobile: user.mobile,
      referral_id: user.referral_id,
      referred_by: user.referred_by,
      status: user.status,
      created_at: user.created_at
    }
  };
}


/* =========================================================
   AUTH ME
========================================================= */

async function authMe(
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
        error:
          "Authentication required."
      },
      401
    );
  }

  return json({
    success: true,
    user
  });
}


/* =========================================================
   VIP MEMBERSHIP HELPERS
========================================================= */

async function getActiveVipMembership(
  env,
  userId
) {

  const membership =
    await env.DB.prepare(`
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
    new Date(
      membership.expires_at
    ).getTime() <= Date.now()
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

  const result =
    await env.DB.prepare(`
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
    `)
      .all();

  return result.results || [];
}


async function activateFreeVipForTesting(
  env,
  userId,
  planId
) {

  const plan =
    await env.DB.prepare(`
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
      error:
        "VIP plan not found."
    };
  }

  if (Number(plan.price) !== 0) {

    return {
      success: false,
      error:
        "This testing endpoint can only activate a free VIP plan."
    };
  }

  const existing =
    await getActiveVipMembership(
      env,
      userId
    );

  if (existing) {

    return {
      success: false,
      error:
        "You already have an active VIP membership.",
      membership: existing
    };
  }

  const membershipId =
    randomId("vip_");

  const startedAt =
    nowISO();

  const expiresAt =
    new Date(
      Date.now() +
      Number(plan.validity_days) *
      24 *
      60 *
      60 *
      1000
    ).toISOString();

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
      "active",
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
   TASK HELPERS
========================================================= */

async function getTodayTaskCount(
  env,
  userId
) {

  const result =
    await env.DB.prepare(`
      SELECT COUNT(*) AS count
      FROM task_submissions
      WHERE user_id = ?
        AND datetime(created_at) >= datetime(
          'now',
          '+6 hours',
          'start of day',
          '-6 hours'
        )
        AND datetime(created_at) < datetime(
          'now',
          '+6 hours',
          'start of day',
          '+1 day',
          '-6 hours'
        )
    `)
      .bind(userId)
      .first();

  return Number(
    result?.count || 0
  );
}


async function getTaskById(
  env,
  taskId
) {

  return await env.DB.prepare(`
    SELECT
      id,
      title,
      description,
      task_type,
      target_url,
      reward,
      daily_limit,
      proof_required,
      active,
      start_at,
      end_at,
      created_at,
      updated_at
    FROM tasks
    WHERE id = ?
    LIMIT 1
  `)
    .bind(taskId)
    .first();
}


function isTaskCurrentlyActive(task) {

  if (!task) {
    return false;
  }

  if (Number(task.active) !== 1) {
    return false;
  }

  const now =
    Date.now();

  if (
    task.start_at &&
    new Date(
      task.start_at
    ).getTime() > now
  ) {
    return false;
  }

  if (
    task.end_at &&
    new Date(
      task.end_at
    ).getTime() < now
  ) {
    return false;
  }

  return true;
}


async function getTaskSubmissionToday(
  env,
  userId,
  taskId
) {

  return await env.DB.prepare(`
    SELECT
      id,
      task_id,
      user_id,
      proof,
      status,
      reward,
      reviewed_by,
      reviewed_at,
      admin_note,
      created_at
    FROM task_submissions
    WHERE user_id = ?
      AND task_id = ?
      AND datetime(created_at) >= datetime(
        'now',
        '+6 hours',
        'start of day',
        '-6 hours'
      )
      AND datetime(created_at) < datetime(
        'now',
        '+6 hours',
        'start of day',
        '+1 day',
        '-6 hours'
      )
      AND status IN ('pending', 'approved')
    ORDER BY created_at DESC
    LIMIT 1
  `)
    .bind(
      userId,
      taskId
    )
    .first();
}


async function getAvailableTasks(
  env
) {

  const currentTime =
    nowISO();

  const result =
    await env.DB.prepare(`
      SELECT
        id,
        title,
        description,
        task_type,
        target_url,
        reward,
        daily_limit,
        proof_required,
        active,
        start_at,
        end_at,
        created_at
      FROM tasks
      WHERE active = 1
        AND (
          start_at IS NULL
          OR start_at = ''
          OR start_at <= ?
        )
        AND (
          end_at IS NULL
          OR end_at = ''
          OR end_at >= ?
        )
      ORDER BY created_at ASC
    `)
      .bind(
        currentTime,
        currentTime
      )
      .all();

  return result.results || [];
}


/* =========================================================
   TASKS API
   IMPORTANT:
   ONLY ONE NEXT TASK IS RETURNED.
========================================================= */

async function listTasks(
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
        error:
          "Authentication required."
      },
      401
    );
  }

  const membership =
    await getActiveVipMembership(
      env,
      user.id
    );

  if (!membership) {

    return json({
      success: true,

      tasks: [],

      membership: null,

      daily: {
        completed: 0,
        limit: 0,
        remaining: 0
      },

      message:
        "An active VIP membership is required to complete tasks."
    });
  }

  const todayCount =
    await getTodayTaskCount(
      env,
      user.id
    );

  const dailyLimit =
    Number(
      membership.task_limit || 0
    );

  const remaining =
    Math.max(
      0,
      dailyLimit - todayCount
    );


  /* =======================================================
     DAILY LIMIT REACHED
  ======================================================= */

  if (remaining <= 0) {

    return json({

      success: true,

      membership: {
        id:
          membership.id,

        plan_name:
          membership.plan_name,

        task_limit:
          dailyLimit,

        task_reward:
          Number(
            membership.task_reward || 0
          ),

        expires_at:
          membership.expires_at
      },

      daily: {

        completed:
          todayCount,

        limit:
          dailyLimit,

        remaining:
          0
      },

      tasks: [],

      message:
        "Next tasks are available tomorrow."
    });
  }


  /* =======================================================
     FIND NEXT AVAILABLE TASK
  ======================================================= */

  const tasks =
    await getAvailableTasks(
      env
    );

  let nextTask = null;


  for (const task of tasks) {

    /* -----------------------------------------------------
       TASK ALREADY COMPLETED TODAY
    ----------------------------------------------------- */

    const submission =
      await getTaskSubmissionToday(
        env,
        user.id,
        task.id
      );

    if (submission) {
      continue;
    }


    /* -----------------------------------------------------
       PER TASK DAILY LIMIT
    ----------------------------------------------------- */

    if (
      Number(task.daily_limit || 0) > 0
    ) {

      const taskDailyCount =
        await env.DB.prepare(`
          SELECT COUNT(*) AS count
          FROM task_submissions
          WHERE user_id = ?
            AND task_id = ?
            AND datetime(created_at) >= datetime(
              'now',
              '+6 hours',
              'start of day',
              '-6 hours'
            )
            AND datetime(created_at) < datetime(
              'now',
              '+6 hours',
              'start of day',
              '+1 day',
              '-6 hours'
            )
        `)
          .bind(
            user.id,
            task.id
          )
          .first();

      const taskCount =
        Number(
          taskDailyCount?.count || 0
        );

      if (
        taskCount >=
        Number(task.daily_limit)
      ) {

        continue;
      }
    }


    /* -----------------------------------------------------
       THIS IS THE NEXT TASK
    ----------------------------------------------------- */

    nextTask = {

      id:
        task.id,

      title:
        task.title,

      description:
        task.description,

      task_type:
        task.task_type,

      target_url:
        task.target_url,

      reward:
        Number(
          membership.task_reward || 0
        ),

      task_reward:
        Number(
          membership.task_reward || 0
        ),

      task_base_reward:
        Number(
          task.reward || 0
        ),

      daily_limit:
        Number(
          task.daily_limit || 0
        ),

      proof_required:
        Number(
          task.proof_required || 0
        ),

      already_submitted_today:
        false,

      submission:
        null
    };

    break;
  }


  /* =======================================================
     NO MORE AVAILABLE TASKS
  ======================================================= */

  if (!nextTask) {

    return json({

      success: true,

      membership: {
        id:
          membership.id,

        plan_name:
          membership.plan_name,

        task_limit:
          dailyLimit,

        task_reward:
          Number(
            membership.task_reward || 0
          ),

        expires_at:
          membership.expires_at
      },

      daily: {

        completed:
          todayCount,

        limit:
          dailyLimit,

        remaining:
          remaining
      },

      tasks: [],

      message:
        "Next tasks are available tomorrow."
    });
  }


  /* =======================================================
     RETURN ONLY NEXT TASK
  ======================================================= */

  return json({

    success: true,

    membership: {

      id:
        membership.id,

      plan_name:
        membership.plan_name,

      task_limit:
        dailyLimit,

      task_reward:
        Number(
          membership.task_reward || 0
        ),

      expires_at:
        membership.expires_at
    },

    daily: {

      completed:
        todayCount,

        limit:
        dailyLimit,

        remaining
    },

    tasks: [
      nextTask
    ]
  });
}


/* =========================================================
   SINGLE TASK API
   PREVENT OPENING COMPLETED TASKS
========================================================= */

async function singleTask(
  request,
  env,
  taskId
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
        error:
          "Authentication required."
      },
      401
    );
  }


  /* =======================================================
     ACTIVE VIP
  ======================================================= */

  const membership =
    await getActiveVipMembership(
      env,
      user.id
    );

  if (!membership) {

    return json(
      {
        success: false,
        error:
          "An active VIP membership is required."
      },
      403
    );
  }


  /* =======================================================
     DAILY LIMIT
  ======================================================= */

  const todayCount =
    await getTodayTaskCount(
      env,
      user.id
    );

  const dailyLimit =
    Number(
      membership.task_limit || 0
    );

  const remaining =
    Math.max(
      0,
      dailyLimit - todayCount
    );

  if (remaining <= 0) {

    return json(
      {
        success: false,

        error:
          "No more tasks are available today.",

        message:
          "Next tasks are available tomorrow.",

        daily: {

          completed:
            todayCount,

          limit:
            dailyLimit,

          remaining:
            0
        }
      },
      400
    );
  }


  /* =======================================================
     TASK
  ======================================================= */

  const task =
    await getTaskById(
      env,
      taskId
    );

  if (!task) {

    return json(
      {
        success: false,
        error:
          "Task not found."
      },
      404
    );
  }


  /* =======================================================
     TASK ACTIVE CHECK
  ======================================================= */

  if (!isTaskCurrentlyActive(task)) {

    return json(
      {
        success: false,
        error:
          "This task is not currently available."
      },
      400
    );
  }


  /* =======================================================
     ALREADY COMPLETED TODAY
  ======================================================= */

  const submission =
    await getTaskSubmissionToday(
      env,
      user.id,
      task.id
    );

  if (submission) {

    return json(
      {
        success: false,

        error:
          "You have already completed this task today.",

        message:
          "Please open the next available task.",

        submission,

        daily: {

          completed:
            todayCount,

          limit:
            dailyLimit,

          remaining
        }
      },
      400
    );
  }


  /* =======================================================
     PER TASK DAILY LIMIT
  ======================================================= */

  if (
    Number(task.daily_limit || 0) > 0
  ) {

    const taskDailyCount =
      await env.DB.prepare(`
        SELECT COUNT(*) AS count
        FROM task_submissions
        WHERE user_id = ?
          AND task_id = ?
          AND datetime(created_at) >= datetime(
            'now',
            '+6 hours',
            'start of day',
            '-6 hours'
          )
          AND datetime(created_at) < datetime(
            'now',
            '+6 hours',
            'start of day',
            '+1 day',
            '-6 hours'
          )
      `)
        .bind(
          user.id,
          task.id
        )
        .first();

    const taskCount =
      Number(
        taskDailyCount?.count || 0
      );

    if (
      taskCount >=
      Number(task.daily_limit)
    ) {

      return json(
        {
          success: false,

          error:
            "You have reached the daily limit for this task.",

          message:
            "Please open the next available task.",

          task_daily_limit:
            Number(
              task.daily_limit
            ),

          completed:
            taskCount
        },
        400
      );
    }
  }


  /* =======================================================
     RETURN TASK
  ======================================================= */

  return json({

    success: true,

    task: {

      id:
        task.id,

      title:
        task.title,

      description:
        task.description,

      task_type:
        task.task_type,

      target_url:
        task.target_url,

      reward:
        Number(
          membership.task_reward || 0
        ),

      task_base_reward:
        Number(
          task.reward || 0
        ),

      daily_limit:
        Number(
          task.daily_limit || 0
        ),

      proof_required:
        Number(
          task.proof_required || 0
        ),

      start_at:
        task.start_at,

      end_at:
        task.end_at
    },

    membership: {

      plan_name:
        membership.plan_name,

      task_limit:
        dailyLimit,

      task_reward:
        Number(
          membership.task_reward || 0
        ),

      expires_at:
        membership.expires_at
    },

    daily: {

      completed:
        todayCount,

      limit:
        dailyLimit,

      remaining
    },

    submission:
      null
  });
}


/* =========================================================
   SUBMIT TASK — AUTO APPROVE
========================================================= */

async function submitTask(
  request,
  env,
  taskId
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
        error:
          "Authentication required."
      },
      401
    );
  }


  /* =======================================================
     ACTIVE VIP
  ======================================================= */

  const membership =
    await getActiveVipMembership(
      env,
      user.id
    );

  if (!membership) {

    return json(
      {
        success: false,
        error:
          "An active VIP membership is required to complete tasks."
      },
      403
    );
  }


  /* =======================================================
     TASK
  ======================================================= */

  const task =
    await getTaskById(
      env,
      taskId
    );

  if (!task) {

    return json(
      {
        success: false,
        error:
          "Task not found."
      },
      404
    );
  }

  if (!isTaskCurrentlyActive(task)) {

    return json(
      {
        success: false,
        error:
          "This task is not currently available."
      },
      400
    );
  }


  /* =======================================================
     DAILY USER TASK LIMIT
  ======================================================= */

  const todayCount =
    await getTodayTaskCount(
      env,
      user.id
    );

  const dailyLimit =
    Number(
      membership.task_limit
    );

  if (
    todayCount >=
    dailyLimit
  ) {

    return json(
      {
        success: false,

        error:
          "You have reached your daily task limit.",

        message:
          "Next tasks are available tomorrow.",

        daily_limit:
          dailyLimit,

        completed:
          todayCount,

        remaining:
          0
      },
      400
    );
  }


  /* =======================================================
     PER-TASK DAILY LIMIT
  ======================================================= */

  if (
    Number(task.daily_limit || 0) > 0
  ) {

    const taskDailyCount =
      await env.DB.prepare(`
        SELECT COUNT(*) AS count
        FROM task_submissions
        WHERE user_id = ?
          AND task_id = ?
          AND datetime(created_at) >= datetime(
            'now',
            '+6 hours',
            'start of day',
            '-6 hours'
          )
          AND datetime(created_at) < datetime(
            'now',
            '+6 hours',
            'start of day',
            '+1 day',
            '-6 hours'
          )
      `)
        .bind(
          user.id,
          task.id
        )
        .first();

    const taskCount =
      Number(
        taskDailyCount?.count || 0
      );

    if (
      taskCount >=
      Number(
        task.daily_limit
      )
    ) {

      return json(
        {
          success: false,

          error:
            "You have reached the daily limit for this task.",

          task_daily_limit:
            Number(
              task.daily_limit
            ),

          completed:
            taskCount
        },
        400
      );
    }
  }


  /* =======================================================
     DUPLICATE TASK CHECK
  ======================================================= */

  const existingSubmission =
    await getTaskSubmissionToday(
      env,
      user.id,
      task.id
    );

  if (existingSubmission) {

    return json(
      {
        success: false,

        error:
          "You have already submitted this task today.",

        message:
          "Please open the next available task.",

        submission:
          existingSubmission
      },
      400
    );
  }


  /* =======================================================
     READ SUBMISSION
  ======================================================= */

  let body = {};

  try {

    body =
      await readJSON(
        request
      );

  } catch {

    return json(
      {
        success: false,
        error:
          "Invalid JSON request."
      },
      400
    );
  }


  const proof =
    clean(
      body.proof ||
      body.proof_text
    );


  /* =======================================================
     PROOF VALIDATION
  ======================================================= */

  if (
    Number(task.proof_required) === 1 &&
    !proof
  ) {

    return json(
      {
        success: false,
        error:
          "Proof is required for this task."
      },
      400
    );
  }

  if (proof.length > 5000) {

    return json(
      {
        success: false,
        error:
          "Proof is too long."
      },
      400
    );
  }


  /* =======================================================
     REWARD
  ======================================================= */

  const reward =
    Number(
      membership.task_reward
    );

  if (
    !Number.isFinite(reward) ||
    reward < 0
  ) {

    return json(
      {
        success: false,
        error:
          "Invalid membership reward configuration."
      },
      500
    );
  }


  /* =======================================================
     IDS / TIME
  ======================================================= */

  const submissionId =
    randomId("sub_");

  const createdAt =
    nowISO();

  const transactionId =
    `task_reward_${submissionId}`;


  /* =======================================================
     AUTO APPROVAL + WALLET CREDIT
  ======================================================= */

  try {

    await env.DB.batch([

      env.DB.prepare(`
        INSERT OR IGNORE INTO wallets (
          user_id,
          balance,
          total_earned,
          total_withdrawn,
          updated_at
        )
        VALUES (?, 0, 0, 0, ?)
      `)
        .bind(
          user.id,
          createdAt
        ),

      env.DB.prepare(`
        INSERT INTO task_submissions (
          id,
          task_id,
          user_id,
          proof,
          status,
          reward,
          reviewed_by,
          reviewed_at,
          admin_note,
          created_at
        )
        VALUES (
          ?,
          ?,
          ?,
          ?,
          'approved',
          ?,
          NULL,
          ?,
          'Automatically approved',
          ?
        )
      `)
        .bind(
          submissionId,
          task.id,
          user.id,
          proof,
          reward,
          createdAt,
          createdAt
        ),

      env.DB.prepare(`
        UPDATE wallets
        SET
          balance = balance + ?,
          total_earned = total_earned + ?,
          updated_at = ?
        WHERE user_id = ?
      `)
        .bind(
          reward,
          reward,
          createdAt,
          user.id
        ),

      env.DB.prepare(`
        INSERT INTO wallet_transactions (
          id,
          user_id,
          type,
          amount,
          balance_before,
          balance_after,
          reference_type,
          reference_id,
          description,
          created_at
        )
        SELECT
          ?,
          user_id,
          'task_reward',
          ?,
          balance - ?,
          balance,
          'task_submission',
          ?,
          'Task reward auto approved',
          ?
        FROM wallets
        WHERE user_id = ?
      `)
        .bind(
          transactionId,
          reward,
          reward,
          submissionId,
          createdAt,
          user.id
        )

    ]);

  } catch (error) {

    return json(
      {
        success: false,

        error:
          error?.message ||
          "Could not complete task."
      },
      500
    );
  }


  /* =======================================================
     GET UPDATED WALLET
  ======================================================= */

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
      .bind(
        user.id
      )
      .first();


  /* =======================================================
     UPDATED DAILY COUNT
  ======================================================= */

  const newTodayCount =
    todayCount + 1;

  const remaining =
    Math.max(
      0,
      dailyLimit -
      newTodayCount
    );


  /* =======================================================
     SUCCESS
  ======================================================= */

  return json({

    success: true,

    message:
      remaining > 0
        ? "Task completed successfully. Reward has been credited to your wallet. Your next task is now available."
        : "Task completed successfully. Reward has been credited to your wallet. Next tasks are available tomorrow.",

    submission: {

      id:
        submissionId,

      task_id:
        task.id,

      status:
        "approved",

      reward,

      created_at:
        createdAt
    },

    reward,

    wallet: {

      balance:
        Number(
          wallet?.balance || 0
        ),

      total_earned:
        Number(
          wallet?.total_earned || 0
        ),

      total_withdrawn:
        Number(
          wallet?.total_withdrawn || 0
        )
    },

    daily: {

      completed:
        newTodayCount,

      limit:
        dailyLimit,

      remaining
    }
  });
}


/* =========================================================
   ADMIN TASK SUBMISSIONS
========================================================= */

async function listAdminTaskSubmissions(
  request,
  env
) {

  const admin =
    await getCurrentAdmin(
      request,
      env
    );

  if (!admin) {

    return json(
      {
        success: false,
        error:
          "Admin authentication required."
      },
      401
    );
  }

  await ensureAdminReviewTables(
    env
  );

  const url =
    new URL(request.url);

  const status =
    clean(
      url.searchParams.get("status") ||
      "pending"
    );

  const allowedStatuses =
    new Set([
      "pending",
      "approved",
      "rejected",
      "all"
    ]);

  if (!allowedStatuses.has(status)) {

    return json(
      {
        success: false,
        error:
          "Invalid submission status."
      },
      400
    );
  }

  let result;

  if (status === "all") {

    result =
      await env.DB.prepare(`
        SELECT
          ts.id,
          ts.task_id,
          ts.user_id,
          ts.proof,
          ts.status,
          ts.reward,
          ts.reviewed_by,
          ts.reviewed_at,
          ts.admin_note,
          ts.created_at,
          t.title AS task_title,
          t.task_type,
          t.target_url,
          u.mobile AS user_mobile
        FROM task_submissions ts
        LEFT JOIN tasks t
          ON t.id = ts.task_id
        LEFT JOIN users u
          ON u.id = ts.user_id
        ORDER BY
          CASE
            WHEN ts.status = 'pending' THEN 0
            ELSE 1
          END,
          ts.created_at DESC
        LIMIT 200
      `)
        .all();

  } else {

    result =
      await env.DB.prepare(`
        SELECT
          ts.id,
          ts.task_id,
          ts.user_id,
          ts.proof,
          ts.status,
          ts.reward,
          ts.reviewed_by,
          ts.reviewed_at,
          ts.admin_note,
          ts.created_at,
          t.title AS task_title,
          t.task_type,
          t.target_url,
          u.mobile AS user_mobile
        FROM task_submissions ts
        LEFT JOIN tasks t
          ON t.id = ts.task_id
        LEFT JOIN users u
          ON u.id = ts.user_id
        WHERE ts.status = ?
        ORDER BY ts.created_at ASC
        LIMIT 200
      `)
        .bind(status)
        .all();
  }

  return json({
    success: true,
    submissions:
      result.results || []
  });
}


/* =========================================================
   ADMIN APPROVE TASK
========================================================= */

async function approveTaskSubmission(
  request,
  env,
  submissionId
) {

  const admin =
    await getCurrentAdmin(
      request,
      env
    );

  if (!admin) {

    return json(
      {
        success: false,
        error:
          "Admin authentication required."
      },
      401
    );
  }

  await ensureAdminReviewTables(
    env
  );

  let body = {};

  try {

    body =
      await readJSON(
        request
      );

  } catch {

    return json(
      {
        success: false,
        error:
          "Invalid JSON request."
      },
      400
    );
  }

  const adminNote =
    clean(
      body.note ||
      body.admin_note
    );

  if (adminNote.length > 1000) {

    return json(
      {
        success: false,
        error:
          "Admin note is too long."
      },
      400
    );
  }

  const submission =
    await env.DB.prepare(`
      SELECT
        id,
        task_id,
        user_id,
        reward,
        status
      FROM task_submissions
      WHERE id = ?
      LIMIT 1
    `)
      .bind(submissionId)
      .first();

  if (!submission) {

    return json(
      {
        success: false,
        error:
          "Submission not found."
      },
      404
    );
  }

  if (submission.status !== "pending") {

    return json(
      {
        success: false,
        error:
          "This submission has already been reviewed.",
        status:
          submission.status
      },
      400
    );
  }

  const reward =
    Number(
      submission.reward || 0
    );

  if (
    !Number.isFinite(reward) ||
    reward < 0
  ) {

    return json(
      {
        success: false,
        error:
          "Invalid submission reward."
      },
      500
    );
  }

  const reviewedAt =
    nowISO();

  const transactionId =
    `task_reward_${submission.id}`;

  try {

    await env.DB.batch([

      env.DB.prepare(`
        INSERT OR IGNORE INTO wallets (
          user_id,
          balance,
          total_earned,
          total_withdrawn,
          updated_at
        )
        VALUES (?, 0, 0, 0, ?)
      `)
        .bind(
          submission.user_id,
          reviewedAt
        ),

      env.DB.prepare(`
        UPDATE wallets
        SET
          balance = balance + ?,
          total_earned = total_earned + ?,
          updated_at = ?
        WHERE user_id = ?
          AND EXISTS (
            SELECT 1
            FROM task_submissions
            WHERE id = ?
              AND status = 'pending'
          )
      `)
        .bind(
          reward,
          reward,
          reviewedAt,
          submission.user_id,
          submission.id
        ),

      env.DB.prepare(`
        INSERT INTO wallet_transactions (
          id,
          user_id,
          type,
          amount,
          balance_before,
          balance_after,
          reference_type,
          reference_id,
          description,
          created_at
        )
        SELECT
          ?,
          user_id,
          'task_reward',
          ?,
          balance - ?,
          balance,
          'task_submission',
          ?,
          'Task reward approved',
          ?
        FROM wallets
        WHERE user_id = ?
          AND EXISTS (
            SELECT 1
            FROM task_submissions
            WHERE id = ?
              AND status = 'pending'
          )
      `)
        .bind(
          transactionId,
          reward,
          reward,
          submission.id,
          reviewedAt,
          submission.user_id,
          submission.id
        ),

      env.DB.prepare(`
        UPDATE task_submissions
        SET
          status = 'approved',
          reviewed_by = ?,
          reviewed_at = ?,
          admin_note = ?
        WHERE id = ?
          AND status = 'pending'
      `)
        .bind(
          admin.id,
          reviewedAt,
          adminNote || null,
          submission.id
        ),

      env.DB.prepare(`
        INSERT INTO admin_logs (
          id,
          admin_id,
          action,
          target_type,
          target_id,
          details,
          created_at
        )
        VALUES (
          ?,
          ?,
          'approve_task_submission',
          'task_submission',
          ?,
          ?,
          ?
        )
      `)
        .bind(
          randomId("log_"),
          admin.id,
          submission.id,
          adminNote
            ? `Approved task reward: ${reward} BDT. Note: ${adminNote}`
            : `Approved task reward: ${reward} BDT`,
          reviewedAt
        )
    ]);

  } catch (error) {

    return json(
      {
        success: false,
        error:
          error?.message ||
          "Could not approve submission."
      },
      500
    );
  }

  return json({
    success: true,
    message:
      "Task submission approved and reward credited.",
    submission_id:
      submission.id,
    reward
  });
}


/* =========================================================
   ADMIN REJECT TASK
========================================================= */

async function rejectTaskSubmission(
  request,
  env,
  submissionId
) {

  const admin =
    await getCurrentAdmin(
      request,
      env
    );

  if (!admin) {

    return json(
      {
        success: false,
        error:
          "Admin authentication required."
      },
      401
    );
  }

  await ensureAdminReviewTables(
    env
  );

  let body = {};

  try {

    body =
      await readJSON(
        request
      );

  } catch {

    return json(
      {
        success: false,
        error:
          "Invalid JSON request."
      },
      400
    );
  }

  const note =
    clean(
      body.note ||
      body.reason ||
      body.admin_note
    );

  if (note.length > 1000) {

    return json(
      {
        success: false,
        error:
          "Rejection reason is too long."
      },
      400
    );
  }

  const submission =
    await env.DB.prepare(`
      SELECT
        id,
        user_id,
        task_id,
        reward,
        status
      FROM task_submissions
      WHERE id = ?
      LIMIT 1
    `)
      .bind(submissionId)
      .first();

  if (!submission) {

    return json(
      {
        success: false,
        error:
          "Submission not found."
      },
      404
    );
  }

  if (submission.status !== "pending") {

    return json(
      {
        success: false,
        error:
          "This submission has already been reviewed.",
        status:
          submission.status
      },
      400
    );
  }

  const reviewedAt =
    nowISO();

  try {

    await env.DB.batch([

      env.DB.prepare(`
        UPDATE task_submissions
        SET
          status = 'rejected',
          reviewed_by = ?,
          reviewed_at = ?,
          admin_note = ?
        WHERE id = ?
          AND status = 'pending'
      `)
        .bind(
          admin.id,
          reviewedAt,
          note || null,
          submission.id
        ),

      env.DB.prepare(`
        INSERT INTO admin_logs (
          id,
          admin_id,
          action,
          target_type,
          target_id,
          details,
          created_at
        )
        VALUES (
          ?,
          ?,
          'reject_task_submission',
          'task_submission',
          ?,
          ?,
          ?
        )
      `)
        .bind(
          randomId("log_"),
          admin.id,
          submission.id,
          note ||
            "Submission rejected.",
          reviewedAt
        )
    ]);

  } catch (error) {

    return json(
      {
        success: false,
        error:
          error?.message ||
          "Could not reject submission."
      },
      500
    );
  }

  return json({
    success: true,
    message:
      "Task submission rejected.",
    submission_id:
      submission.id,
    reason:
      note || null
  });
}


/* =========================================================
   ADMIN USERS
========================================================= */

async function listAdminUsers(
  request,
  env
) {

  const admin =
    await getCurrentAdmin(
      request,
      env
    );

  if (!admin) {

    return json(
      {
        success: false,
        error:
          "Admin authentication required."
      },
      401
    );
  }

  const url =
    new URL(request.url);

  const search =
    clean(
      url.searchParams.get("search")
    );

  const status =
    clean(
      url.searchParams.get("status") ||
      "all"
    );

  const page =
    Math.max(
      1,
      Number(
        url.searchParams.get("page") || 1
      )
    );

  const limit =
    Math.min(
      100,
      Math.max(
        1,
        Number(
          url.searchParams.get("limit") || 50
        )
      )
    );

  const offset =
    (page - 1) * limit;

  const allowedStatuses =
    new Set([
      "all",
      "active",
      "inactive",
      "banned",
      "suspended"
    ]);

  if (!allowedStatuses.has(status)) {

    return json(
      {
        success: false,
        error:
          "Invalid user status filter."
      },
      400
    );
  }

  let where = "WHERE 1 = 1";
  const binds = [];

  if (search) {

    where += `
      AND (
        u.id LIKE ?
        OR u.mobile LIKE ?
        OR u.referral_id LIKE ?
        OR u.referred_by LIKE ?
      )
    `;

    const searchValue =
      `%${search}%`;

    binds.push(
      searchValue,
      searchValue,
      searchValue,
      searchValue
    );
  }

  if (status !== "all") {

    where += `
      AND u.status = ?
    `;

    binds.push(status);
  }

  const countQuery =
    await env.DB.prepare(`
      SELECT COUNT(*) AS total
      FROM users u
      ${where}
    `)
      .bind(...binds)
      .first();

  const total =
    Number(
      countQuery?.total || 0
    );

  const rows =
    await env.DB.prepare(`
      SELECT
        u.id,
        u.mobile,
        u.referral_id,
        u.referred_by,
        u.status,
        u.created_at,
        u.updated_at,

        COALESCE(
          w.balance,
          0
        ) AS balance,

        COALESCE(
          w.total_earned,
          0
        ) AS total_earned,

        COALESCE(
          w.total_withdrawn,
          0
        ) AS total_withdrawn,

        (
          SELECT COUNT(*)
          FROM referrals r
          WHERE r.referrer_id = u.id
        ) AS referral_count,

        (
          SELECT um.plan_name
          FROM user_memberships um
          WHERE um.user_id = u.id
            AND um.status = 'active'
            AND (
              um.expires_at IS NULL
              OR datetime(um.expires_at) > datetime('now')
            )
          ORDER BY datetime(um.expires_at) DESC
          LIMIT 1
        ) AS active_vip,

        (
          SELECT um.expires_at
          FROM user_memberships um
          WHERE um.user_id = u.id
            AND um.status = 'active'
            AND (
              um.expires_at IS NULL
              OR datetime(um.expires_at) > datetime('now')
            )
          ORDER BY datetime(um.expires_at) DESC
          LIMIT 1
        ) AS vip_expires_at

      FROM users u

      LEFT JOIN wallets w
        ON w.user_id = u.id

      ${where}

      ORDER BY datetime(u.created_at) DESC

      LIMIT ? OFFSET ?
    `)
      .bind(
        ...binds,
        limit,
        offset
      )
      .all();

  const users =
    (rows.results || []).map(
      user => ({
        id:
          user.id,

        mobile:
          user.mobile,

        referral_id:
          user.referral_id,

        referred_by:
          user.referred_by,

        status:
          user.status,

        created_at:
          user.created_at,

        updated_at:
          user.updated_at,

        balance:
          Number(
            user.balance || 0
          ),

        total_earned:
          Number(
            user.total_earned || 0
          ),

        total_withdrawn:
          Number(
            user.total_withdrawn || 0
          ),

        referral_count:
          Number(
            user.referral_count || 0
          ),

        active_vip:
          user.active_vip || null,

        vip_expires_at:
          user.vip_expires_at || null
      })
    );

  try {

    await env.DB.prepare(`
      INSERT INTO admin_logs (
        id,
        admin_id,
        action,
        target_type,
        target_id,
        details,
        created_at
      )
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `)
      .bind(
        randomId("log_"),
        admin.id,
        "view_users",
        "users",
        null,
        search
          ? `Viewed users. Search: ${search}. Status: ${status}. Page: ${page}.`
          : `Viewed users. Status: ${status}. Page: ${page}.`,
        nowISO()
      )
      .run();

  } catch {
    // User listing must still work if logging fails.
  }

  return json({
    success: true,

    users,

    pagination: {
      page,
      limit,
      total,
      total_pages:
        Math.max(
          1,
          Math.ceil(
            total / limit
          )
        )
    },

    filters: {
      search,
      status
    }
  });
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
   OLD HOME PAGE
========================================================= */

function homePage() {

  return html(`
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>PUREEARNX</title>
</head>
<body style="font-family:Arial;padding:30px;text-align:center">
<h1>PUREEARNX</h1>
<p>The new frontend is loading.</p>
<a href="/index.html">Open PUREEARNX</a>
</body>
</html>
`);
}


/* =========================================================
   OLD DASHBOARD PAGE
========================================================= */

async function dashboardPage(
  request,
  env
) {

  const user =
    await getCurrentUser(
      request,
      env
    );

  if (!user) {

    return new Response(
      "",
      {
        status: 302,
        headers: {
          Location: "/"
        }
      }
    );
  }

  return new Response(
    "",
    {
      status: 302,
      headers: {
        Location: "/dashboard.html"
      }
    }
  );
}


/* =========================================================
   OLD TASKS PAGE
========================================================= */

async function tasksPage(
  request,
  env
) {

  const user =
    await getCurrentUser(
      request,
      env
    );

  if (!user) {

    return new Response(
      "",
      {
        status: 302,
        headers: {
          Location: "/"
        }
      }
    );
  }

  return new Response(
    "",
    {
      status: 302,
      headers: {
        Location: "/tasks.html"
      }
    }
  );
}


/* =========================================================
   STATIC ASSET HELPER
========================================================= */

async function serveAsset(
  request,
  env
) {

  if (!env.ASSETS) {
    return null;
  }

  try {

    const response =
      await env.ASSETS.fetch(
        request
      );

    if (!response || !response.ok) {
      return null;
    }

    return response;

  } catch {

    return null;
  }
}


/* =========================================================
   PRIVATE CUSTOMER FRONTEND PAGES
========================================================= */

const PRIVATE_FRONTEND_PAGES = new Set([
  "/dashboard.html",
  "/profile.html",
  "/wallet.html",
  "/tasks.html",
  "/task.html",
  "/referrals.html",
  "/withdrawals.html",
  "/support.html",
  "/business-chat.html"
]);


/* =========================================================
   PRIVATE ADMIN FRONTEND PAGES
========================================================= */

const PRIVATE_ADMIN_FRONTEND_PAGES = new Set([
  "/admin-dashboard.html",
  "/admin/users.html"
]);


/* =========================================================
   CUSTOMER FRONTEND AUTH
========================================================= */

async function servePrivateFrontendPage(
  request,
  env
) {

  const user =
    await getCurrentUser(
      request,
      env
    );

  if (!user) {

    return new Response(
      "",
      {
        status: 302,
        headers: {
          Location: "/"
        }
      }
    );
  }

  return await serveAsset(
    request,
    env
  );
}


/* =========================================================
   ADMIN FRONTEND AUTH
========================================================= */

async function servePrivateAdminFrontendPage(
  request,
  env
) {

  const admin =
    await getCurrentAdmin(
      request,
      env
    );

  if (!admin) {

    return new Response(
      "",
      {
        status: 302,
        headers: {
          Location: "/admin.html"
        }
      }
    );
  }

  return await serveAsset(
    request,
    env
  );
}


/* =========================================================
   OLD ADMIN FALLBACK
   Kept only as emergency fallback.
========================================================= */

function adminDashboardFallback() {

  return html(`
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport"
content="width=device-width,initial-scale=1">

<title>PUREEARNX Admin Dashboard</title>

<style>
body{
  margin:0;
  padding:20px;
  font-family:Arial,sans-serif;
  background:#f5f7fa;
  color:#222;
}

.card{
  max-width:900px;
  margin:auto;
  background:#fff;
  padding:20px;
  border-radius:14px;
  box-shadow:0 4px 20px rgba(0,0,0,.08);
}

h1{
  margin-top:0;
}

button{
  border:0;
  padding:10px 14px;
  border-radius:8px;
  cursor:pointer;
  margin:4px;
}

.approve{
  background:#198754;
  color:#fff;
}

.reject{
  background:#dc3545;
  color:#fff;
}

.logout{
  background:#222;
  color:#fff;
}

.item{
  border:1px solid #ddd;
  border-radius:10px;
  padding:15px;
  margin-top:12px;
}

.proof{
  background:#f5f5f5;
  padding:10px;
  border-radius:8px;
  white-space:pre-wrap;
  word-break:break-word;
}

textarea{
  width:100%;
  min-height:70px;
  box-sizing:border-box;
  padding:10px;
  margin-top:8px;
}
</style>
</head>

<body>

<div class="card">

<h1>PUREEARNX Admin</h1>

<div id="adminInfo">
Loading...
</div>

<button
class="logout"
onclick="logoutAdmin()">
Logout
</button>

<hr>

<h2>Pending Task Proofs</h2>

<div id="status">
Loading submissions...
</div>

<div id="submissions"></div>

</div>

<script>

async function loadAdmin(){

  const response =
    await fetch(
      "/api/admin/me",
      {
        credentials:"include"
      }
    );

  if(!response.ok){

    location.href="/admin.html";
    return;
  }

  const data =
    await response.json();

  document.getElementById(
    "adminInfo"
  ).textContent =
    "Logged in as: " +
    data.admin.username;
}


async function loadSubmissions(){

  const status =
    document.getElementById(
      "status"
    );

  const box =
    document.getElementById(
      "submissions"
    );

  status.textContent =
    "Loading...";

  box.innerHTML="";

  try{

    const response =
      await fetch(
        "/api/admin/task-submissions?status=pending",
        {
          credentials:"include"
        }
      );

    if(response.status===401){

      location.href="/admin.html";
      return;
    }

    const data =
      await response.json();

    if(!data.success){

      status.textContent =
        data.error ||
        "Could not load submissions.";

      return;
    }

    const submissions =
      data.submissions || [];

    status.textContent =
      submissions.length +
      " pending submission(s).";

    if(!submissions.length){

      box.innerHTML =
        "<p>No pending task proofs.</p>";

      return;
    }

    for(const item of submissions){

      const div =
        document.createElement(
          "div"
        );

      div.className="item";

      const proof =
        document.createElement(
          "div"
        );

      proof.className="proof";

      proof.textContent =
        item.proof || "(No proof)";

      div.innerHTML =
        "<strong>Task:</strong> " +
        escapeText(item.task_title) +
        "<br>" +
        "<strong>User:</strong> " +
        escapeText(item.user_mobile) +
        "<br>" +
        "<strong>Reward:</strong> " +
        Number(item.reward || 0) +
        " BDT<br>" +
        "<strong>Submitted:</strong> " +
        escapeText(item.created_at) +
        "<br><br>" +
        "<strong>Proof:</strong><br>";

      div.appendChild(proof);

      const textarea =
        document.createElement(
          "textarea"
        );

      textarea.placeholder =
        "Optional admin note / rejection reason";

      div.appendChild(
        textarea
      );

      const approve =
        document.createElement(
          "button"
        );

      approve.className="approve";

      approve.textContent =
        "Approve";

      approve.onclick =
        () =>
          review(
            item.id,
            "approve",
            textarea.value
          );

      div.appendChild(
        approve
      );

      const reject =
        document.createElement(
          "button"
        );

      reject.className="reject";

      reject.textContent =
        "Reject";

      reject.onclick =
        () =>
          review(
            item.id,
            "reject",
            textarea.value
          );

      div.appendChild(
        reject
      );

      box.appendChild(
        div
      );
    }

  }catch(error){

    status.textContent =
      "Could not load submissions.";
  }
}


function escapeText(value){

  const div =
    document.createElement(
      "div"
    );

  div.textContent =
    value || "";

  return div.innerHTML;
}


async function review(
  id,
  action,
  note
){

  const message =
    action === "approve"
      ? "Approve this task and credit the reward?"
      : "Reject this task submission?";

  if(!confirm(message)){
    return;
  }

  const response =
    await fetch(
      "/api/admin/task-submissions/" +
      encodeURIComponent(id) +
      "/" +
      action,
      {
        method:"POST",
        credentials:"include",
        headers:{
          "Content-Type":
            "application/json"
        },
        body:JSON.stringify({
          note:note
        })
      }
    );

  const data =
    await response.json();

  if(!data.success){

    alert(
      data.error ||
      "Action failed."
    );

    return;
  }

  alert(
    data.message ||
    "Action completed."
  );

  loadSubmissions();
}


async function logoutAdmin(){

  await fetch(
    "/api/admin/logout",
    {
      method:"POST",
      credentials:"include"
    }
  );

  location.href =
    "/admin.html";
}


loadAdmin();
loadSubmissions();

</script>

</body>
</html>
`);
}


/* =========================================================
   WORKER
========================================================= */

export default {

  async fetch(request, env) {

    try {

      const url =
        new URL(request.url);

      const path =
        url.pathname;

      const method =
        request.method;


      /* =====================================================
         OPTIONS
      ===================================================== */

      if (method === "OPTIONS") {

        return new Response(
          null,
          {
            status: 204,

            headers: {
              "Access-Control-Allow-Origin":
                "*",

              "Access-Control-Allow-Headers":
                "Content-Type, Authorization",

              "Access-Control-Allow-Methods":
                "GET, POST, PUT, PATCH, DELETE, OPTIONS"
            }
          }
        );
      }


      /* =====================================================
         PUBLIC HOME
      ===================================================== */

      if (
        path === "/" ||
        path === "/index.html"
      ) {

        const asset =
          await serveAsset(
            request,
            env
          );

        if (asset) {
          return asset;
        }

        return homePage();
      }


      /* =====================================================
         ADMIN LOGIN PAGE
      ===================================================== */

      if (path === "/admin.html") {

        const admin =
          await getCurrentAdmin(
            request,
            env
          );

        if (admin) {

          return new Response(
            "",
            {
              status: 302,
              headers: {
                Location:
                  "/admin-dashboard.html"
              }
            }
          );
        }

        /*
         * The physical admin login file is:
         * assets/admin/admin.html
         *
         * Fetch it directly through the Cloudflare Assets
         * binding. We intentionally create a fresh GET request
         * so the Worker route for /admin/* cannot interfere.
         */
        if (!env.ASSETS) {
          return html(
            `
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport"
content="width=device-width,initial-scale=1">
<title>PUREEARNX Admin</title>
</head>
<body style="font-family:Arial;padding:40px;text-align:center">
<h1>Admin Login</h1>
<p>Admin assets binding is unavailable.</p>
</body>
</html>
            `,
            500
          );
        }

        try {

          const adminAssetURL =
            new URL(
              "/admin/admin.html",
              request.url
            );

          const adminAssetRequest =
            new Request(
              adminAssetURL.toString(),
              {
                method: "GET",
                headers: request.headers
              }
            );

          const asset =
            await env.ASSETS.fetch(
              adminAssetRequest
            );

          if (asset && asset.ok) {
            return asset;
          }

          console.error(
            "Admin login asset fetch failed:",
            asset ? asset.status : "no response"
          );

        } catch (error) {

          console.error(
            "Admin login asset error:",
            error
          );
        }

        return html(
          `
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport"
content="width=device-width,initial-scale=1">
<title>PUREEARNX Admin</title>
</head>
<body style="font-family:Arial;padding:40px;text-align:center">
<h1>Admin Login</h1>
<p>Admin login page unavailable.</p>
</body>
</html>
          `,
          404
        );
      }


      /* =====================================================
         PUBLIC ADMIN LOGIN ASSETS
         These files must load before protected /admin/ routes.
      ===================================================== */

      if (
        path === "/admin/admin.html" ||
        path === "/admin/admin.js" ||
        path === "/admin/admin.css"
      ) {

        const asset =
          await serveAsset(
            request,
            env
          );

        if (asset) {
          return asset;
        }

        return new Response(
          "Admin asset unavailable.",
          {
            status: 404,
            headers: {
              "Content-Type": "text/plain; charset=utf-8",
              "Cache-Control": "no-store"
            }
          }
        );
      }


      /* =====================================================
         ADMIN DASHBOARD + ADMIN STATIC PAGES
      ===================================================== */

      if (
        path === "/admin-dashboard.html" ||
        path.startsWith("/admin/")
      ) {

        const admin =
          await getCurrentAdmin(
            request,
            env
          );

        if (!admin) {

          /*
           * Allow the login page itself to be handled above.
           * Everything else under /admin/ is protected.
           */
          return new Response(
            "",
            {
              status:302,
              headers:{
                Location:
                  "/admin.html"
              }
            }
          );
        }

        let adminAssetRequest =
          request;

        if (
          path === "/admin-dashboard.html"
        ) {

          adminAssetRequest =
            new Request(
              new URL(
                "/admin/admin-dashboard.html",
                request.url
              ).toString(),
              {
                method: "GET",
                headers: request.headers
              }
            );
        }

        const asset =
          await serveAsset(
            adminAssetRequest,
            env
          );

        if (asset) {
          return asset;
        }

        /*
         * Only keep the old fallback as an emergency fallback.
         */
        if (
          path === "/admin-dashboard.html"
        ) {
          return adminDashboardFallback();
        }

        return html(
          `
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport"
content="width=device-width,initial-scale=1">
<title>PUREEARNX Admin</title>
</head>
<body style="font-family:Arial;padding:40px;text-align:center">
<h1>Admin page unavailable</h1>
<a href="/admin-dashboard.html">Back to dashboard</a>
</body>
</html>
          `,
          404
        );
      }


      /* =====================================================
         CUSTOMER DASHBOARD SHORT URL
      ===================================================== */

      if (
        path === "/dashboard"
      ) {

        const user =
          await getCurrentUser(
            request,
            env
          );

        if (!user) {

          return new Response(
            "",
            {
              status: 302,
              headers: {
                Location: "/"
              }
            }
          );
        }

        return new Response(
          "",
          {
            status: 302,
            headers: {
              Location: "/dashboard.html"
            }
          }
        );
      }


      /* =====================================================
         CUSTOMER TASKS SHORT URL
      ===================================================== */

      if (
        path === "/tasks"
      ) {

        const user =
          await getCurrentUser(
            request,
            env
          );

        if (!user) {

          return new Response(
            "",
            {
              status: 302,
              headers: {
                Location: "/"
              }
            }
          );
        }

        return new Response(
          "",
          {
            status: 302,
            headers: {
              Location: "/tasks.html"
            }
          }
        );
      }


      /* =====================================================
         PRIVATE CUSTOMER STATIC PAGES
      ===================================================== */

      if (
        PRIVATE_FRONTEND_PAGES.has(
          path
        )
      ) {

        const asset =
          await servePrivateFrontendPage(
            request,
            env
          );

        if (asset) {
          return asset;
        }

        return html(
          `
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport"
content="width=device-width,initial-scale=1">

<title>PUREEARNX</title>
</head>

<body style="
font-family:Arial;
padding:40px;
text-align:center
">

<h1>Page unavailable</h1>

<p>
Please try again.
</p>

<a href="/">
Go Home
</a>

</body>
</html>
          `,
          404
        );
      }


      /* =====================================================
         API STATUS
      ===================================================== */

      if (
        path === "/api" ||
        path === "/api/status"
      ) {

        return json({
          success: true,
          service:
            "PUREEARNX API",
          database:
            true,
          status:
            "online"
        });
      }


      /* =====================================================
         ADMIN LOGIN
      ===================================================== */

      if (
        path === "/api/admin/login" &&
        method === "POST"
      ) {

        let body = {};

        try {

          body =
            await readJSON(
              request
            );

        } catch {

          return json(
            {
              success: false,
              error:
                "Invalid JSON request."
            },
            400
          );
        }

        const result =
          await loginAdmin(
            env,
            body
          );

        if (!result.success) {

          return json(
            result,
            401
          );
        }

        return json(
          {
            success: true,
            message:
              "Admin login successful.",
            admin:
              result.admin
          },
          200,
          {
            "Set-Cookie":
              adminSessionCookie(
                result.sessionId
              )
          }
        );
      }


      /* =====================================================
         ADMIN ME
      ===================================================== */

      if (
        path === "/api/admin/me" &&
        method === "GET"
      ) {

        const admin =
          await getCurrentAdmin(
            request,
            env
          );

        if (!admin) {

          return json(
            {
              success: false,
              error:
                "Admin authentication required."
            },
            401
          );
        }

        return json({
          success: true,
          admin
        });
      }


      /* =====================================================
         ADMIN LOGOUT
      ===================================================== */

      if (
        path === "/api/admin/logout" &&
        method === "POST"
      ) {

        await ensureAdminAuthTables(
          env
        );

        const sessionId =
          getCookie(
            request,
            ADMIN_SESSION_COOKIE
          );

        if (sessionId) {

          await env.DB.prepare(`
            DELETE FROM admin_sessions
            WHERE id = ?
          `)
            .bind(sessionId)
            .run();
        }

        return json(
          {
            success: true,
            message:
              "Admin logged out successfully."
          },
          200,
          {
            "Set-Cookie":
              clearAdminSessionCookie()
          }
        );
      }


      /* =====================================================
         ADMIN USERS
      ===================================================== */

      if (
        path === "/api/admin/users" &&
        method === "GET"
      ) {

        return listAdminUsers(
          request,
          env
        );
      }


      /* =====================================================
         ADMIN TASK SUBMISSIONS
      ===================================================== */

      if (
        path === "/api/admin/task-submissions" &&
        method === "GET"
      ) {

        return listAdminTaskSubmissions(
          request,
          env
        );
      }


      /* =====================================================
         ADMIN APPROVE TASK SUBMISSION
      ===================================================== */

      const adminApproveMatch =
        path.match(
          /^\/api\/admin\/task-submissions\/([^/]+)\/approve$/
        );

      if (
        adminApproveMatch &&
        method === "POST"
      ) {

        const submissionId =
          decodeURIComponent(
            adminApproveMatch[1]
          );

        return approveTaskSubmission(
          request,
          env,
          submissionId
        );
      }


      /* =====================================================
         ADMIN REJECT TASK SUBMISSION
      ===================================================== */

      const adminRejectMatch =
        path.match(
          /^\/api\/admin\/task-submissions\/([^/]+)\/reject$/
        );

      if (
        adminRejectMatch &&
        method === "POST"
      ) {

        const submissionId =
          decodeURIComponent(
            adminRejectMatch[1]
          );

        return rejectTaskSubmission(
          request,
          env,
          submissionId
        );
      }


      /* =====================================================
         REGISTER
      ===================================================== */

      if (
        path === "/api/auth/register" &&
        method === "POST"
      ) {

        let body = {};

        try {

          body =
            await readJSON(
              request
            );

        } catch {

          return json(
            {
              success: false,
              error:
                "Invalid JSON request."
            },
            400
          );
        }

        const result =
          await registerUser(
            env,
            body
          );

        return json(
          result,
          result.success
            ? 200
            : 400
        );
      }


      /* =====================================================
         CUSTOMER LOGIN
      ===================================================== */

      if (
        path === "/api/auth/login" &&
        method === "POST"
      ) {

        let body = {};

        try {

          body =
            await readJSON(
              request
            );

        } catch {

          return json(
            {
              success: false,
              error:
                "Invalid JSON request."
            },
            400
          );
        }

        const result =
          await loginUser(
            env,
            body
          );

        if (!result.success) {

          return json(
            result,
            401
          );
        }

        return json(
          {
            success: true,
            message:
              "Login successful.",
            user:
              result.user
          },
          200,
          {
            "Set-Cookie":
              sessionCookie(
                result.sessionId
              )
          }
        );
      }


      /* =====================================================
         CUSTOMER AUTH ME
      ===================================================== */

      if (
        path === "/api/auth/me" &&
        method === "GET"
      ) {

        return authMe(
          request,
          env
        );
      }


      /* =====================================================
         CUSTOMER LOGOUT
      ===================================================== */

      if (
        path === "/api/auth/logout" &&
        method === "POST"
      ) {

        await ensureAuthTables(
          env
        );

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
              "Logged out successfully."
          },
          200,
          {
            "Set-Cookie":
              clearSessionCookie()
          }
        );
      }


      /* =====================================================
         VIP PLANS
      ===================================================== */

      if (
        path === "/api/vip/plans" &&
        method === "GET"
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
              error:
                "Authentication required."
            },
            401
          );
        }

        const plans =
          await getVipPlans(
            env
          );

        return json({
          success: true,
          plans
        });
      }


      /* =====================================================
         MY VIP MEMBERSHIP
      ===================================================== */

      if (
        path === "/api/vip/me" &&
        method === "GET"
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
              error:
                "Authentication required."
            },
            401
          );
        }

        const membership =
          await getActiveVipMembership(
            env,
            user.id
          );

        return json({
          success: true,
          membership:
            membership || null
        });
      }


      /* =====================================================
         VIP(0) FREE TEST ACTIVATION
      ===================================================== */

      if (
        path === "/api/vip/activate-test" &&
        method === "POST"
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
              error:
                "Authentication required."
            },
            401
          );
        }

        let body = {};

        try {

          body =
            await readJSON(
              request
            );

        } catch {

          return json(
            {
              success: false,
              error:
                "Invalid JSON request."
            },
            400
          );
        }

        const planId =
          clean(
            body.plan_id ||
            "vip0"
          );

        const result =
          await activateFreeVipForTesting(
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
            "VIP membership activated successfully for testing.",

          membership:
            result.membership
        });
      }


      /* =====================================================
         LIST TASKS
      ===================================================== */

      if (
        path === "/api/tasks" &&
        method === "GET"
      ) {

        return listTasks(
          request,
          env
        );
      }


      /* =====================================================
         SINGLE TASK
      ===================================================== */

      const singleTaskMatch =
        path.match(
          /^\/api\/tasks\/([^/]+)$/
        );

      if (
        singleTaskMatch &&
        method === "GET"
      ) {

        const taskId =
          decodeURIComponent(
            singleTaskMatch[1]
          );

        return singleTask(
          request,
          env,
          taskId
        );
      }


      /* =====================================================
         SUBMIT TASK
      ===================================================== */

      const submitTaskMatch =
        path.match(
          /^\/api\/tasks\/([^/]+)\/submit$/
        );

      if (
        submitTaskMatch &&
        method === "POST"
      ) {

        const taskId =
          decodeURIComponent(
            submitTaskMatch[1]
          );

        return submitTask(
          request,
          env,
          taskId
        );
      }


      /* =====================================================
         UNKNOWN API
      ===================================================== */

      if (
        path.startsWith("/api/")
      ) {

        return json(
          {
            success: false,
            error:
              "Route not found"
          },
          404
        );
      }


      /* =====================================================
         PUBLIC STATIC ASSETS
      ===================================================== */

      const asset =
        await serveAsset(
          request,
          env
        );

      if (asset) {

        return asset;
      }


      /* =====================================================
         UNKNOWN PAGE
      ===================================================== */

      return html(
        `
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport"
content="width=device-width,initial-scale=1">

<title>404 — PUREEARNX</title>
</head>

<body style="
font-family:Arial;
padding:40px;
text-align:center;
">

<h1>404</h1>

<p>
Page not found.
</p>

<a href="/">
Go Home
</a>

</body>
</html>
        `,
        404
      );

    } catch (error) {

      return json(
        {
          success: false,
          error:
            "Internal server error.",
          detail:
            error?.message ||
            String(error)
        },
        500
      );
    }
  }
};
