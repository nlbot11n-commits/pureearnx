const SESSION_COOKIE = "pureearnx_session";
const SESSION_MAX_AGE = 60 * 60 * 24 * 7;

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
   AUTH TABLES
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
   CREATE SESSION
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
   CURRENT USER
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
    mobile: session.mobile,
    referral_id: session.referral_id,
    referred_by: session.referred_by,
    status: session.status,
    created_at: session.created_at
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
        AND created_at >= datetime(
          'now',
          '+6 hours',
          'start of day',
          '-6 hours'
        )
        AND created_at < datetime(
          'now',
          '+6 hours',
          'start of day',
          '+1 day',
          '-6 hours'
        )
        AND status IN ('pending', 'approved')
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
      created_at
    FROM task_submissions
    WHERE user_id = ?
      AND task_id = ?
      AND created_at >= datetime(
        'now',
        '+6 hours',
        'start of day',
        '-6 hours'
      )
      AND created_at < datetime(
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
      ORDER BY created_at DESC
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
      message:
        "An active VIP membership is required to complete tasks."
    });
  }

  const tasks =
    await getAvailableTasks(
      env
    );

  const todayCount =
    await getTodayTaskCount(
      env,
      user.id
    );

  const remaining =
    Math.max(
      0,
      Number(
        membership.task_limit
      ) -
      todayCount
    );

  const output = [];

  for (const task of tasks) {

    const submission =
      await getTaskSubmissionToday(
        env,
        user.id,
        task.id
      );

    output.push({
      id: task.id,
      title: task.title,
      description: task.description,
      task_type: task.task_type,
      target_url: task.target_url,

      reward:
        Number(
          membership.task_reward
        ),

      task_reward:
        Number(
          membership.task_reward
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
        Boolean(submission),

      submission:
        submission || null
    });
  }

  return json({
    success: true,

    membership: {
      id: membership.id,

      plan_name:
        membership.plan_name,

      task_limit:
        Number(
          membership.task_limit
        ),

      task_reward:
        Number(
          membership.task_reward
        ),

      expires_at:
        membership.expires_at
    },

    daily: {
      completed:
        todayCount,

      limit:
        Number(
          membership.task_limit
        ),

      remaining
    },

    tasks:
      output
  });
}


/* =========================================================
   SINGLE TASK API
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

  const todayCount =
    await getTodayTaskCount(
      env,
      user.id
    );

  const submission =
    await getTaskSubmissionToday(
      env,
      user.id,
      task.id
    );

  return json({
    success: true,

    task: {
      id: task.id,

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
          membership.task_reward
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
        Number(
          membership.task_limit
        ),

      task_reward:
        Number(
          membership.task_reward
        ),

      expires_at:
        membership.expires_at
    },

    daily: {
      completed:
        todayCount,

      limit:
        Number(
          membership.task_limit
        ),

      remaining:
        Math.max(
          0,
          Number(
            membership.task_limit
          ) -
          todayCount
        )
    },

    submission:
      submission || null
  });
}


/* =========================================================
   SUBMIT TASK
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
     DAILY VIP LIMIT
  ======================================================= */

  const todayCount =
    await getTodayTaskCount(
      env,
      user.id
    );

  if (
    todayCount >=
    Number(
      membership.task_limit
    )
  ) {

    return json(
      {
        success: false,

        error:
          "You have reached your daily task limit.",

        daily_limit:
          Number(
            membership.task_limit
          ),

        completed:
          todayCount
      },
      400
    );
  }


  /* =======================================================
     TASK DAILY LIMIT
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
          AND created_at >= datetime(
            'now',
            '+6 hours',
            'start of day',
            '-6 hours'
          )
          AND created_at < datetime(
            'now',
            '+6 hours',
            'start of day',
            '+1 day',
            '-6 hours'
          )
          AND status IN ('pending', 'approved')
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
            "You have reached the daily limit for this task."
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

        submission:
          existingSubmission
      },
      400
    );
  }


  /* =======================================================
     READ PROOF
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
     SERVER-CONTROLLED REWARD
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
     INSERT SUBMISSION
  ======================================================= */

  const submissionId =
    randomId("sub_");

  const createdAt =
    nowISO();

  try {

    await env.DB.prepare(`
      INSERT INTO task_submissions (
        id,
        task_id,
        user_id,
        proof,
        status,
        reward,
        reviewed_by,
        reviewed_at,
        created_at
      )
      VALUES (
        ?,
        ?,
        ?,
        ?,
        'pending',
        ?,
        NULL,
        NULL,
        ?
      )
    `)
      .bind(
        submissionId,
        task.id,
        user.id,
        proof,
        reward,
        createdAt
      )
      .run();

  } catch (error) {

    return json(
      {
        success: false,
        error:
          error?.message ||
          "Could not submit task."
      },
      500
    );
  }


  return json({
    success: true,

    message:
      "Task submitted successfully. Your submission is pending review.",

    submission: {
      id:
        submissionId,

      task_id:
        task.id,

      status:
        "pending",

      reward,

      created_at:
        createdAt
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
  content="#0b3b35"
>

<title>PUREEARNX</title>

<style>

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: Arial, sans-serif;
  background: #f5f7f6;
  color: #17211f;
}

.container {
  width: min(430px, 100%);
  margin: auto;
  padding: 20px;
}

.card {
  background: white;
  border-radius: 18px;
  padding: 20px;
  margin-top: 20px;
  box-shadow:
    0 8px 25px rgba(0,0,0,.08);
}

h1 {
  text-align: center;
  margin: 15px 0 5px;
}

.subtitle {
  text-align: center;
  color: #66736f;
}

input {
  width: 100%;
  padding: 13px;
  margin-top: 10px;
  border: 1px solid #d7dfdc;
  border-radius: 10px;
  font-size: 15px;
}

button {
  width: 100%;
  padding: 13px;
  margin-top: 12px;
  border: 0;
  border-radius: 10px;
  background: #0b3b35;
  color: white;
  font-weight: bold;
  font-size: 15px;
}

button.secondary {
  background: #e9efed;
  color: #0b3b35;
}

.message {
  margin-top: 12px;
  padding: 10px;
  border-radius: 8px;
  background: #f1f5f3;
  font-size: 14px;
}

</style>

</head>

<body>

<div class="container">

<h1>PUREEARNX</h1>

<div class="subtitle">
Earn • Refer • Grow
</div>

<div class="card">

<h2>Login</h2>

<form id="loginForm">

<input
  id="loginMobile"
  type="tel"
  placeholder="Mobile number"
  maxlength="11"
  required
>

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

<div
  id="loginMessage"
  class="message"
></div>

</div>


<div class="card">

<h2>Register</h2>

<form id="registerForm">

<input
  id="registerMobile"
  type="tel"
  placeholder="Mobile number"
  maxlength="11"
  required
>

<input
  id="registerPassword"
  type="password"
  placeholder="Password"
  required
>

<input
  id="registerConfirm"
  type="password"
  placeholder="Confirm password"
  required
>

<input
  id="registerReferral"
  type="tel"
  placeholder="Referral ID (optional)"
  maxlength="11"
>

<button type="submit">
Create Account
</button>

</form>

<div
  id="registerMessage"
  class="message"
></div>

</div>

</div>


<script>

const loginForm =
  document.getElementById(
    "loginForm"
  );

const registerForm =
  document.getElementById(
    "registerForm"
  );


loginForm.addEventListener(
  "submit",
  async event => {

    event.preventDefault();

    const message =
      document.getElementById(
        "loginMessage"
      );

    message.textContent =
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
                mobile:
                  document.getElementById(
                    "loginMobile"
                  ).value,

                password:
                  document.getElementById(
                    "loginPassword"
                  ).value
              })
          }
        );

      const data =
        await response.json();

      if (!data.success) {

        message.textContent =
          data.error ||
          "Login failed.";

        return;
      }

      window.location.href =
        "/dashboard";

    } catch (error) {

      message.textContent =
        "Network error.";
    }

  }
);


registerForm.addEventListener(
  "submit",
  async event => {

    event.preventDefault();

    const message =
      document.getElementById(
        "registerMessage"
      );

    message.textContent =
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

            body:
              JSON.stringify({

                mobile:
                  document.getElementById(
                    "registerMobile"
                  ).value,

                password:
                  document.getElementById(
                    "registerPassword"
                  ).value,

                confirm_password:
                  document.getElementById(
                    "registerConfirm"
                  ).value,

                referral_id:
                  document.getElementById(
                    "registerReferral"
                  ).value

              })
          }
        );

      const data =
        await response.json();

      if (!data.success) {

        message.textContent =
          data.error ||
          "Registration failed.";

        return;
      }

      message.textContent =
        "Registration successful. You can now login.";

      registerForm.reset();

    } catch (error) {

      message.textContent =
        "Network error.";
    }

  }
);

</script>

</body>

</html>
`);
}


/* =========================================================
   DASHBOARD PAGE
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

  const referralResult =
    await env.DB.prepare(`
      SELECT COUNT(*) AS count
      FROM referrals
      WHERE referrer_id = ?
      AND status = 'valid'
    `)
      .bind(user.id)
      .first();

  const validReferrals =
    Number(
      referralResult?.count || 0
    );

  const membership =
    await getActiveVipMembership(
      env,
      user.id
    );

  const vipName =
    membership
      ? membership.plan_name
      : "No Active VIP";

  const vipExpiry =
    membership
      ? membership.expires_at
      : "Not active";

  const taskLimit =
    membership
      ? membership.task_limit
      : 0;

  const taskReward =
    membership
      ? membership.task_reward
      : 0;

  const todayTaskCount =
    membership
      ? await getTodayTaskCount(
          env,
          user.id
        )
      : 0;

  const remainingTasks =
    membership
      ? Math.max(
          0,
          Number(
            membership.task_limit
          ) -
          todayTaskCount
        )
      : 0;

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
  content="#0b3b35"
>

<title>Dashboard — PUREEARNX</title>

<style>

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: Arial, sans-serif;
  background: #f5f7f6;
  color: #17211f;
}

.header {
  background: #0b3b35;
  color: white;
  padding: 20px;
}

.container {
  width: min(900px, 100%);
  margin: auto;
  padding: 16px;
}

.card {
  background: white;
  border-radius: 16px;
  padding: 18px;
  margin-bottom: 15px;
  box-shadow:
    0 6px 20px rgba(0,0,0,.07);
}

.grid {
  display: grid;
  grid-template-columns:
    repeat(auto-fit, minmax(160px, 1fr));
  gap: 12px;
}

.stat {
  background: #f0f5f3;
  border-radius: 12px;
  padding: 15px;
}

.label {
  color: #68746f;
  font-size: 13px;
}

.value {
  font-size: 22px;
  font-weight: bold;
  margin-top: 5px;
}

button {
  border: 0;
  border-radius: 10px;
  padding: 12px 16px;
  background: #0b3b35;
  color: white;
  font-weight: bold;
}

button.secondary {
  background: #e7eeeb;
  color: #0b3b35;
}

.vip {
  border: 2px solid #d9b44a;
}

.menu {
  display: grid;
  grid-template-columns:
    repeat(2, 1fr);
  gap: 10px;
}

.menu button {
  width: 100%;
}

.small {
  color: #68746f;
  font-size: 13px;
  line-height: 1.6;
}

</style>

</head>

<body>

<div class="header">

<div class="container">

<h2>
PUREEARNX
</h2>

<div>
Welcome,
${escapeHtml(user.mobile)}
</div>

</div>

</div>


<div class="container">


<div class="card">

<h3>Wallet</h3>

<div class="grid">

<div class="stat">

<div class="label">
Balance
</div>

<div class="value">
৳${Number(
  wallet?.balance || 0
).toFixed(2)}
</div>

</div>


<div class="stat">

<div class="label">
Total Earned
</div>

<div class="value">
৳${Number(
  wallet?.total_earned || 0
).toFixed(2)}
</div>

</div>


<div class="stat">

<div class="label">
Total Withdrawn
</div>

<div class="value">
৳${Number(
  wallet?.total_withdrawn || 0
).toFixed(2)}
</div>

</div>


<div class="stat">

<div class="label">
Valid Referrals
</div>

<div class="value">
${validReferrals}/7
</div>

</div>

</div>

</div>


<div class="card vip">

<h3>
VIP Membership
</h3>

<p>
<strong>
${escapeHtml(vipName)}
</strong>
</p>

<p class="small">
Expiry:
${escapeHtml(vipExpiry)}
</p>

<p class="small">
Daily task limit:
${taskLimit}
</p>

<p class="small">
Reward per task:
৳${Number(taskReward).toFixed(2)}
</p>

${
  membership
    ? `
<p class="small">
Today's tasks:
${todayTaskCount}/${taskLimit}
</p>

<p class="small">
Remaining today:
${remainingTasks}
</p>
`
    : ""
}

${
  membership
    ? ""
    : `
<button
  onclick="activateVip()"
>
Activate VIP(0) Test
</button>
`
}

<div
  id="vipMessage"
  class="small"
  style="margin-top:10px"
></div>

</div>


<div class="card">

<h3>
Tasks
</h3>

<p class="small">
Complete available promotional tasks and submit your proof for review.
</p>

<button
  onclick="location.href='/tasks'"
>
Open Tasks
</button>

</div>


<div class="card">

<h3>
Referral
</h3>

<p class="small">
Your Referral ID:
</p>

<p>
<strong>
${escapeHtml(
  user.referral_id
)}
</strong>
</p>

<p class="small">
Share your Referral ID with new users.
</p>

</div>


<div class="card">

<h3>
Main Menu
</h3>

<div class="menu">

<button
  onclick="location.href='/tasks'"
>
Tasks
</button>

<button
  onclick="alert('Referral system will be expanded next.')"
>
Referral
</button>

<button
  onclick="alert('Wallet section will be added next.')"
>
Wallet
</button>

<button
  onclick="alert('Support chat will be added next.')"
>
Support
</button>

</div>

</div>


<div class="card">

<button
  class="secondary"
  onclick="logout()"
>
Logout
</button>

</div>


</div>


<script>

async function activateVip() {

  const message =
    document.getElementById(
      "vipMessage"
    );

  message.textContent =
    "Activating VIP(0)...";

  try {

    const response =
      await fetch(
        "/api/vip/activate-test",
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
              plan_id: "vip0"
            })
        }
      );

    const data =
      await response.json();

    if (!data.success) {

      message.textContent =
        data.error ||
        "VIP activation failed.";

      return;
    }

    message.textContent =
      "VIP(0) activated successfully.";

    setTimeout(
      () => {
        location.reload();
      },
      800
    );

  } catch {

    message.textContent =
      "Network error.";
  }
}


async function logout() {

  try {

    await fetch(
      "/api/auth/logout",
      {
        method: "POST",
        credentials: "include"
      }
    );

  } finally {

    window.location.href =
      "/";
  }
}

</script>

</body>

</html>
`);
}


/* =========================================================
   TASKS PAGE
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
  content="#0b3b35"
>

<title>Tasks — PUREEARNX</title>

<style>

* {
  box-sizing: border-box;
}

body {
  margin: 0;
  font-family: Arial, sans-serif;
  background: #f5f7f6;
  color: #17211f;
}

.header {
  background: #0b3b35;
  color: white;
  padding: 18px;
}

.container {
  width: min(700px, 100%);
  margin: auto;
  padding: 16px;
}

.card {
  background: white;
  border-radius: 16px;
  padding: 18px;
  margin-bottom: 15px;
  box-shadow:
    0 6px 20px rgba(0,0,0,.07);
}

.task {
  border: 1px solid #dfe7e4;
  border-radius: 14px;
  padding: 16px;
  margin-top: 14px;
  background: white;
}

.task h3 {
  margin-top: 0;
}

.badge {
  display: inline-block;
  background: #e8f1ee;
  color: #0b3b35;
  padding: 5px 9px;
  border-radius: 20px;
  font-size: 12px;
  margin-right: 5px;
}

button {
  width: 100%;
  padding: 13px;
  border: 0;
  border-radius: 10px;
  background: #0b3b35;
  color: white;
  font-weight: bold;
  margin-top: 10px;
}

button.secondary {
  background: #e7eeeb;
  color: #0b3b35;
}

button:disabled {
  opacity: .55;
}

textarea {
  width: 100%;
  min-height: 100px;
  padding: 12px;
  border: 1px solid #d6dfdc;
  border-radius: 10px;
  resize: vertical;
  font-family: Arial, sans-serif;
  margin-top: 10px;
}

.small {
  color: #68746f;
  font-size: 13px;
  line-height: 1.6;
}

.loading {
  text-align: center;
  padding: 25px;
  color: #68746f;
}

.status {
  padding: 10px;
  background: #f1f5f3;
  border-radius: 10px;
  margin-top: 10px;
}

a {
  color: #0b3b35;
  font-weight: bold;
  word-break: break-all;
}

.error {
  color: #a33;
}

</style>

</head>

<body>

<div class="header">

<div class="container">

<h2>
PUREEARNX Tasks
</h2>

<div>
Welcome,
${escapeHtml(user.mobile)}
</div>

</div>

</div>


<div class="container">


<div class="card">

<button
  class="secondary"
  onclick="location.href='/dashboard'"
>
← Back to Dashboard
</button>

</div>


<div
  id="summary"
  class="card"
>
Loading task information...
</div>


<div id="tasks">

<div class="loading">
Loading tasks...
</div>

</div>


</div>


<script>

let taskData = null;


/* =========================================================
   CLIENT HTML ESCAPE
========================================================= */

function escapeHtml(value) {

  return String(
    value == null ? "" : value
  )
    .replaceAll(
      "&",
      "&amp;"
    )
    .replaceAll(
      "<",
      "&lt;"
    )
    .replaceAll(
      ">",
      "&gt;"
    )
    .replaceAll(
      '"',
      "&quot;"
    )
    .replaceAll(
      "'",
      "&#039;"
    );
}


/* =========================================================
   LOAD TASKS
========================================================= */

async function loadTasks() {

  const summary =
    document.getElementById(
      "summary"
    );

  const tasksContainer =
    document.getElementById(
      "tasks"
    );

  try {

    const response =
      await fetch(
        "/api/tasks?time=" +
        Date.now(),
        {
          method: "GET",

          credentials:
            "include",

          cache:
            "no-store",

          headers: {
            "Cache-Control":
              "no-cache"
          }
        }
      );

    const data =
      await response.json();

    if (!data.success) {

      summary.innerHTML =
        "<strong>Error:</strong> " +
        escapeHtml(
          data.error ||
          "Could not load tasks."
        );

      tasksContainer.innerHTML =
        "";

      return;
    }

    taskData =
      data;


    /* =====================================================
       NO VIP
    ===================================================== */

    if (!data.membership) {

      summary.innerHTML =
        "<h3>No Active VIP</h3>" +

        "<p class=\"small\">" +
        "You need an active VIP membership before you can complete tasks." +
        "</p>" +

        "<button " +
        "onclick=\"location.href='/dashboard'\">" +
        "Go to Dashboard" +
        "</button>";

      tasksContainer.innerHTML =
        "";

      return;
    }


    /* =====================================================
       SUMMARY
    ===================================================== */

    summary.innerHTML =
      "<h3>" +
      escapeHtml(
        data.membership.plan_name
      ) +
      "</h3>" +

      "<p class=\"small\">" +
      "Today's tasks: " +

      "<strong>" +
      Number(
        data.daily.completed
      ) +
      "/" +
      Number(
        data.daily.limit
      ) +
      "</strong>" +

      "</p>" +

      "<p class=\"small\">" +
      "Remaining today: " +

      "<strong>" +
      Number(
        data.daily.remaining
      ) +
      "</strong>" +

      "</p>" +

      "<p class=\"small\">" +
      "Reward per task: " +

      "<strong>৳" +
      Number(
        data.membership.task_reward
      ).toFixed(2) +

      "</strong>" +

      "</p>" +

      "<p class=\"small\">" +
      "VIP expires: " +

      escapeHtml(
        data.membership.expires_at
      ) +

      "</p>";


    /* =====================================================
       NO TASKS
    ===================================================== */

    if (
      !Array.isArray(data.tasks) ||
      data.tasks.length === 0
    ) {

      tasksContainer.innerHTML =
        "<div class=\"card\">" +

        "<h3>No Tasks Available</h3>" +

        "<p class=\"small\">" +
        "There are currently no active tasks." +
        "</p>" +

        "</div>";

      return;
    }


    /* =====================================================
       RENDER TASKS
    ===================================================== */

    tasksContainer.innerHTML =
      data.tasks
        .map(
          function(task) {
            return renderTask(task);
          }
        )
        .join("");

  } catch (error) {

    summary.innerHTML =
      "<strong class=\"error\">" +
      "Network error. Please try again." +
      "</strong>";

    tasksContainer.innerHTML =
      "";
  }
}


/* =========================================================
   RENDER TASK
========================================================= */

function renderTask(task) {

  const submitted =
    Boolean(
      task.already_submitted_today
    );

  const dailyLimitReached =
    !taskData ||
    !taskData.daily ||
    Number(
      taskData.daily.remaining
    ) <= 0;


  let targetHtml =
    "";

  if (task.target_url) {

    targetHtml =
      "<p class=\"small\">" +
      "Target:" +
      "</p>" +

      "<p>" +

      "<a " +
      "href=\"" +
      escapeHtml(
        task.target_url
      ) +
      "\" " +
      "target=\"_blank\" " +
      "rel=\"noopener noreferrer\">" +
      "Open Task Link" +
      "</a>" +

      "</p>";
  }


  let submissionHtml =
    "";


  if (submitted) {

    submissionHtml =
      "<div class=\"status\">" +

      "<strong>" +
      "Submission:" +
      "</strong> " +

      escapeHtml(
        task.submission &&
        task.submission.status
          ? task.submission.status
          : "pending"
      ) +

      "<br>" +

      "<span class=\"small\">" +
      "Your submission is waiting for review." +
      "</span>" +

      "</div>";

  } else {

    const placeholder =
      Number(
        task.proof_required
      ) === 1
        ? "Enter your proof here..."
        : "Optional proof...";


    const disabled =
      dailyLimitReached
        ? " disabled"
        : "";


    submissionHtml =
      "<textarea " +

      "id=\"proof-" +
      escapeHtml(
        task.id
      ) +
      "\" " +

      "placeholder=\"" +
      escapeHtml(
        placeholder
      ) +
      "\"></textarea>" +

      "<button" +
      disabled +

      " onclick=\"submitTask('" +
      escapeHtml(
        task.id
      ) +
      "')\">" +

      (
        dailyLimitReached
          ? "Daily Limit Reached"
          : "Submit Task"
      ) +

      "</button>" +

      "<div " +

      "id=\"message-" +
      escapeHtml(
        task.id
      ) +
      "\" " +

      "class=\"small\" " +

      "style=\"margin-top:8px\">" +

      "</div>";
  }


  return (
    "<div class=\"task\">" +

      "<h3>" +
      escapeHtml(
        task.title
      ) +
      "</h3>" +

      "<div>" +

      "<span class=\"badge\">" +
      escapeHtml(
        task.task_type ||
        "Task"
      ) +
      "</span>" +

      "<span class=\"badge\">" +
      "৳" +
      Number(
        task.reward || 0
      ).toFixed(2) +
      "</span>" +

      "</div>" +

      "<p>" +
      escapeHtml(
        task.description ||
        ""
      ) +
      "</p>" +

      targetHtml +

      "<p class=\"small\">" +
      "Proof required: " +

      (
        Number(
          task.proof_required
        ) === 1
          ? "Yes"
          : "No"
      ) +

      "</p>" +

      submissionHtml +

    "</div>"
  );
}


/* =========================================================
   SUBMIT TASK
========================================================= */

async function submitTask(taskId) {

  const textarea =
    document.getElementById(
      "proof-" +
      taskId
    );

  const message =
    document.getElementById(
      "message-" +
      taskId
    );

  const proof =
    textarea
      ? textarea.value
      : "";


  if (
    !taskData ||
    !taskData.daily
  ) {

    if (message) {

      message.textContent =
        "Task information is not ready.";
    }

    return;
  }


  if (
    Number(
      taskData.daily.remaining
    ) <= 0
  ) {

    if (message) {

      message.textContent =
        "Your daily task limit has been reached.";
    }

    return;
  }


  if (message) {

    message.textContent =
      "Submitting...";
  }


  try {

    const response =
      await fetch(
        "/api/tasks/" +
        encodeURIComponent(
          taskId
        ) +
        "/submit",
        {
          method:
            "POST",

          headers: {
            "Content-Type":
              "application/json"
          },

          credentials:
            "include",

          body:
            JSON.stringify({
              proof:
                proof
            })
        }
      );

    const data =
      await response.json();


    if (!data.success) {

      if (message) {

        message.textContent =
          data.error ||
          "Submission failed.";
      }

      return;
    }


    if (message) {

      message.textContent =
        "Submitted successfully. Waiting for review.";
    }


    setTimeout(
      function() {
        loadTasks();
      },
      700
    );

  } catch {

    if (message) {

      message.textContent =
        "Network error.";
    }
  }
}


/* =========================================================
   START
========================================================= */

loadTasks();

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
         HOME
      ===================================================== */

      if (
        path === "/" ||
        path === "/index.html"
      ) {

        return homePage();
      }


      /* =====================================================
         DASHBOARD
      ===================================================== */

      if (
        path === "/dashboard"
      ) {

        return dashboardPage(
          request,
          env
        );
      }


      /* =====================================================
         TASKS PAGE
      ===================================================== */

      if (
        path === "/tasks"
      ) {

        return tasksPage(
          request,
          env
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
         LOGIN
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
         AUTH ME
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
         LOGOUT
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
         UNKNOWN PAGE
      ===================================================== */

      return html(
        `
<!doctype html>

<html>

<head>

<meta charset="utf-8">

<meta
  name="viewport"
  content="width=device-width,initial-scale=1"
>

<title>
404 — PUREEARNX
</title>

</head>

<body style="
font-family:Arial;
padding:40px;
text-align:center;
">

<h1>
404
</h1>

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
