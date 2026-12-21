PRAGMA foreign_keys = ON;

-- =========================================================
-- PUREEARNX DATABASE FOUNDATION
-- =========================================================

-- USERS
CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    mobile TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    referral_id TEXT,
    referred_by TEXT,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_users_mobile
ON users(mobile);

CREATE INDEX IF NOT EXISTS idx_users_referred_by
ON users(referred_by);

CREATE INDEX IF NOT EXISTS idx_users_status
ON users(status);


-- ADMIN USERS
CREATE TABLE IF NOT EXISTS admin_users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- VIP PLANS
CREATE TABLE IF NOT EXISTS vip_plans (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    price REAL NOT NULL DEFAULT 0,
    task_limit INTEGER NOT NULL DEFAULT 0,
    task_reward REAL NOT NULL DEFAULT 0,
    validity_days INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- USER VIP MEMBERSHIPS
CREATE TABLE IF NOT EXISTS user_memberships (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    vip_plan_id TEXT NOT NULL,

    -- Snapshot of the VIP rules at purchase time.
    plan_name TEXT NOT NULL,
    purchase_price REAL NOT NULL DEFAULT 0,
    task_limit INTEGER NOT NULL DEFAULT 0,
    task_reward REAL NOT NULL DEFAULT 0,
    validity_days INTEGER NOT NULL DEFAULT 0,

    started_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TEXT NOT NULL,

    status TEXT NOT NULL DEFAULT 'active',

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (vip_plan_id) REFERENCES vip_plans(id)
);

CREATE INDEX IF NOT EXISTS idx_memberships_user
ON user_memberships(user_id);

CREATE INDEX IF NOT EXISTS idx_memberships_status
ON user_memberships(status);


-- WALLETS
CREATE TABLE IF NOT EXISTS wallets (
    user_id TEXT PRIMARY KEY,
    balance REAL NOT NULL DEFAULT 0,
    total_earned REAL NOT NULL DEFAULT 0,
    total_withdrawn REAL NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id)
);


-- WALLET TRANSACTIONS
CREATE TABLE IF NOT EXISTS wallet_transactions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,

    type TEXT NOT NULL,
    amount REAL NOT NULL,

    balance_before REAL NOT NULL DEFAULT 0,
    balance_after REAL NOT NULL DEFAULT 0,

    reference_type TEXT,
    reference_id TEXT,

    description TEXT NOT NULL DEFAULT '',

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_wallet_transactions_user
ON wallet_transactions(user_id);

CREATE INDEX IF NOT EXISTS idx_wallet_transactions_created
ON wallet_transactions(created_at);


-- REFERRALS
CREATE TABLE IF NOT EXISTS referrals (
    id TEXT PRIMARY KEY,

    referrer_id TEXT NOT NULL,
    referred_user_id TEXT NOT NULL UNIQUE,

    generation INTEGER NOT NULL DEFAULT 1,

    status TEXT NOT NULL DEFAULT 'pending',

    valid_at TEXT,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (referrer_id) REFERENCES users(id),
    FOREIGN KEY (referred_user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_referrals_referrer
ON referrals(referrer_id);

CREATE INDEX IF NOT EXISTS idx_referrals_status
ON referrals(status);


-- REFERRAL REWARDS
CREATE TABLE IF NOT EXISTS referral_rewards (
    id TEXT PRIMARY KEY,

    user_id TEXT NOT NULL,
    referred_user_id TEXT NOT NULL,

    generation INTEGER NOT NULL,
    amount REAL NOT NULL,

    reference_type TEXT,
    reference_id TEXT,

    status TEXT NOT NULL DEFAULT 'credited',

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (referred_user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_referral_rewards_user
ON referral_rewards(user_id);


-- TASKS
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,

    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',

    task_type TEXT NOT NULL DEFAULT 'general',

    target_url TEXT,

    reward REAL NOT NULL DEFAULT 0,

    daily_limit INTEGER NOT NULL DEFAULT 0,

    proof_required INTEGER NOT NULL DEFAULT 1,

    active INTEGER NOT NULL DEFAULT 1,

    start_at TEXT,
    end_at TEXT,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_tasks_active
ON tasks(active);


-- TASK SUBMISSIONS
CREATE TABLE IF NOT EXISTS task_submissions (
    id TEXT PRIMARY KEY,

    task_id TEXT NOT NULL,
    user_id TEXT NOT NULL,

    proof TEXT,

    status TEXT NOT NULL DEFAULT 'pending',

    reward REAL NOT NULL DEFAULT 0,

    reviewed_by TEXT,
    reviewed_at TEXT,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (task_id) REFERENCES tasks(id),
    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_task_submissions_user
ON task_submissions(user_id);

CREATE INDEX IF NOT EXISTS idx_task_submissions_task
ON task_submissions(task_id);


-- WITHDRAWAL METHODS
CREATE TABLE IF NOT EXISTS withdrawal_methods (
    id TEXT PRIMARY KEY,

    name TEXT NOT NULL,
    account_number TEXT NOT NULL DEFAULT '',

    instructions TEXT NOT NULL DEFAULT '',
    qr_image TEXT NOT NULL DEFAULT '',

    active INTEGER NOT NULL DEFAULT 1,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- WITHDRAWALS
CREATE TABLE IF NOT EXISTS withdrawals (
    id TEXT PRIMARY KEY,

    user_id TEXT NOT NULL,

    method_id TEXT NOT NULL,
    account_number TEXT NOT NULL,

    amount REAL NOT NULL,
    fee REAL NOT NULL DEFAULT 0,
    payable_amount REAL NOT NULL DEFAULT 0,

    status TEXT NOT NULL DEFAULT 'pending',

    admin_note TEXT,

    reviewed_by TEXT,
    reviewed_at TEXT,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (method_id) REFERENCES withdrawal_methods(id)
);

CREATE INDEX IF NOT EXISTS idx_withdrawals_user
ON withdrawals(user_id);

CREATE INDEX IF NOT EXISTS idx_withdrawals_status
ON withdrawals(status);


-- SUPPORT CONVERSATIONS
CREATE TABLE IF NOT EXISTS support_conversations (
    id TEXT PRIMARY KEY,

    user_id TEXT NOT NULL,

    status TEXT NOT NULL DEFAULT 'open',

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id)
);


-- SUPPORT MESSAGES
CREATE TABLE IF NOT EXISTS support_messages (
    id TEXT PRIMARY KEY,

    conversation_id TEXT NOT NULL,

    sender_type TEXT NOT NULL,
    sender_id TEXT NOT NULL,

    message TEXT NOT NULL,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (conversation_id) REFERENCES support_conversations(id)
);

CREATE INDEX IF NOT EXISTS idx_support_messages_conversation
ON support_messages(conversation_id);


-- BUSINESS / MARKETING ORDERS
CREATE TABLE IF NOT EXISTS business_orders (
    id TEXT PRIMARY KEY,

    user_id TEXT NOT NULL,

    order_type TEXT NOT NULL,
    target_url TEXT,

    title TEXT NOT NULL DEFAULT '',
    instructions TEXT NOT NULL DEFAULT '',

    required_completions INTEGER NOT NULL DEFAULT 0,
    completed_completions INTEGER NOT NULL DEFAULT 0,

    task_reward REAL NOT NULL DEFAULT 0,
    total_budget REAL NOT NULL DEFAULT 0,

    status TEXT NOT NULL DEFAULT 'pending',

    accepted_at TEXT,
    publish_at TEXT,
    start_at TEXT,
    end_at TEXT,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_business_orders_user
ON business_orders(user_id);

CREATE INDEX IF NOT EXISTS idx_business_orders_status
ON business_orders(status);


-- BUSINESS CHAT
CREATE TABLE IF NOT EXISTS business_conversations (
    id TEXT PRIMARY KEY,

    user_id TEXT NOT NULL,

    status TEXT NOT NULL DEFAULT 'open',

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id)
);


CREATE TABLE IF NOT EXISTS business_messages (
    id TEXT PRIMARY KEY,

    conversation_id TEXT NOT NULL,

    sender_type TEXT NOT NULL,
    sender_id TEXT NOT NULL,

    message TEXT NOT NULL,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (conversation_id) REFERENCES business_conversations(id)
);


-- SETTINGS
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);


-- ADMIN AUDIT LOG
CREATE TABLE IF NOT EXISTS admin_logs (
    id TEXT PRIMARY KEY,

    admin_id TEXT NOT NULL,

    action TEXT NOT NULL,
    target_type TEXT,
    target_id TEXT,

    details TEXT NOT NULL DEFAULT '',

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_admin_logs_admin
ON admin_logs(admin_id);

CREATE INDEX IF NOT EXISTS idx_admin_logs_created
ON admin_logs(created_at);


-- NOTIFICATIONS
CREATE TABLE IF NOT EXISTS notifications (
    id TEXT PRIMARY KEY,

    user_id TEXT NOT NULL,

    title TEXT NOT NULL,
    message TEXT NOT NULL,

    type TEXT NOT NULL DEFAULT 'system',

    read_at TEXT,

    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE INDEX IF NOT EXISTS idx_notifications_user
ON notifications(user_id);
