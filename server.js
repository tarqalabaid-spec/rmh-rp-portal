require("dotenv").config();
const crypto = require("crypto");
const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const path = require("path");
const fs = require("fs");
const { parseWebhookUrl,applicationNotification,decisionEmbed,postWebhook } = require("./lib/discord");

const app = express();
const PORT = Number(process.env.PORT || 3000);
const production = process.env.NODE_ENV === "production";

function validConfig(name, minimum) {
  const value = process.env[name];
  if (!value || value.length < minimum) {
    console.error(`${name} يجب أن يكون مقيماً بطول ${minimum} حرفاً على الأقل.`);
    process.exit(1);
  }
  return value;
}
validConfig("SESSION_SECRET", 32);
validConfig("INTELLIGENCE_ACCESS_CODE", 24);

const dbFile = path.resolve(process.env.DB_FILE || "./data/rmh.sqlite");
fs.mkdirSync(path.dirname(dbFile), { recursive: true, mode: 0o700 });
fs.chmodSync(path.dirname(dbFile), 0o700);
const db = new Database(dbFile);
db.pragma("journal_mode = WAL");
db.pragma("foreign_keys = ON");
db.pragma("busy_timeout = 5000");
fs.chmodSync(dbFile, 0o600);

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
 password_hash TEXT NOT NULL, display_name TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('owner','sector_leader','sector_deputy','member')),
 sector_id TEXT, active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS sectors (
 id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 leader_id INTEGER, deputy_id INTEGER,
 FOREIGN KEY(leader_id) REFERENCES users(id), FOREIGN KEY(deputy_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS applications (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sector_id TEXT NOT NULL,
 applicant_name TEXT NOT NULL, applicant_age INTEGER NOT NULL DEFAULT 18,
 discord_name TEXT, answers_json TEXT NOT NULL, request_id TEXT UNIQUE,
 status TEXT NOT NULL DEFAULT 'pending', reviewed_by INTEGER, reviewer_name TEXT, review_note TEXT,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(sector_id) REFERENCES sectors(id), FOREIGN KEY(reviewed_by) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS ranks (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sector_id TEXT NOT NULL, name TEXT NOT NULL,
 level INTEGER NOT NULL DEFAULT 1, active INTEGER NOT NULL DEFAULT 1,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(sector_id,name),
 FOREIGN KEY(sector_id) REFERENCES sectors(id)
);
CREATE TABLE IF NOT EXISTS sector_members (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sector_id TEXT NOT NULL, user_id INTEGER,
 member_name TEXT NOT NULL, rank_id INTEGER, active INTEGER NOT NULL DEFAULT 1,
 joined_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(sector_id) REFERENCES sectors(id), FOREIGN KEY(user_id) REFERENCES users(id),
 FOREIGN KEY(rank_id) REFERENCES ranks(id)
);
CREATE TABLE IF NOT EXISTS promotions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sector_id TEXT NOT NULL, member_id INTEGER NOT NULL,
 rank_id INTEGER NOT NULL, actor_id INTEGER, note TEXT NOT NULL DEFAULT '',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(sector_id) REFERENCES sectors(id), FOREIGN KEY(member_id) REFERENCES sector_members(id),
 FOREIGN KEY(rank_id) REFERENCES ranks(id), FOREIGN KEY(actor_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS violations (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sector_id TEXT NOT NULL, member_id INTEGER NOT NULL,
 reason TEXT NOT NULL, actor_id INTEGER,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(sector_id) REFERENCES sectors(id), FOREIGN KEY(member_id) REFERENCES sector_members(id),
 FOREIGN KEY(actor_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS sector_activity (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sector_id TEXT NOT NULL, actor_id INTEGER,
 action TEXT NOT NULL, details TEXT NOT NULL,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(sector_id) REFERENCES sectors(id), FOREIGN KEY(actor_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS sector_reports (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sector_id TEXT NOT NULL, title TEXT NOT NULL,
 details TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','closed')),
 actor_id INTEGER, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(sector_id) REFERENCES sectors(id), FOREIGN KEY(actor_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS vault_ledger (
 id INTEGER PRIMARY KEY AUTOINCREMENT, sector_id TEXT NOT NULL,
 kind TEXT NOT NULL CHECK(kind IN ('deposit','withdrawal')), amount INTEGER NOT NULL CHECK(amount > 0),
 reason TEXT NOT NULL, created_by INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'posted',
 posted_by INTEGER, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(sector_id) REFERENCES sectors(id), FOREIGN KEY(created_by) REFERENCES users(id),
 FOREIGN KEY(posted_by) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS withdrawal_approvals (
 id INTEGER PRIMARY KEY AUTOINCREMENT, transaction_id INTEGER NOT NULL, approver_id INTEGER NOT NULL,
 decision TEXT NOT NULL CHECK(decision IN ('approve','reject')),
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 UNIQUE(transaction_id, approver_id),
 FOREIGN KEY(transaction_id) REFERENCES vault_ledger(id), FOREIGN KEY(approver_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS audit_log (
 id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER, action TEXT NOT NULL,
 sector_id TEXT, details TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(actor_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS intelligence_sessions (
 user_id INTEGER PRIMARY KEY, unlocked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS sessions (
 sid TEXT PRIMARY KEY, data TEXT NOT NULL, expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_log(created_at);
CREATE INDEX IF NOT EXISTS idx_vault_sector ON vault_ledger(sector_id);
CREATE TABLE IF NOT EXISTS login_attempts (
 username_key TEXT PRIMARY KEY, attempt_count INTEGER NOT NULL, reset_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_login_attempts_reset ON login_attempts(reset_at);
CREATE TABLE IF NOT EXISTS intelligence_attempts (
 user_id INTEGER PRIMARY KEY, attempt_count INTEGER NOT NULL, reset_at INTEGER NOT NULL,
 FOREIGN KEY(user_id) REFERENCES users(id)
);
CREATE TABLE IF NOT EXISTS application_rate_limits (
 rate_key TEXT PRIMARY KEY, attempt_count INTEGER NOT NULL, window_started INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS discord_outbox (
 id INTEGER PRIMARY KEY AUTOINCREMENT, event_key TEXT UNIQUE NOT NULL, payload TEXT NOT NULL,
 attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL,
 sent_at INTEGER, last_error TEXT, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);`);

const applicationColumns = new Set(db.prepare("PRAGMA table_info(applications)").all().map(column => column.name));
if (!applicationColumns.has("applicant_age")) db.exec("ALTER TABLE applications ADD COLUMN applicant_age INTEGER NOT NULL DEFAULT 18");
if (!applicationColumns.has("request_id")) db.exec("ALTER TABLE applications ADD COLUMN request_id TEXT");
if (!applicationColumns.has("reviewer_name")) db.exec("ALTER TABLE applications ADD COLUMN reviewer_name TEXT");
db.exec("CREATE UNIQUE INDEX IF NOT EXISTS idx_applications_request_id ON applications(request_id) WHERE request_id IS NOT NULL");
db.exec("CREATE INDEX IF NOT EXISTS idx_discord_outbox_due ON discord_outbox(sent_at,next_attempt_at)");

const sectors = [
 ["admin","الإدارة العليا","قيادة وقواعد العمل"], ["general","الإدارة العامة","المتابعة والإدارة العامة"],
 ["finance","الإدارة المالية","الشؤون المالية والميزانيات"], ["legal","الإدارة القانونية","القوانين والشرعية"],
 ["media","الإدارة الإعلامية","الإعلانات والعلاقات العامة"], ["military","القطاع العسكري","التنظيم والعمليات العسكرية"],
 ["police","قطاع الشرطة","الإنفاذ والسلم العام"], ["traffic","قطاع المرور","أمن وسلامة الطرق"],
 ["intelligence","قطاع الاستخبارات","التحليل والحماية السرية"], ["gangs","قطاع العصابات","تنظيمات القطاعات داخل الدور"]
];
const insertSector = db.prepare("INSERT INTO sectors(id,name,description) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET name=excluded.name");
db.transaction(() => sectors.forEach(sector => insertSector.run(...sector)))();

function audit(actorId, action, sectorId, details) {
  db.prepare("INSERT INTO audit_log(actor_id,action,sector_id,details) VALUES(?,?,?,?)")
    .run(actorId || null, action, sectorId || null, JSON.stringify(details || {}));
}

const bootstrapUsername = process.env.BOOTSTRAP_OWNER_USERNAME;
const bootstrapPassword = process.env.BOOTSTRAP_OWNER_PASSWORD;
if (bootstrapUsername && bootstrapPassword && bootstrapPassword.length >= 12 && Buffer.byteLength(bootstrapPassword, "utf8") <= 72) {
  const exists = db.prepare("SELECT id FROM users WHERE username=?").get(bootstrapUsername);
  if (!exists) {
    db.prepare("INSERT INTO users(username,password_hash,display_name,role) VALUES(?,?,?, 'owner')")
      .run(bootstrapUsername, bcrypt.hashSync(bootstrapPassword, 12), "الأونر الأعلى");
    audit(null, "bootstrap_owner_created", null, {});
  }
}
if (db.prepare("SELECT COUNT(*) AS count FROM users WHERE role='owner' AND active=1").get().count === 0) {
  console.error("لا يوجد حساب أونر نشط.");
  process.exit(1);
}

class SqliteStore extends session.Store {
  constructor(database) { super(); this.db = database; }
  get(sid, callback) {
    try {
      const row = this.db.prepare("SELECT data,expires FROM sessions WHERE sid=?").get(sid);
      if (!row || row.expires <= Date.now()) {
        if (row) this.db.prepare("DELETE FROM sessions WHERE sid=?").run(sid);
        return callback(null, null);
      }
      callback(null, JSON.parse(row.data));
    } catch (error) { callback(error); }
  }
  set(sid, data, callback) {
    try {
      const ttl = data.cookie?.maxAge || 8 * 60 * 60 * 1000;
      this.db.prepare("INSERT INTO sessions(sid,data,expires) VALUES(?,?,?) ON CONFLICT(sid) DO UPDATE SET data=excluded.data,expires=excluded.expires")
        .run(sid, JSON.stringify(data), Date.now() + ttl);
      callback?.(null);
    } catch (error) { callback?.(error); }
  }
  destroy(sid, callback) {
    try { this.db.prepare("DELETE FROM sessions WHERE sid=?").run(sid); callback?.(null); }
    catch (error) { callback?.(error); }
  }
  touch(sid, data, callback) {
    try {
      const ttl = data.cookie?.maxAge || 8 * 60 * 60 * 1000;
      this.db.prepare("UPDATE sessions SET expires=? WHERE sid=?").run(Date.now() + ttl, sid);
      callback?.(null);
    } catch (error) { callback?.(error); }
  }
  destroyAllForUser(userId) {
    const remove = this.db.prepare("DELETE FROM sessions WHERE sid=?");
    for (const row of this.db.prepare("SELECT sid,data FROM sessions").all()) {
      try { if (JSON.parse(row.data)?.user?.id === userId) remove.run(row.sid); } catch {}
    }
  }
  cleanup() { this.db.prepare("DELETE FROM sessions WHERE expires<=?").run(Date.now()); }
}
const sessionStore = new SqliteStore(db);
setInterval(() => sessionStore.cleanup(), 60 * 60 * 1000).unref();

const proxySetting = String(process.env.TRUST_PROXY || "").trim();
const trustedProxies = /^\d+$/.test(proxySetting) ? Number(proxySetting) : proxySetting ? proxySetting.split(",").map(v => v.trim()).filter(Boolean) : false;
app.set("trust proxy", trustedProxies);
app.use(helmet({
  contentSecurityPolicy: { directives: {
    "default-src": ["'self'"], "script-src": ["'self'"], "style-src": ["'self'"],
    "img-src": ["'self'", "data:"], "connect-src": ["'self'"],
    "frame-ancestors": ["'none'"], "base-uri": ["'self'"], "form-action": ["'self'"]
  }},
  hsts: production ? { maxAge: 31536000, includeSubDomains: true, preload: true } : false,
  referrerPolicy: { policy: "no-referrer" }
}));
app.use(express.json({ limit: "64kb" }));
app.use(express.urlencoded({ extended: false, limit: "64kb" }));
app.use(session({
  name: "rmh.sid", secret: process.env.SESSION_SECRET, store: sessionStore,
  resave: false, saveUninitialized: false, rolling: true,
  cookie: { httpOnly: true, secure: production, sameSite: "strict", maxAge: 8 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(__dirname, "public"), { dotfiles: "deny", index: "index.html", maxAge: production ? "1h" : 0 }));

app.use((req, res, next) => {
  if (["GET", "HEAD", "OPTIONS"].includes(req.method)) return next();
  if (req.path === "/api/login" && !req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  if (!req.session.csrfToken || req.get("x-csrf-token") !== req.session.csrfToken) {
    return res.status(403).json({ error: "طلب غير صالح أو انتهت جلسة الحماية" });
  }
  next();
});

function getUser(req) {
  if (!req.session.user) return null;
  const user = db.prepare("SELECT id,username,display_name,role,sector_id,active FROM users WHERE id=?").get(req.session.user.id);
  if (!user || !user.active) { req.session.user = null; return null; }
  req.session.user = user;
  return user;
}
function requireAuth(req, res, next) {
  if (!getUser(req)) return res.status(401).json({ error: "سجّل الدخول أولاً" });
  next();
}
function requireOwner(req, res, next) {
  if (!getUser(req) || getUser(req).role !== "owner") return res.status(403).json({ error: "هذه العملية للأونر الأعلى فقط" });
  next();
}
function requireIntel(req, res, next) {
  const user = getUser(req);
  if (!user) return res.status(401).json({ error: "سجّل الدخول أولاً" });
  if (user.sector_id !== "intelligence" || !["sector_leader", "sector_deputy", "owner"].includes(user.role)) {
    return res.status(403).json({ error: "غير مصرح لك بمنطقة الاستخبارات" });
  }
  if (!db.prepare("SELECT user_id FROM intelligence_sessions WHERE user_id=? AND unlocked_at >= datetime('now','-30 minutes')").get(user.id)) {
    return res.status(403).json({ error: "منطقة الاستخبارات مقفلة" });
  }
  next();
}
function canManageSector(user, sectorId) {
  if (!user) return false;
  if (user.role === "owner") return true;
  return user.sector_id === sectorId && ["sector_leader", "sector_deputy"].includes(user.role);
}
function requireSector(req, res, next) {
  const sectorId = req.params.sectorId || req.body?.sector_id;
  if (sectorId === "intelligence") return requireIntel(req, res, next);
  if (!canManageSector(getUser(req), sectorId)) return res.status(403).json({ error: "لا تملك صلاحية هذا القطاع" });
  next();
}

app.get("/api/csrf", (req, res) => {
  if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString("hex");
  res.json({ csrfToken: req.session.csrfToken });
});
app.get("/api/health", (req, res) => res.set("Cache-Control","no-store").json({ ok:true }));
app.get("/api/me", (req, res) => res.json({ user: getUser(req) }));

function loginRateLimit(username) {
  const key = String(username || "").trim().toLowerCase();
  const now = Date.now();
  const record = db.prepare("SELECT attempt_count,reset_at FROM login_attempts WHERE username_key=?").get(key);
  if (!record || record.reset_at <= now) {
    db.prepare("INSERT INTO login_attempts(username_key,attempt_count,reset_at) VALUES(?,1,?) ON CONFLICT(username_key) DO UPDATE SET attempt_count=1,reset_at=excluded.reset_at")
      .run(key, now + 15 * 60 * 1000);
    return true;
  }
  if (record.attempt_count >= 5) return false;
  db.prepare("UPDATE login_attempts SET attempt_count=attempt_count+1 WHERE username_key=?").run(key);
  return true;
}
setInterval(() => {
  const now = Date.now();
  db.prepare("DELETE FROM login_attempts WHERE reset_at<=?").run(now);
  db.prepare("DELETE FROM intelligence_attempts WHERE reset_at<=?").run(now);
}, 60 * 1000).unref();

app.post("/api/login", (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");
  if (username.length > 80 || password.length > 256) return res.status(400).json({ error: "بيانات الدخول غير صالحة" });
  if (!loginRateLimit(username)) return res.status(429).json({ error: "تم إيقاف المحاولات مؤقتاً" });
  const user = db.prepare("SELECT * FROM users WHERE username=? AND active=1").get(username);
  if (!user || !bcrypt.compareSync(password, user.password_hash)) {
    audit(null, "login_failed", null, { username: username.slice(0, 80) });
    return res.status(401).json({ error: "بيانات الدخول غير صحيحة" });
  }
  req.session.regenerate(error => {
    if (error) return res.status(500).json({ error: "تعذر إنشاء الجلسة" });
    req.session.user = { id:user.id, username:user.username, display_name:user.display_name, role:user.role, sector_id:user.sector_id };
    req.session.csrfToken = crypto.randomBytes(32).toString("hex");
    db.prepare("DELETE FROM login_attempts WHERE username_key=?").run(username.toLowerCase());
    audit(user.id, "login", user.sector_id, {});
    res.json({ user:req.session.user, csrfToken:req.session.csrfToken });
  });
});
app.post("/api/logout", requireAuth, (req, res) => {
  const user = getUser(req);
  audit(user.id, "logout", user.sector_id, {});
  db.prepare("DELETE FROM intelligence_sessions WHERE user_id=?").run(user.id);
  req.session.destroy(() => res.json({ ok:true }));
});
app.post("/api/logout-all", requireAuth, (req, res) => {
  const user = getUser(req);
  sessionStore.destroyAllForUser(user.id);
  db.prepare("DELETE FROM intelligence_sessions WHERE user_id=?").run(user.id);
  audit(user.id, "logout_all_sessions", user.sector_id, {});
  req.session.destroy(() => res.json({ ok:true }));
});
app.post("/api/me/password", requireAuth, (req, res) => {
  const user = getUser(req);
  const currentPassword = String(req.body?.current_password || "");
  const newPassword = String(req.body?.new_password || "");
  const record = db.prepare("SELECT password_hash FROM users WHERE id=?").get(user.id);
  if (!bcrypt.compareSync(currentPassword, record.password_hash)) return res.status(401).json({ error:"كلمة المرور الحالية غير صحيحة" });
  if (newPassword.length < 12 || Buffer.byteLength(newPassword, "utf8") > 72) return res.status(400).json({ error:"كلمة المرور الجديدة يجب أن تكون 12 حرفاً على الأقل ولا تتجاوز 72 بايت" });
  db.prepare("UPDATE users SET password_hash=? WHERE id=?").run(bcrypt.hashSync(newPassword, 12), user.id);
  sessionStore.destroyAllForUser(user.id);
  db.prepare("DELETE FROM intelligence_sessions WHERE user_id=?").run(user.id);
  audit(user.id, "password_changed", user.sector_id, {});
  req.session.destroy(() => res.json({ ok:true }));
});

app.get("/api/sectors", (req, res) => {
  const rows = db.prepare(`
    SELECT s.*, lu.display_name AS leader_name, du.display_name AS deputy_name
    FROM sectors s LEFT JOIN users lu ON lu.id=s.leader_id
    LEFT JOIN users du ON du.id=s.deputy_id ORDER BY s.rowid
  `).all();
  res.json(rows);
});
app.get("/api/sectors/:sectorId/public", (req, res, next) => {
  if (req.params.sectorId === "intelligence") return requireAuth(req, res, () => requireIntel(req, res, next));
  next();
}, (req, res) => {
  const sector = db.prepare(`
    SELECT s.id,s.name,s.description,lu.display_name AS leader_name,du.display_name AS deputy_name
    FROM sectors s LEFT JOIN users lu ON lu.id=s.leader_id AND lu.active=1
    LEFT JOIN users du ON du.id=s.deputy_id AND du.active=1 WHERE s.id=?
  `).get(req.params.sectorId);
  if (!sector) return res.status(404).json({ error:"القطاع غير موجود" });
  const ranks = db.prepare("SELECT name,level FROM ranks WHERE sector_id=? AND active=1 ORDER BY level DESC").all(sector.id);
  const members = db.prepare(`
    SELECT sm.member_name,r.name AS rank_name FROM sector_members sm
    LEFT JOIN ranks r ON r.id=sm.rank_id
    WHERE sm.sector_id=? AND sm.active=1 ORDER BY r.level DESC,sm.member_name
  `).all(sector.id);
  res.json({ ...sector, ranks, members });
});

async function deliverDiscordOutbox(id, url = parseWebhookUrl(process.env.DISCORD_APPLICATIONS_WEBHOOK_URL)) {
  if (!url) return false;
  const row = db.prepare("SELECT id,payload,attempts FROM discord_outbox WHERE id=? AND sent_at IS NULL").get(id);
  if (!row) return true;
  const result = await postWebhook(url.toString(), JSON.parse(row.payload));
  if (result.sent) {
    db.prepare("UPDATE discord_outbox SET sent_at=?,last_error=NULL WHERE id=?").run(Date.now(),id);
    return true;
  }
  const attempts = row.attempts + 1;
  const delayMinutes = Math.min(60, 2 ** Math.min(attempts,6));
  db.prepare("UPDATE discord_outbox SET attempts=?,next_attempt_at=?,last_error=? WHERE id=?")
    .run(attempts,Date.now()+delayMinutes*60*1000,result.reason,id);
  console.error("Discord webhook delivery failed:",result.reason);
  return false;
}
async function enqueueDiscord(eventKey,payload) {
  const url = parseWebhookUrl(process.env.DISCORD_APPLICATIONS_WEBHOOK_URL);
  if (!url) return "not_configured";
  db.prepare("INSERT INTO discord_outbox(event_key,payload,next_attempt_at) VALUES(?,?,?) ON CONFLICT(event_key) DO NOTHING")
    .run(eventKey,JSON.stringify(payload),Date.now());
  const row = db.prepare("SELECT id,sent_at FROM discord_outbox WHERE event_key=?").get(eventKey);
  if (!row.sent_at) await deliverDiscordOutbox(row.id,url);
  return db.prepare("SELECT sent_at FROM discord_outbox WHERE id=?").get(row.id).sent_at ? "sent" : "queued";
}
function requestIdIsValid(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{16,80}$/.test(value);
}
function discordNotificationStatus(eventKey) {
  if (!parseWebhookUrl(process.env.DISCORD_APPLICATIONS_WEBHOOK_URL)) return "not_configured";
  const row = db.prepare("SELECT id,sent_at FROM discord_outbox WHERE event_key=?").get(eventKey);
  return row?.sent_at ? "sent" : "queued";
}
async function retryDiscordOutbox(force = false) {
  const url = parseWebhookUrl(process.env.DISCORD_APPLICATIONS_WEBHOOK_URL);
  if (!url) return {processed:0,sent:0,pending:0};
  const rows = db.prepare(`SELECT id FROM discord_outbox WHERE sent_at IS NULL ${force ? "" : "AND next_attempt_at<=?"} ORDER BY id LIMIT 50`)
    .all(...(force ? [] : [Date.now()]));
  let sent=0;
  for (const row of rows) if (await deliverDiscordOutbox(row.id,url)) sent++;
  return {processed:rows.length,sent,pending:rows.length-sent};
}
setInterval(() => { void retryDiscordOutbox(); },60*1000).unref();

app.post("/api/applications", async (req, res, next) => {
  try {
  const sectorId = String(req.body?.sector_id || "");
  const applicantName = String(req.body?.applicant_name || "").trim();
  const discordName = String(req.body?.discord_name || "").trim();
  const applicantAge = Number(req.body?.applicant_age);
  const answers = req.body?.answers;
  const requestId = req.body?.request_id;
  if (req.body?.website) return res.status(400).json({ error:"تعذر التحقق من الطلب" });
  if (!requestIdIsValid(requestId)) return res.status(400).json({ error:"تعذر التحقق من الطلب. حدّث الصفحة ثم أعد المحاولة" });
  const duplicate = db.prepare("SELECT id FROM applications WHERE request_id=?").get(requestId);
  if (duplicate) return res.json({ ok:true,id:duplicate.id,duplicate:true,notification:discordNotificationStatus(`application:${duplicate.id}:submitted`) });
  if (!db.prepare("SELECT id FROM sectors WHERE id=?").get(sectorId) || !applicantName ||
      applicantName.length > 80 || !Number.isInteger(applicantAge) || applicantAge < 13 || applicantAge > 99 ||
      discordName.length > 80 || !Array.isArray(answers) || answers.length < 1 || answers.length > 20 ||
      answers.some(answer => !String(answer).trim() || String(answer).length > 1500)) {
    return res.status(400).json({ error:"أكمل بيانات التقديم بشكل صحيح" });
  }
  const clientIp = String(req.ip || req.socket.remoteAddress || "unknown");
  const rateKey = crypto.createHmac("sha256",process.env.SESSION_SECRET).update(clientIp).digest("hex");
  const rate = db.prepare(`
    INSERT INTO application_rate_limits(rate_key,attempt_count,window_started) VALUES(?,1,?)
    ON CONFLICT(rate_key) DO UPDATE SET
      attempt_count=CASE WHEN application_rate_limits.window_started < excluded.window_started-600000 THEN 1 ELSE application_rate_limits.attempt_count+1 END,
      window_started=CASE WHEN application_rate_limits.window_started < excluded.window_started-600000 THEN excluded.window_started ELSE application_rate_limits.window_started END
    RETURNING attempt_count
  `).get(rateKey,Date.now());
  if (rate.attempt_count > 3) return res.status(429).json({ error:"حاولت إرسال طلبات كثيرة. أعد المحاولة لاحقاً" });
  const info = db.prepare("INSERT INTO applications(sector_id,applicant_name,applicant_age,discord_name,answers_json,request_id) VALUES(?,?,?,?,?,?)")
    .run(sectorId, applicantName, applicantAge, discordName, JSON.stringify(answers.map(answer => String(answer).trim())),requestId);
  audit(null, "application_submitted", sectorId, { application_id:info.lastInsertRowid });
  const sector = db.prepare("SELECT name FROM sectors WHERE id=?").get(sectorId);
  const notification = await enqueueDiscord(`application:${info.lastInsertRowid}:submitted`,applicationNotification({
    id:info.lastInsertRowid,applicant_name:applicantName,applicant_age:applicantAge,
    discord_name:discordName,answers:answers.map(answer=>String(answer).trim())
  },sector?.name || sectorId));
  res.status(201).json({ ok:true,id:info.lastInsertRowid,notification });
  } catch(error) { next(error); }
});
app.get("/api/sectors/:sectorId/applications", requireAuth, requireSector, (req, res) => {
  const rows = db.prepare("SELECT * FROM applications WHERE sector_id=? ORDER BY id DESC").all(req.params.sectorId);
  res.json(rows.map(row => ({ ...row, answers:JSON.parse(row.answers_json) })));
});
app.post("/api/applications/:id/decision", requireAuth, async (req, res, next) => {
  try {
  const id = Number(req.params.id);
  const row = db.prepare("SELECT * FROM applications WHERE id=?").get(id);
  if (!row || !canManageSector(getUser(req), row.sector_id)) return res.status(403).json({ error:"لا تملك صلاحية مراجعة هذا الطلب" });
  const decision = req.body?.decision;
  const note = String(req.body?.note || "").trim().slice(0,1000);
  if (!["accepted","rejected"].includes(decision)) return res.status(400).json({ error:"قرار غير صالح" });
  if (row.status !== "pending") return res.status(409).json({ error:"تم اتخاذ قرار بشأن هذا الطلب مسبقاً" });
  const actor = getUser(req);
  const updated = db.prepare("UPDATE applications SET status=?,reviewed_by=?,reviewer_name=?,review_note=? WHERE id=? AND status='pending'")
    .run(decision,actor.id,actor.display_name || actor.username,note,id);
  if (!updated.changes) return res.status(409).json({ error:"تم اتخاذ قرار بشأن هذا الطلب مسبقاً" });
  audit(actor.id, "application_decision", row.sector_id, { application_id:id, decision });
  const sector = db.prepare("SELECT name FROM sectors WHERE id=?").get(row.sector_id);
  const notification = await enqueueDiscord(`application:${id}:${decision}`,{embeds:[decisionEmbed({
    id,applicant_name:row.applicant_name,applicant_age:row.applicant_age,
    reviewer_name:actor.display_name || actor.username,review_note:note
  },sector?.name || row.sector_id,decision)],allowed_mentions:{parse:[]}});
  res.json({ ok:true,notification });
  } catch(error) { next(error); }
});

app.get("/api/sectors/:sectorId/details", requireAuth, requireSector, (req, res) => {
  const sectorId = req.params.sectorId;
  const sector = db.prepare(`
    SELECT s.*,lu.display_name AS leader_name,du.display_name AS deputy_name
    FROM sectors s LEFT JOIN users lu ON lu.id=s.leader_id
    LEFT JOIN users du ON du.id=s.deputy_id WHERE s.id=?
  `).get(sectorId);
  const ranks = db.prepare("SELECT * FROM ranks WHERE sector_id=? AND active=1 ORDER BY level DESC,name").all(sectorId);
  const members = db.prepare(`
    SELECT sm.*,r.name AS rank_name,u.username FROM sector_members sm
    LEFT JOIN ranks r ON r.id=sm.rank_id LEFT JOIN users u ON u.id=sm.user_id
    WHERE sm.sector_id=? ORDER BY sm.joined_at DESC
  `).all(sectorId);
  res.json({
    sector, ranks, members,
    promotions: db.prepare("SELECT * FROM promotions WHERE sector_id=? ORDER BY id DESC LIMIT 100").all(sectorId),
    violations: db.prepare("SELECT * FROM violations WHERE sector_id=? ORDER BY id DESC LIMIT 100").all(sectorId),
    reports: db.prepare("SELECT * FROM sector_reports WHERE sector_id=? ORDER BY id DESC LIMIT 100").all(sectorId),
    activity: db.prepare("SELECT * FROM sector_activity WHERE sector_id=? ORDER BY id DESC LIMIT 100").all(sectorId)
  });
});
app.post("/api/sectors/:sectorId/reports", requireAuth, requireSector, (req, res) => {
  const title = String(req.body?.title || "").trim();
  const details = String(req.body?.details || "").trim();
  if (!title || title.length > 120 || !details || details.length > 3000) {
    return res.status(400).json({ error:"أدخل عنوان التقرير وتفاصيله بشكل صحيح" });
  }
  const actor = getUser(req);
  const result = db.prepare("INSERT INTO sector_reports(sector_id,title,details,actor_id) VALUES(?,?,?,?)")
    .run(req.params.sectorId,title,details,actor.id);
  db.prepare("INSERT INTO sector_activity(sector_id,actor_id,action,details) VALUES(?,?,?,?)")
    .run(req.params.sectorId,actor.id,"report_created",JSON.stringify({ report_id:result.lastInsertRowid }));
  audit(actor.id,"sector_report_created",req.params.sectorId,{ report_id:result.lastInsertRowid });
  res.status(201).json({ ok:true,id:result.lastInsertRowid });
});
app.post("/api/sectors/:sectorId/reports/:id/status", requireAuth, requireSector, (req, res) => {
  const status = req.body?.status;
  if (!["open","closed"].includes(status)) return res.status(400).json({ error:"حالة التقرير غير صالحة" });
  const result = db.prepare("UPDATE sector_reports SET status=? WHERE id=? AND sector_id=?")
    .run(status,Number(req.params.id),req.params.sectorId);
  if (!result.changes) return res.status(404).json({ error:"التقرير غير موجود" });
  const actor = getUser(req);
  audit(actor.id,"sector_report_status_changed",req.params.sectorId,{ report_id:Number(req.params.id),status });
  res.json({ ok:true });
});

app.post("/api/sectors/:sectorId/ranks", requireAuth, requireSector, (req, res) => {
  const name = String(req.body?.name || "").trim().slice(0,80);
  const level = Number(req.body?.level);
  if (!name || !Number.isInteger(level) || level < 1 || level > 100) return res.status(400).json({ error:"بيانات الرتبة غير صالحة" });
  try {
    const info = db.prepare("INSERT INTO ranks(sector_id,name,level) VALUES(?,?,?)").run(req.params.sectorId,name,level);
    audit(getUser(req).id, "rank_created", req.params.sectorId, { rank_id:info.lastInsertRowid });
    res.status(201).json({ ok:true, id:info.lastInsertRowid });
  } catch { res.status(409).json({ error:"الرتبة موجودة مسبقاً" }); }
});
app.put("/api/sectors/:sectorId/ranks/:id", requireAuth, requireSector, (req, res) => {
  const name = String(req.body?.name || "").trim().slice(0,80);
  const level = Number(req.body?.level);
  if (!name || !Number.isInteger(level) || level < 1 || level > 100) return res.status(400).json({ error:"بيانات الرتبة غير صالحة" });
  const rank = db.prepare("SELECT id FROM ranks WHERE id=? AND sector_id=? AND active=1").get(Number(req.params.id),req.params.sectorId);
  if (!rank) return res.status(404).json({ error:"الرتبة غير موجودة" });
  db.prepare("UPDATE ranks SET name=?,level=? WHERE id=?").run(name,level,rank.id);
  audit(getUser(req).id, "rank_updated", req.params.sectorId, { rank_id:rank.id });
  res.json({ ok:true });
});
app.delete("/api/sectors/:sectorId/ranks/:id", requireAuth, requireSector, (req, res) => {
  const rank = db.prepare("SELECT id FROM ranks WHERE id=? AND sector_id=? AND active=1").get(Number(req.params.id),req.params.sectorId);
  if (!rank) return res.status(404).json({ error:"الرتبة غير موجودة" });
  db.prepare("UPDATE sector_members SET rank_id=NULL WHERE rank_id=?").run(rank.id);
  db.prepare("UPDATE ranks SET active=0 WHERE id=?").run(rank.id);
  audit(getUser(req).id, "rank_deleted", req.params.sectorId, { rank_id:rank.id });
  res.json({ ok:true });
});
app.post("/api/sectors/:sectorId/members", requireAuth, requireSector, (req, res) => {
  const memberName = String(req.body?.member_name || "").trim().slice(0,80);
  const rankId = req.body?.rank_id == null ? null : Number(req.body.rank_id);
  const userId = req.body?.user_id == null ? null : Number(req.body.user_id);
  if (!memberName) return res.status(400).json({ error:"اسم العضو مطلوب" });
  if (rankId !== null && !db.prepare("SELECT id FROM ranks WHERE id=? AND sector_id=? AND active=1").get(rankId,req.params.sectorId)) return res.status(400).json({ error:"رتبة غير صالحة" });
  if (userId !== null && !db.prepare("SELECT id FROM users WHERE id=?").get(userId)) return res.status(400).json({ error:"حساب العضو غير موجود" });
  const info = db.prepare("INSERT INTO sector_members(sector_id,user_id,member_name,rank_id) VALUES(?,?,?,?)")
    .run(req.params.sectorId,userId,memberName,rankId);
  audit(getUser(req).id, "member_added", req.params.sectorId, { member_id:info.lastInsertRowid });
  res.status(201).json({ ok:true, id:info.lastInsertRowid });
});
app.delete("/api/sectors/:sectorId/members/:id", requireAuth, requireSector, (req, res) => {
  const member = db.prepare("SELECT id FROM sector_members WHERE id=? AND sector_id=?").get(Number(req.params.id),req.params.sectorId);
  if (!member) return res.status(404).json({ error:"العضو غير موجود" });
  db.prepare("UPDATE sector_members SET active=0 WHERE id=?").run(member.id);
  audit(getUser(req).id, "member_removed", req.params.sectorId, { member_id:member.id });
  res.json({ ok:true });
});
app.post("/api/sectors/:sectorId/members/:id/promote", requireAuth, requireSector, (req, res) => {
  const member = db.prepare("SELECT * FROM sector_members WHERE id=? AND sector_id=?").get(Number(req.params.id),req.params.sectorId);
  const rank = db.prepare("SELECT * FROM ranks WHERE id=? AND sector_id=? AND active=1").get(Number(req.body?.rank_id),req.params.sectorId);
  if (!member || !rank) return res.status(404).json({ error:"العضو أو الرتبة غير موجودة" });
  db.prepare("UPDATE sector_members SET rank_id=? WHERE id=?").run(rank.id,member.id);
  db.prepare("INSERT INTO promotions(sector_id,member_id,rank_id,actor_id,note) VALUES(?,?,?,?,?)")
    .run(req.params.sectorId,member.id,rank.id,getUser(req).id,String(req.body?.note || "").slice(0,1000));
  audit(getUser(req).id, "member_promoted", req.params.sectorId, { member_id:member.id, rank_id:rank.id });
  res.json({ ok:true });
});
app.post("/api/sectors/:sectorId/members/:id/violation", requireAuth, requireSector, (req, res) => {
  const member = db.prepare("SELECT id FROM sector_members WHERE id=? AND sector_id=?").get(Number(req.params.id),req.params.sectorId);
  const reason = String(req.body?.reason || "").trim().slice(0,1500);
  if (!member) return res.status(404).json({ error:"العضو غير موجود" });
  if (!reason) return res.status(400).json({ error:"سبب المخالفة مطلوب" });
  db.prepare("INSERT INTO violations(sector_id,member_id,reason,actor_id) VALUES(?,?,?,?)")
    .run(req.params.sectorId,member.id,reason,getUser(req).id);
  audit(getUser(req).id, "violation_recorded", req.params.sectorId, { member_id:member.id });
  res.status(201).json({ ok:true });
});

function vaultBalance(sectorId) {
  return db.prepare(`
    SELECT COALESCE(SUM(CASE WHEN kind='deposit' AND status='posted' THEN amount
      WHEN kind='withdrawal' AND status='posted' THEN -amount ELSE 0 END),0) AS balance
    FROM vault_ledger WHERE sector_id=?
  `).get(sectorId).balance;
}
app.get("/api/sectors/:sectorId/vault", requireAuth, requireSector, (req, res) => {
  const sectorId = req.params.sectorId;
  const transactions = db.prepare("SELECT * FROM vault_ledger WHERE sector_id=? ORDER BY id DESC LIMIT 100").all(sectorId)
    .map(tx => ({ ...tx, approvals:db.prepare("SELECT approver_id,decision FROM withdrawal_approvals WHERE transaction_id=?").all(tx.id) }));
  res.json({ balance:vaultBalance(sectorId), transactions });
});
app.post("/api/sectors/:sectorId/vault/deposit", requireAuth, requireSector, (req, res) => {
  const amount = Number(req.body?.amount);
  const reason = String(req.body?.reason || "").trim().slice(0,500);
  if (!Number.isSafeInteger(amount) || amount <= 0 || !reason) return res.status(400).json({ error:"أدخل مبلغاً صحيحاً وسبب الإيداع" });
  const info = db.prepare("INSERT INTO vault_ledger(sector_id,kind,amount,reason,created_by,status,posted_by) VALUES(?,'deposit',?,?,?,'posted',?)")
    .run(req.params.sectorId,amount,reason,getUser(req).id,getUser(req).id);
  audit(getUser(req).id, "vault_deposit", req.params.sectorId, { transaction_id:info.lastInsertRowid, amount });
  res.status(201).json({ ok:true, id:info.lastInsertRowid });
});
app.post("/api/sectors/:sectorId/vault/withdrawals", requireAuth, requireSector, (req, res) => {
  const amount = Number(req.body?.amount);
  const reason = String(req.body?.reason || "").trim().slice(0,500);
  if (!Number.isSafeInteger(amount) || amount <= 0 || !reason) return res.status(400).json({ error:"أدخل مبلغاً صحيحاً وسبب السحب" });
  if (amount > vaultBalance(req.params.sectorId)) return res.status(409).json({ error:"الرصيد غير كافٍ" });
  const result = db.prepare("INSERT INTO vault_ledger(sector_id,kind,amount,reason,created_by,status) VALUES(?,'withdrawal',?,?,?,'pending')")
    .run(req.params.sectorId,amount,reason,getUser(req).id);
  audit(getUser(req).id, "vault_withdrawal_requested", req.params.sectorId, { transaction_id:result.lastInsertRowid, amount });
  res.status(201).json({ ok:true, id:result.lastInsertRowid });
});

app.post("/api/sectors/:sectorId/vault/withdrawals/:id/approve", requireAuth, requireSector, (req, res) => {
  const user = getUser(req);
  const sectorId = req.params.sectorId;
  const tx = db.prepare("SELECT * FROM vault_ledger WHERE id=? AND sector_id=? AND kind='withdrawal'").get(Number(req.params.id),sectorId);
  if (!tx || tx.status !== "pending") return res.status(404).json({ error:"طلب السحب غير موجود أو مغلق" });
  const leadership = db.prepare("SELECT leader_id,deputy_id FROM sectors WHERE id=?").get(sectorId);
  if (user.sector_id !== sectorId || !(
    (user.id === leadership?.leader_id && user.role === "sector_leader") ||
    (user.id === leadership?.deputy_id && user.role === "sector_deputy")
  )) return res.status(403).json({ error:"الموافق يجب أن يكون قائد القطاع أو نائبه" });
  if (db.prepare("SELECT id FROM withdrawal_approvals WHERE transaction_id=? AND approver_id=?").get(tx.id,user.id)) {
    return res.status(409).json({ error:"سجلت موافقة مسبقاً" });
  }
  db.transaction(() => {
    db.prepare("INSERT INTO withdrawal_approvals(transaction_id,approver_id,decision) VALUES(?,?,'approve')").run(tx.id,user.id);
    const approvals = db.prepare(`
      SELECT u.role FROM withdrawal_approvals wa JOIN users u ON u.id=wa.approver_id
      WHERE wa.transaction_id=? AND wa.decision='approve' AND u.active=1 AND u.sector_id=?
    `).all(tx.id,sectorId);
    if (approvals.some(a => a.role === "sector_leader") && approvals.some(a => a.role === "sector_deputy")) {
      if (vaultBalance(sectorId) < tx.amount) db.prepare("UPDATE vault_ledger SET status='rejected' WHERE id=?").run(tx.id);
      else db.prepare("UPDATE vault_ledger SET status='posted',posted_by=? WHERE id=? AND status='pending'").run(user.id,tx.id);
    }
  })();
  const refreshed = db.prepare("SELECT status FROM vault_ledger WHERE id=?").get(tx.id);
  audit(user.id, "vault_withdrawal_approval", sectorId, { transaction_id:tx.id, status:refreshed.status });
  res.json({ ok:true, status:refreshed.status });
});
app.post("/api/sectors/:sectorId/vault/withdrawals/:id/reject", requireAuth, requireSector, (req, res) => {
  const user = getUser(req);
  const sectorId = req.params.sectorId;
  const tx = db.prepare("SELECT * FROM vault_ledger WHERE id=? AND sector_id=? AND kind='withdrawal' AND status='pending'")
    .get(Number(req.params.id),sectorId);
  if (!tx) return res.status(404).json({ error:"طلب السحب غير موجود" });
  if (tx.created_by === user.id) return res.status(403).json({ error:"لا يمكنك رفض طلب أنشأته" });
  const leadership = db.prepare("SELECT leader_id,deputy_id FROM sectors WHERE id=?").get(sectorId);
  if (user.sector_id !== sectorId || !(
    (user.id === leadership?.leader_id && user.role === "sector_leader") ||
    (user.id === leadership?.deputy_id && user.role === "sector_deputy")
  )) return res.status(403).json({ error:"المراجع يجب أن يكون قائد القطاع أو نائبه" });
  db.transaction(() => {
    db.prepare("INSERT INTO withdrawal_approvals(transaction_id,approver_id,decision) VALUES(?,?,'reject')").run(tx.id,user.id);
    db.prepare("UPDATE vault_ledger SET status='rejected' WHERE id=?").run(tx.id);
  })();
  audit(user.id, "vault_withdrawal_rejected", sectorId, { transaction_id:tx.id });
  res.json({ ok:true, status:"rejected" });
});

app.post("/api/intelligence/unlock", requireAuth, (req, res) => {
  const user = getUser(req);
  if (user.sector_id !== "intelligence" || !["sector_leader","sector_deputy"].includes(user.role)) return res.status(403).json({ error:"غير مصرح لك بتشغيل الاستخبارات" });
  const now = Date.now();
  const attempts = db.prepare("SELECT attempt_count,reset_at FROM intelligence_attempts WHERE user_id=?").get(user.id);
  if (attempts && attempts.reset_at > now && attempts.attempt_count >= 5) return res.status(429).json({ error:"تم إيقاف محاولات فتح الاستخبارات مؤقتاً" });
  const supplied = Buffer.from(String(req.body?.code || ""));
  const expected = Buffer.from(process.env.INTELLIGENCE_ACCESS_CODE);
  if (supplied.length !== expected.length || !crypto.timingSafeEqual(supplied,expected)) {
    db.prepare(`
      INSERT INTO intelligence_attempts(user_id,attempt_count,reset_at) VALUES(?,1,?)
      ON CONFLICT(user_id) DO UPDATE SET
        attempt_count=CASE WHEN intelligence_attempts.reset_at<=? THEN 1 ELSE intelligence_attempts.attempt_count+1 END,
        reset_at=CASE WHEN intelligence_attempts.reset_at<=? THEN excluded.reset_at ELSE intelligence_attempts.reset_at END
    `).run(user.id,now + 15*60*1000,now,now);
    audit(user.id, "intelligence_unlock_failed", "intelligence", {});
    return res.status(401).json({ error:"رمز الدخول غير صحيح" });
  }
  db.prepare("DELETE FROM intelligence_attempts WHERE user_id=?").run(user.id);
  db.prepare("INSERT INTO intelligence_sessions(user_id) VALUES(?) ON CONFLICT(user_id) DO UPDATE SET unlocked_at=CURRENT_TIMESTAMP").run(user.id);
  audit(user.id, "intelligence_unlocked", "intelligence", {});
  res.json({ ok:true });
});
app.post("/api/intelligence/revoke", requireAuth, requireIntel, (req, res) => {
  const target = db.prepare("SELECT id,sector_id FROM users WHERE id=?").get(Number(req.body?.user_id));
  if (!target || target.sector_id !== "intelligence") return res.status(404).json({ error:"المستخدم غير موجود في الاستخبارات" });
  db.transaction(() => {
    db.prepare("DELETE FROM intelligence_sessions WHERE user_id=?").run(target.id);
    db.prepare("UPDATE users SET active=0 WHERE id=? AND sector_id='intelligence'").run(target.id);
  })();
  sessionStore.destroyAllForUser(target.id);
  audit(getUser(req).id, "intelligence_member_revoked", "intelligence", { user_id:target.id });
  res.json({ ok:true });
});
app.get("/api/intelligence/search", requireAuth, requireIntel, (req, res) => {
  const query = String(req.query.q || "").trim().slice(0,80);
  if (query.length < 2) return res.status(400).json({ error:"اكتب حرفين على الأقل" });
  const pattern = `%${query}%`;
  const users = db.prepare("SELECT id,username,display_name,role,sector_id,active,created_at FROM users WHERE username LIKE ? OR display_name LIKE ? LIMIT 50").all(pattern,pattern);
  const applications = db.prepare("SELECT id,applicant_name,sector_id,status,created_at FROM applications WHERE applicant_name LIKE ? LIMIT 50").all(pattern);
  audit(getUser(req).id, "intelligence_search", "intelligence", { users_found:users.length, applications_found:applications.length });
  res.json({ users, applications });
});

app.get("/api/owner/users", requireAuth, requireOwner, (req, res) => {
  res.json(db.prepare("SELECT id,username,display_name,role,sector_id,active,created_at FROM users ORDER BY id DESC").all());
});
app.get("/api/owner/dashboard", requireAuth, requireOwner, (req, res) => {
  const counts = db.prepare(`
    SELECT
      (SELECT COUNT(*) FROM users WHERE active=1) AS active_users,
      (SELECT COUNT(*) FROM sectors) AS sectors,
      (SELECT COUNT(*) FROM applications) AS applications,
      (SELECT COUNT(*) FROM applications WHERE status='pending') AS pending_applications,
      (SELECT COUNT(*) FROM sector_reports WHERE status='open') AS open_reports,
      (SELECT COUNT(*) FROM vault_ledger WHERE kind='withdrawal' AND status='pending') AS pending_withdrawals,
      (SELECT COUNT(*) FROM discord_outbox WHERE sent_at IS NULL) AS pending_discord
  `).get();
  res.set("Cache-Control","no-store").json(counts);
});
app.post("/api/owner/users", requireAuth, requireOwner, (req, res) => {
  const username = String(req.body?.username || "").trim().slice(0,80);
  const password = String(req.body?.password || "");
  const displayName = String(req.body?.display_name || "").trim().slice(0,80);
  const role = req.body?.role;
  const sectorId = req.body?.sector_id || null;
  if (!username || !displayName || password.length < 12 || Buffer.byteLength(password,"utf8") > 72 ||
      !["owner","sector_leader","sector_deputy","member"].includes(role)) return res.status(400).json({ error:"تحقق من بيانات الحساب وكلمة المرور" });
  if (role !== "owner" && !db.prepare("SELECT id FROM sectors WHERE id=?").get(sectorId)) return res.status(400).json({ error:"قطاع غير صالح" });
  if (["sector_leader","sector_deputy"].includes(role)) {
    const column = role === "sector_leader" ? "leader_id" : "deputy_id";
    if (db.prepare(`SELECT ${column} AS id FROM sectors WHERE id=?`).get(sectorId)?.id) return res.status(409).json({ error:"القطاع لديه قائد أو نائب معيّن بالفعل" });
  }
  try {
    const info = db.transaction(() => {
      const result = db.prepare("INSERT INTO users(username,password_hash,display_name,role,sector_id) VALUES(?,?,?,?,?)")
        .run(username,bcrypt.hashSync(password,12),displayName,role,role === "owner" ? null : sectorId);
      if (role === "sector_leader") db.prepare("UPDATE sectors SET leader_id=? WHERE id=?").run(result.lastInsertRowid,sectorId);
      if (role === "sector_deputy") db.prepare("UPDATE sectors SET deputy_id=? WHERE id=?").run(result.lastInsertRowid,sectorId);
      return result;
    })();
    audit(getUser(req).id, "user_created", role === "owner" ? null : sectorId, { new_user_id:info.lastInsertRowid, role });
    res.status(201).json({ ok:true, id:info.lastInsertRowid });
  } catch (error) {
    if (String(error.message).includes("UNIQUE")) return res.status(409).json({ error:"اسم المستخدم مستخدم مسبقاً" });
    throw error;
  }
});

app.post("/api/owner/users/:id/status", requireAuth, requireOwner, (req, res) => {
  const id = Number(req.params.id);
  const active = req.body?.active === true ? 1 : 0;
  const target = db.prepare("SELECT id,role FROM users WHERE id=?").get(id);
  if (!target) return res.status(404).json({ error:"الحساب غير موجود" });
  if (target.role === "owner" && active === 0) return res.status(403).json({ error:"لا يمكن تعطيل الأونر الأعلى" });
  db.prepare("UPDATE users SET active=? WHERE id=?").run(active,id);
  if (!active) {
    sessionStore.destroyAllForUser(id);
    db.prepare("DELETE FROM intelligence_sessions WHERE user_id=?").run(id);
  }
  audit(getUser(req).id, active ? "user_enabled" : "user_disabled", null, { target_user_id:id });
  res.json({ ok:true });
});
app.post("/api/owner/users/:id/password", requireAuth, requireOwner, (req, res) => {
  const password = String(req.body?.password || "");
  const target = db.prepare("SELECT id FROM users WHERE id=?").get(Number(req.params.id));
  if (!target) return res.status(404).json({ error:"الحساب غير موجود" });
  if (password.length < 12 || Buffer.byteLength(password,"utf8") > 72) return res.status(400).json({ error:"كلمة المرور يجب أن تكون 12 حرفاً على الأقل ولا تتجاوز 72 بايت" });
  db.prepare("UPDATE users SET password_hash=? WHERE id=?").run(bcrypt.hashSync(password,12),target.id);
  sessionStore.destroyAllForUser(target.id);
  audit(getUser(req).id, "password_changed", null, { target_user_id:target.id });
  res.json({ ok:true });
});

app.put("/api/owner/sectors/:sectorId/leadership", requireAuth, requireOwner, (req, res) => {
  const sectorId = req.params.sectorId;
  const leaderId = req.body?.leader_id == null ? null : Number(req.body.leader_id);
  const deputyId = req.body?.deputy_id == null ? null : Number(req.body.deputy_id);
  if (!db.prepare("SELECT id FROM sectors WHERE id=?").get(sectorId)) return res.status(404).json({ error:"القطاع غير موجود" });
  if (leaderId !== null && leaderId === deputyId) return res.status(400).json({ error:"القائد والنائب يجب أن يكونا حسابين مختلفين" });
  for (const [id] of [[leaderId],[deputyId]]) {
    if (id !== null) {
      const user = db.prepare("SELECT id,active FROM users WHERE id=? AND sector_id=?").get(id,sectorId);
      if (!user || !user.active) return res.status(400).json({ error:"عضو القيادة غير صالح لهذا القطاع" });
    }
  }
  db.transaction(() => {
    const prior = db.prepare("SELECT leader_id,deputy_id FROM sectors WHERE id=?").get(sectorId);
    for (const previousId of [prior.leader_id,prior.deputy_id]) {
      if (previousId !== null && previousId !== leaderId && previousId !== deputyId) {
        db.prepare("UPDATE users SET role='member' WHERE id=? AND role IN ('sector_leader','sector_deputy')").run(previousId);
      }
    }
    db.prepare("UPDATE sectors SET leader_id=?,deputy_id=? WHERE id=?").run(leaderId,deputyId,sectorId);
    if (leaderId !== null) db.prepare("UPDATE users SET role='sector_leader',sector_id=? WHERE id=?").run(sectorId,leaderId);
    if (deputyId !== null) db.prepare("UPDATE users SET role='sector_deputy',sector_id=? WHERE id=?").run(sectorId,deputyId);
  })();
  audit(getUser(req).id, "sector_leadership_updated", sectorId, { leader_id:leaderId, deputy_id:deputyId });
  res.json({ ok:true });
});

app.get("/api/owner/audit", requireAuth, requireOwner, (req, res) => {
  res.json(db.prepare("SELECT * FROM audit_log ORDER BY id DESC LIMIT 500").all());
});
app.post("/api/owner/discord/retry", requireAuth, requireOwner, async (req, res, next) => {
  try {
    if (!parseWebhookUrl(process.env.DISCORD_APPLICATIONS_WEBHOOK_URL)) return res.status(400).json({error:"Webhook غير مضبوط أو رابطه غير صالح"});
    res.json(await retryDiscordOutbox(true));
  } catch(error) { next(error); }
});
app.post("/api/owner/backup", requireAuth, requireOwner, async (req, res) => {
  const backupDir = path.join(path.dirname(dbFile),"backups");
  fs.mkdirSync(backupDir,{ recursive:true, mode:0o700 });
  fs.chmodSync(backupDir,0o700);
  const backupPath = path.join(backupDir,`rmh-${new Date().toISOString().replace(/[:.]/g,"-")}.sqlite`);
  try {
    await db.backup(backupPath);
    fs.chmodSync(backupPath,0o600);
    audit(getUser(req).id, "database_backup_created", null, { backup_name:path.basename(backupPath) });
    res.status(201).json({ ok:true, backup:path.basename(backupPath) });
  } catch { res.status(500).json({ error:"تعذر إنشاء النسخة الاحتياطية" }); }
});

app.use((error, req, res, next) => {
  audit(getUser(req)?.id || null, "server_error", null, { method:req.method, path:req.path });
  res.status(500).json({ error:"حدث خطأ داخلي" });
});
app.get("*", (req, res) => res.sendFile(path.join(__dirname,"public","index.html")));

if (require.main === module) app.listen(PORT, () => console.log(`RMH RP portal running on port ${PORT}`));
module.exports = { app, db, sessionStore };
