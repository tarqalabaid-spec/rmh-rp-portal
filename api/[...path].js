const crypto = require("node:crypto");
const { neon } = require("@neondatabase/serverless");
const bcrypt = require("bcryptjs");
const { parseWebhookUrl,applicationNotification,decisionEmbed,postWebhook } = require("../lib/discord");

const SESSION_COOKIE = "rmh.sid";
const SESSION_TTL_MS = 8 * 60 * 60 * 1000;
const sectors = [
  ["admin","الإدارة العليا","قيادة وقواعد العمل"], ["general","الإدارة العامة","المتابعة والإدارة العامة"],
  ["finance","الإدارة المالية","الشؤون المالية والميزانيات"], ["legal","الإدارة القانونية","القوانين والشرعية"],
  ["media","الإدارة الإعلامية","الإعلانات والعلاقات العامة"], ["military","القطاع العسكري","التنظيم والعمليات العسكرية"],
  ["police","قطاع الشرطة","الإنفاذ والسلم العام"], ["traffic","قطاع المرور","أمن وسلامة الطرق"],
  ["intelligence","قطاع الاستخبارات","التحليل والحماية السرية"], ["gangs","قطاع العصابات","تنظيمات القطاعات داخل الدور"]
];
let database;
let schemaPromise;

function getDb() {
  if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is not configured");
  if (!database) database = neon(process.env.DATABASE_URL);
  return database;
}
async function query(text, params = []) {
  return getDb().query(text, params);
}
async function ensureSchema() {
  if (!schemaPromise) schemaPromise = (async () => {
    const ddl = [
      `CREATE TABLE IF NOT EXISTS users (id BIGSERIAL PRIMARY KEY,username TEXT UNIQUE NOT NULL,password_hash TEXT NOT NULL,display_name TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('owner','sector_leader','sector_deputy','member')),sector_id TEXT,active BOOLEAN NOT NULL DEFAULT TRUE,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
      `CREATE TABLE IF NOT EXISTS sectors (id TEXT PRIMARY KEY,name TEXT NOT NULL,description TEXT NOT NULL DEFAULT '',leader_id BIGINT REFERENCES users(id),deputy_id BIGINT REFERENCES users(id))`,
      `CREATE TABLE IF NOT EXISTS applications (id BIGSERIAL PRIMARY KEY,sector_id TEXT NOT NULL REFERENCES sectors(id),applicant_name TEXT NOT NULL,applicant_age SMALLINT NOT NULL CHECK(applicant_age BETWEEN 13 AND 99),discord_name TEXT,answers_json JSONB NOT NULL,status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','accepted','rejected')),reviewed_by BIGINT REFERENCES users(id),reviewer_name TEXT,review_note TEXT,request_id TEXT NOT NULL UNIQUE,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
      `CREATE TABLE IF NOT EXISTS ranks (id BIGSERIAL PRIMARY KEY,sector_id TEXT NOT NULL REFERENCES sectors(id),name TEXT NOT NULL,level INTEGER NOT NULL DEFAULT 1,active BOOLEAN NOT NULL DEFAULT TRUE,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),UNIQUE(sector_id,name))`,
      `CREATE TABLE IF NOT EXISTS sector_members (id BIGSERIAL PRIMARY KEY,sector_id TEXT NOT NULL REFERENCES sectors(id),user_id BIGINT REFERENCES users(id),member_name TEXT NOT NULL,rank_id BIGINT REFERENCES ranks(id),active BOOLEAN NOT NULL DEFAULT TRUE,joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
      `CREATE TABLE IF NOT EXISTS promotions (id BIGSERIAL PRIMARY KEY,sector_id TEXT NOT NULL REFERENCES sectors(id),member_id BIGINT NOT NULL REFERENCES sector_members(id),rank_id BIGINT NOT NULL REFERENCES ranks(id),actor_id BIGINT REFERENCES users(id),note TEXT NOT NULL DEFAULT '',created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
      `CREATE TABLE IF NOT EXISTS violations (id BIGSERIAL PRIMARY KEY,sector_id TEXT NOT NULL REFERENCES sectors(id),member_id BIGINT NOT NULL REFERENCES sector_members(id),reason TEXT NOT NULL,actor_id BIGINT REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
      `CREATE TABLE IF NOT EXISTS sector_reports (id BIGSERIAL PRIMARY KEY,sector_id TEXT NOT NULL REFERENCES sectors(id),title TEXT NOT NULL,details TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'open' CHECK(status IN ('open','closed')),actor_id BIGINT REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
      `CREATE TABLE IF NOT EXISTS sector_activity (id BIGSERIAL PRIMARY KEY,sector_id TEXT NOT NULL REFERENCES sectors(id),actor_id BIGINT REFERENCES users(id),action TEXT NOT NULL,details JSONB NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
      `CREATE TABLE IF NOT EXISTS vault_ledger (id BIGSERIAL PRIMARY KEY,sector_id TEXT NOT NULL REFERENCES sectors(id),kind TEXT NOT NULL CHECK(kind IN ('deposit','withdrawal')),amount BIGINT NOT NULL CHECK(amount > 0),reason TEXT NOT NULL,created_by BIGINT NOT NULL REFERENCES users(id),status TEXT NOT NULL DEFAULT 'posted' CHECK(status IN ('posted','pending','rejected')),posted_by BIGINT REFERENCES users(id),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
      `CREATE TABLE IF NOT EXISTS withdrawal_approvals (id BIGSERIAL PRIMARY KEY,transaction_id BIGINT NOT NULL REFERENCES vault_ledger(id),approver_id BIGINT NOT NULL REFERENCES users(id),decision TEXT NOT NULL CHECK(decision IN ('approve','reject')),created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),UNIQUE(transaction_id,approver_id))`,
      `CREATE TABLE IF NOT EXISTS audit_log (id BIGSERIAL PRIMARY KEY,actor_id BIGINT REFERENCES users(id),action TEXT NOT NULL,sector_id TEXT,details JSONB NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
      `CREATE TABLE IF NOT EXISTS intelligence_sessions (user_id BIGINT PRIMARY KEY REFERENCES users(id),unlocked_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`,
      `CREATE TABLE IF NOT EXISTS sessions (sid TEXT PRIMARY KEY,data JSONB NOT NULL,expires BIGINT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS login_attempts (username_key TEXT PRIMARY KEY,attempt_count INTEGER NOT NULL,reset_at BIGINT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS intelligence_attempts (user_id BIGINT PRIMARY KEY REFERENCES users(id),attempt_count INTEGER NOT NULL,reset_at BIGINT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS application_rate_limits (rate_key TEXT PRIMARY KEY,attempt_count INTEGER NOT NULL,window_started BIGINT NOT NULL)`,
      `CREATE TABLE IF NOT EXISTS discord_outbox (id BIGSERIAL PRIMARY KEY,event_key TEXT UNIQUE NOT NULL,payload JSONB NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),sent_at TIMESTAMPTZ,last_error TEXT,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW())`
    ];
    const sql=getDb();
    await sql.transaction(ddl.map(statement=>sql.query(statement)));
    const sectorValues=sectors.map((_,index)=>`($${index*3+1},$${index*3+2},$${index*3+3})`).join(",");
    await query(`INSERT INTO sectors(id,name,description) VALUES${sectorValues} ON CONFLICT(id) DO UPDATE SET name=EXCLUDED.name`,sectors.flat());
    await query(`
      CREATE OR REPLACE FUNCTION rmh_request_withdrawal(p_sector TEXT,p_amount BIGINT,p_reason TEXT,p_user BIGINT)
      RETURNS SETOF vault_ledger LANGUAGE plpgsql AS $$
      DECLARE available BIGINT;
      BEGIN
        PERFORM id FROM sectors WHERE id=p_sector FOR UPDATE;
        IF NOT FOUND THEN RAISE EXCEPTION 'SECTOR_NOT_FOUND'; END IF;
        SELECT COALESCE(SUM(CASE WHEN kind='deposit' AND status='posted' THEN amount
          WHEN kind='withdrawal' AND status='posted' THEN -amount
          WHEN kind='withdrawal' AND status='pending' THEN -amount ELSE 0 END),0)
          INTO available FROM vault_ledger WHERE sector_id=p_sector;
        IF p_amount > available THEN RAISE EXCEPTION 'INSUFFICIENT'; END IF;
        RETURN QUERY INSERT INTO vault_ledger(sector_id,kind,amount,reason,created_by,status)
          VALUES(p_sector,'withdrawal',p_amount,p_reason,p_user,'pending') RETURNING *;
      END $$`);
    await query(`
      CREATE OR REPLACE FUNCTION rmh_decide_withdrawal(p_sector TEXT,p_tx BIGINT,p_user BIGINT,p_decision TEXT)
      RETURNS TEXT LANGUAGE plpgsql AS $$
      DECLARE tx vault_ledger%ROWTYPE; leader BIGINT; deputy BIGINT; leader_ok BOOLEAN; deputy_ok BOOLEAN; available BIGINT;
      BEGIN
        PERFORM id FROM sectors WHERE id=p_sector FOR UPDATE;
        SELECT * INTO tx FROM vault_ledger WHERE id=p_tx AND sector_id=p_sector AND kind='withdrawal' FOR UPDATE;
        IF NOT FOUND OR tx.status <> 'pending' THEN RETURN NULL; END IF;
        INSERT INTO withdrawal_approvals(transaction_id,approver_id,decision) VALUES(p_tx,p_user,p_decision);
        IF p_decision='reject' THEN
          UPDATE vault_ledger SET status='rejected' WHERE id=p_tx;
          RETURN 'rejected';
        END IF;
        SELECT leader_id,deputy_id INTO leader,deputy FROM sectors WHERE id=p_sector;
        SELECT COALESCE(BOOL_OR(approver_id=leader),FALSE),COALESCE(BOOL_OR(approver_id=deputy),FALSE)
          INTO leader_ok,deputy_ok FROM withdrawal_approvals
          WHERE transaction_id=p_tx AND decision='approve';
        IF leader_ok AND deputy_ok THEN
          SELECT COALESCE(SUM(CASE WHEN kind='deposit' AND status='posted' THEN amount
            WHEN kind='withdrawal' AND status='posted' THEN -amount ELSE 0 END),0)
            - COALESCE(SUM(CASE WHEN kind='withdrawal' AND status='pending' AND id<>p_tx THEN amount ELSE 0 END),0)
            INTO available FROM vault_ledger WHERE sector_id=p_sector;
          IF available < tx.amount THEN
            UPDATE vault_ledger SET status='rejected' WHERE id=p_tx;
            RETURN 'rejected';
          END IF;
          UPDATE vault_ledger SET status='posted',posted_by=p_user WHERE id=p_tx;
          RETURN 'posted';
        END IF;
        RETURN 'pending';
      END $$`);
    const username = process.env.BOOTSTRAP_OWNER_USERNAME;
    const password = process.env.BOOTSTRAP_OWNER_PASSWORD;
    if (username && password && password.length >= 12 && Buffer.byteLength(password,"utf8") <= 72) {
      const owner = await query("SELECT id FROM users WHERE username=$1", [username]);
      if (!owner.length) {
        const inserted = await query("INSERT INTO users(username,password_hash,display_name,role) VALUES($1,$2,$3,'owner') ON CONFLICT(username) DO NOTHING RETURNING id", [username,bcrypt.hashSync(password,12),"الأونر الأعلى"]);
        if (inserted.length) await audit(null,"bootstrap_owner_created",null,{});
      }
    }
    if (!process.env.INTELLIGENCE_ACCESS_CODE || process.env.INTELLIGENCE_ACCESS_CODE.length<24) throw new Error("INTELLIGENCE_ACCESS_CODE is not configured");
    const activeOwners=await query("SELECT 1 FROM users WHERE role='owner' AND active=TRUE LIMIT 1");
    if (!activeOwners.length) throw new Error("No active owner account is configured");
  })().catch(error => {
    schemaPromise = null;
    throw error;
  });
  return schemaPromise;
}
async function audit(actorId, action, sectorId, details = {}) {
  await query("INSERT INTO audit_log(actor_id,action,sector_id,details) VALUES($1,$2,$3,$4::jsonb)", [actorId || null,action,sectorId || null,JSON.stringify(details)]);
}

function sendJson(res,status,body) {
  res.statusCode=status;
  res.setHeader("Content-Type","application/json; charset=utf-8");
  res.setHeader("Cache-Control","no-store");
  res.end(JSON.stringify(body));
}
function parseBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string") {
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  return {};
}
function parseCookieHeader(header = "") {
  return Object.fromEntries(header.split(";").map(item => item.trim().split("=")).filter(parts => parts.length >= 2).map(([key,...value]) => [key,decodeURIComponent(value.join("="))]));
}
function signature(sid) {
  return crypto.createHmac("sha256",process.env.SESSION_SECRET || "").update(sid).digest("base64url");
}
function newSessionId() {
  return crypto.randomBytes(32).toString("base64url");
}
function setSessionCookie(res,sid) {
  res.setHeader("Set-Cookie",`${SESSION_COOKIE}=${encodeURIComponent(`${sid}.${signature(sid)}`)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL_MS/1000}${process.env.NODE_ENV === "production" ? "; Secure" : ""}`);
}
function clearSessionCookie(res) {
  res.setHeader("Set-Cookie",`${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${process.env.NODE_ENV === "production" ? "; Secure" : ""}`);
}
function safeEqual(left,right) {
  const a=Buffer.from(String(left)),b=Buffer.from(String(right));
  return a.length === b.length && crypto.timingSafeEqual(a,b);
}
async function loadSession(req,res) {
  const token=parseCookieHeader(req.headers.cookie || "")[SESSION_COOKIE] || "";
  const split=token.lastIndexOf(".");
  let sid="",data=null;
  if (split > 0) {
    sid=token.slice(0,split);
    if (safeEqual(token.slice(split+1),signature(sid))) {
      const rows=await query("SELECT data FROM sessions WHERE sid=$1 AND expires>$2",[sid,Date.now()]);
      if (rows[0]) data=typeof rows[0].data === "string" ? JSON.parse(rows[0].data) : rows[0].data;
    }
  }
  if (!sid || !data) {
    sid=newSessionId();
    data={ csrfToken:crypto.randomBytes(32).toString("hex") };
    setSessionCookie(res,sid);
  }
  return { sid,data };
}
async function saveSession(sid,data) {
  await query("INSERT INTO sessions(sid,data,expires) VALUES($1,$2::jsonb,$3) ON CONFLICT(sid) DO UPDATE SET data=EXCLUDED.data,expires=EXCLUDED.expires",[sid,JSON.stringify(data),Date.now()+SESSION_TTL_MS]);
}
async function destroyAllSessionsForUser(userId) {
  await query("DELETE FROM sessions WHERE data->'user'->>'id'=$1",[String(userId)]);
}
async function getUser(sessionData) {
  if (!sessionData.user) return null;
  const rows=await query("SELECT id,username,display_name,role,sector_id,active FROM users WHERE id=$1",[sessionData.user.id]);
  if (!rows[0] || !rows[0].active) { sessionData.user=null; return null; }
  const row=rows[0];
  return { ...row,id:Number(row.id) };
}
function parsePath(req) {
  try { return new URL(req.url,"https://portal.invalid").pathname.split("/").filter(Boolean).slice(1).map(decodeURIComponent); }
  catch { return []; }
}
function webhookUrl() {
  return parseWebhookUrl(process.env.DISCORD_APPLICATIONS_WEBHOOK_URL);
}
async function enqueueDiscord(eventKey,payload) {
  const url=webhookUrl();
  if (!url) return "not_configured";
  const rows=await query("INSERT INTO discord_outbox(event_key,payload) VALUES($1,$2::jsonb) ON CONFLICT(event_key) DO NOTHING RETURNING id",[eventKey,JSON.stringify(payload)]);
  if (!rows.length) {
    const existing=await query("SELECT sent_at FROM discord_outbox WHERE event_key=$1",[eventKey]);
    return existing[0]?.sent_at ? "sent" : "queued";
  }
  await deliverOutboxItem(Number(rows[0].id),url);
  const status=await query("SELECT sent_at FROM discord_outbox WHERE id=$1",[rows[0].id]);
  return status[0]?.sent_at ? "sent" : "queued";
}
async function discordEventStatus(eventKey) {
  if (!webhookUrl()) return "not_configured";
  const rows=await query("SELECT sent_at FROM discord_outbox WHERE event_key=$1",[eventKey]);
  return rows[0]?.sent_at ? "sent" : "queued";
}
async function deliverOutboxItem(id,url=webhookUrl()) {
  if (!url) return false;
  const rows=await query("SELECT id,payload,attempts FROM discord_outbox WHERE id=$1 AND sent_at IS NULL",[id]);
  if (!rows[0]) return true;
  try {
    const result=await postWebhook(url.toString(),rows[0].payload);
    if (!result.sent) throw new Error(result.reason);
    await query("UPDATE discord_outbox SET sent_at=NOW(),last_error=NULL WHERE id=$1",[id]);
    return true;
  } catch (error) {
    const attempts=Number(rows[0].attempts)+1;
    const delay=Math.min(60,2 ** Math.min(attempts,6));
    await query("UPDATE discord_outbox SET attempts=$2,last_error=$3,next_attempt_at=NOW()+($4::text||' minutes')::interval WHERE id=$1",[id,attempts,String(error.message || "delivery failed").slice(0,200),delay]);
    console.error("Discord webhook delivery failed",error.name || "NetworkError");
    return false;
  }
}
async function retryDiscordOutbox(force=false) {
  const url=webhookUrl();
  if (!url) return {processed:0,sent:0,pending:0};
  const pending=await query(`SELECT id FROM discord_outbox WHERE sent_at IS NULL ${force ? "" : "AND next_attempt_at<=NOW()"} ORDER BY id LIMIT 5`);
  let sent=0;
  for (const item of pending) if (await deliverOutboxItem(Number(item.id),url)) sent++;
  return {processed:pending.length,sent,pending:pending.length-sent};
}
function validIdempotencyKey(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{16,80}$/.test(value);
}
function validDecisionActor(user,sectorId) {
  return user && (user.role === "owner" || (user.sector_id === sectorId && ["sector_leader","sector_deputy"].includes(user.role)));
}
async function hasIntelAccess(user) {
  if (!user || user.sector_id !== "intelligence" || !["sector_leader","sector_deputy"].includes(user.role)) return false;
  const rows=await query("SELECT 1 FROM intelligence_sessions WHERE user_id=$1 AND unlocked_at>=NOW()-INTERVAL '30 minutes'",[user.id]);
  return rows.length>0;
}
async function authorizeSector(user,sectorId) {
  if (sectorId === "intelligence") return hasIntelAccess(user);
  return validDecisionActor(user,sectorId);
}
function jsonResponseError(res,error) {
  console.error("Vercel API request failed",error.name || "Error");
  sendJson(res,500,{ error:"حدث خطأ داخلي" });
}

async function handler(req,res) {
  try {
    if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
      return sendJson(res,500,{ error:"إعداد SESSION_SECRET غير مكتمل" });
    }
    await ensureSchema();
    const path=parsePath(req);
    const method=req.method || "GET";
    if (path[0] === "cron" && path[1] === "discord-outbox") {
      if (!process.env.CRON_SECRET || req.headers.authorization !== `Bearer ${process.env.CRON_SECRET}`) return sendJson(res,401,{error:"غير مصرح"});
      await retryDiscordOutbox();
      return sendJson(res,200,{ok:true});
    }
    const {sid,data}=await loadSession(req,res);
    if (!["GET","HEAD","OPTIONS"].includes(method)) {
      if (req.headers["x-csrf-token"] !== data.csrfToken) return sendJson(res,403,{error:"طلب غير صالح أو انتهت جلسة الحماية"});
    }
    const body=parseBody(req);
    const user=await getUser(data);
    if (method !== "GET") await saveSession(sid,data);

    if (path.length === 1 && path[0] === "health" && method === "GET") return sendJson(res,200,{ok:true});
    if (path.length === 1 && path[0] === "csrf" && method === "GET") {
      await saveSession(sid,data);
      return sendJson(res,200,{csrfToken:data.csrfToken});
    }
    if (path.length === 1 && path[0] === "me" && method === "GET") return sendJson(res,200,{user});
    if (path.length === 1 && path[0] === "sectors" && method === "GET") {
      const rows=await query(`
        SELECT s.*,lu.display_name AS leader_name,du.display_name AS deputy_name
        FROM sectors s LEFT JOIN users lu ON lu.id=s.leader_id
        LEFT JOIN users du ON du.id=s.deputy_id ORDER BY s.id
      `);
      return sendJson(res,200,rows.map(row => ({...row,leader_id:row.leader_id===null?null:Number(row.leader_id),deputy_id:row.deputy_id===null?null:Number(row.deputy_id)})));
    }

    if (path.length === 1 && path[0] === "login" && method === "POST") {
      const username=String(body.username || "").trim();
      const password=String(body.password || "");
      if (username.length>80 || password.length>256) return sendJson(res,400,{error:"بيانات الدخول غير صالحة"});
      const key=username.toLowerCase();
      const now=Date.now();
      let attempts=await query("SELECT attempt_count,reset_at FROM login_attempts WHERE username_key=$1",[key]);
      if (!attempts.length || Number(attempts[0].reset_at)<=now) {
        await query("INSERT INTO login_attempts(username_key,attempt_count,reset_at) VALUES($1,1,$2) ON CONFLICT(username_key) DO UPDATE SET attempt_count=1,reset_at=EXCLUDED.reset_at",[key,now+900000]);
      } else {
        if (Number(attempts[0].attempt_count)>=5) return sendJson(res,429,{error:"تم إيقاف المحاولات مؤقتاً"});
        await query("UPDATE login_attempts SET attempt_count=attempt_count+1 WHERE username_key=$1",[key]);
      }
      const matches=await query("SELECT * FROM users WHERE username=$1 AND active=TRUE",[username]);
      if (!matches.length || !bcrypt.compareSync(password,matches[0].password_hash)) {
        await audit(null,"login_failed",null,{username:username.slice(0,80)});
        await saveSession(sid,data);
        return sendJson(res,401,{error:"بيانات الدخول غير صحيحة"});
      }
      const record=matches[0];
      await query("DELETE FROM sessions WHERE sid=$1",[sid]);
      const newSid=newSessionId();
      const sessionUser={id:Number(record.id),username:record.username,display_name:record.display_name,role:record.role,sector_id:record.sector_id};
      const newData={user:sessionUser,csrfToken:crypto.randomBytes(32).toString("hex")};
      await saveSession(newSid,newData);
      setSessionCookie(res,newSid);
      await query("DELETE FROM login_attempts WHERE username_key=$1",[key]);
      await audit(sessionUser.id,"login",sessionUser.sector_id,{});
      return sendJson(res,200,{user:sessionUser,csrfToken:newData.csrfToken});
    }
    if (path.length === 1 && path[0] === "logout" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      await audit(user.id,"logout",user.sector_id,{});
      await query("DELETE FROM intelligence_sessions WHERE user_id=$1",[user.id]);
      await query("DELETE FROM sessions WHERE sid=$1",[sid]);
      clearSessionCookie(res);
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 1 && path[0] === "logout-all" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      await destroyAllSessionsForUser(user.id);
      await query("DELETE FROM intelligence_sessions WHERE user_id=$1",[user.id]);
      await audit(user.id,"logout_all_sessions",user.sector_id,{});
      clearSessionCookie(res);
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 2 && path[0] === "me" && path[1] === "password" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      const current=String(body.current_password || ""),next=String(body.new_password || "");
      const rows=await query("SELECT password_hash FROM users WHERE id=$1",[user.id]);
      if (!bcrypt.compareSync(current,rows[0].password_hash)) return sendJson(res,401,{error:"كلمة المرور الحالية غير صحيحة"});
      if (next.length<12 || Buffer.byteLength(next,"utf8")>72) return sendJson(res,400,{error:"كلمة المرور الجديدة يجب أن تكون 12 حرفاً على الأقل ولا تتجاوز 72 بايت"});
      await query("UPDATE users SET password_hash=$1 WHERE id=$2",[bcrypt.hashSync(next,12),user.id]);
      await destroyAllSessionsForUser(user.id);
      await query("DELETE FROM intelligence_sessions WHERE user_id=$1",[user.id]);
      await audit(user.id,"password_changed",user.sector_id,{});
      clearSessionCookie(res);
      return sendJson(res,200,{ok:true});
    }

    if (path.length === 3 && path[0] === "sectors" && path[2] === "public" && method === "GET") {
      const sectorId=path[1];
      if (sectorId === "intelligence" && !await hasIntelAccess(user)) return sendJson(res,user?403:401,{error:user?"منطقة الاستخبارات مقفلة":"سجّل الدخول أولاً"});
      const sectorsFound=await query("SELECT s.id,s.name,s.description,lu.display_name AS leader_name,du.display_name AS deputy_name FROM sectors s LEFT JOIN users lu ON lu.id=s.leader_id AND lu.active=TRUE LEFT JOIN users du ON du.id=s.deputy_id AND du.active=TRUE WHERE s.id=$1",[sectorId]);
      if (!sectorsFound.length) return sendJson(res,404,{error:"القطاع غير موجود"});
      const ranks=await query("SELECT name,level FROM ranks WHERE sector_id=$1 AND active=TRUE ORDER BY level DESC",[sectorId]);
      const members=await query("SELECT sm.member_name,r.name AS rank_name FROM sector_members sm LEFT JOIN ranks r ON r.id=sm.rank_id WHERE sm.sector_id=$1 AND sm.active=TRUE ORDER BY r.level DESC,sm.member_name",[sectorId]);
      return sendJson(res,200,{...sectorsFound[0],ranks,members});
    }

    if (path.length === 1 && path[0] === "applications" && method === "POST") {
      const sectorId=String(body.sector_id || "");
      const applicantName=String(body.applicant_name || "").trim();
      const discordName=String(body.discord_name || "").trim();
      const age=Number(body.applicant_age);
      const answers=body.answers;
      const requestId=body.request_id;
      if (body.website) return sendJson(res,400,{error:"تعذر التحقق من الطلب"});
      if (!validIdempotencyKey(requestId) || !Number.isInteger(age) || age<13 || age>99 ||
        !applicantName || applicantName.length>80 || discordName.length>80 ||
        !Array.isArray(answers) || answers.length<1 || answers.length>20 ||
        answers.some(answer => String(answer).trim().length>1500 || !String(answer).trim())) {
        return sendJson(res,400,{error:"أكمل بيانات التقديم بشكل صحيح"});
      }
      const existing=await query("SELECT id FROM applications WHERE request_id=$1",[requestId]);
      if (existing.length) {
        const id=Number(existing[0].id);
        return sendJson(res,200,{ok:true,id,duplicate:true,notification:await discordEventStatus(`application:${id}:submitted`)});
      }
      const sector=await query("SELECT name FROM sectors WHERE id=$1",[sectorId]);
      if (!sector.length) return sendJson(res,400,{error:"القطاع غير موجود"});
      const ip=String(req.headers["x-real-ip"] || req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown").split(",")[0].trim();
      const rateKey=crypto.createHmac("sha256",process.env.SESSION_SECRET).update(ip).digest("hex");
      const rate=await query(`
        INSERT INTO application_rate_limits(rate_key,attempt_count,window_started) VALUES($1,1,$2)
        ON CONFLICT(rate_key) DO UPDATE SET
          attempt_count=CASE WHEN application_rate_limits.window_started<$2-600000 THEN 1 ELSE application_rate_limits.attempt_count+1 END,
          window_started=CASE WHEN application_rate_limits.window_started<$2-600000 THEN $2 ELSE application_rate_limits.window_started END
        RETURNING attempt_count
      `,[rateKey,Date.now()]);
      if (Number(rate[0].attempt_count)>3) return sendJson(res,429,{error:"حاولت إرسال طلبات كثيرة. أعد المحاولة لاحقاً"});
      const inserted=await query("INSERT INTO applications(sector_id,applicant_name,applicant_age,discord_name,answers_json,request_id) VALUES($1,$2,$3,$4,$5::jsonb,$6) ON CONFLICT(request_id) DO NOTHING RETURNING id,created_at",[sectorId,applicantName,age,discordName,JSON.stringify(answers.map(answer=>String(answer).trim())),requestId]);
      if (!inserted.length) {
        const duplicate=await query("SELECT id FROM applications WHERE request_id=$1",[requestId]);
        return sendJson(res,200,{ok:true,id:Number(duplicate[0].id),duplicate:true});
      }
      const application={id:Number(inserted[0].id),applicant_name:applicantName,applicant_age:age,discord_name:discordName,answers:answers.map(String)};
      await audit(null,"application_submitted",sectorId,{application_id:application.id});
      const notification=await enqueueDiscord(`application:${application.id}:submitted`,applicationNotification(application,sector[0].name));
      return sendJson(res,201,{ok:true,id:application.id,notification});
    }
    if (path.length === 3 && path[0] === "sectors" && path[2] === "applications" && method === "GET") {
      const sectorId=path[1];
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const rows=await query("SELECT * FROM applications WHERE sector_id=$1 ORDER BY id DESC",[sectorId]);
      return sendJson(res,200,rows.map(row => ({...row,id:Number(row.id),reviewed_by:row.reviewed_by===null?null:Number(row.reviewed_by),answers:row.answers_json})));
    }
    if (path.length === 3 && path[0] === "applications" && path[2] === "decision" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      const id=Number(path[1]),decision=body.decision;
      if (!Number.isSafeInteger(id) || !["accepted","rejected"].includes(decision)) return sendJson(res,400,{error:"قرار غير صالح"});
      const current=await query("SELECT * FROM applications WHERE id=$1",[id]);
      if (!current.length || !await authorizeSector(user,current[0].sector_id)) return sendJson(res,403,{error:"لا تملك صلاحية مراجعة هذا الطلب"});
      if (current[0].status !== "pending") return sendJson(res,409,{error:"تم اتخاذ قرار بشأن هذا الطلب مسبقاً"});
      const note=String(body.note || "").trim().slice(0,1000);
      const updated=await query(`
        UPDATE applications SET status=$1,reviewed_by=$2,reviewer_name=$3,review_note=$4
        WHERE id=$5 AND status='pending' RETURNING *
      `,[decision,user.id,user.display_name || user.username,note,id]);
      if (!updated.length) return sendJson(res,409,{error:"تم اتخاذ قرار بشأن هذا الطلب مسبقاً"});
      const sector=await query("SELECT name FROM sectors WHERE id=$1",[current[0].sector_id]);
      const result={...updated[0],id:Number(updated[0].id),applicant_age:Number(updated[0].applicant_age)};
      await audit(user.id,"application_decision",current[0].sector_id,{application_id:id,decision});
      const notification=await enqueueDiscord(`application:${id}:${decision}`,{embeds:[decisionEmbed(result,sector[0].name,decision)],allowed_mentions:{parse:[]}});
      return sendJson(res,200,{ok:true,notification});
    }
    if (path.length === 3 && path[0] === "sectors" && path[2] === "details" && method === "GET") {
      const sectorId=path[1];
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const sector=await query("SELECT s.id,s.name,s.description,s.leader_id,s.deputy_id,lu.display_name AS leader_name,du.display_name AS deputy_name FROM sectors s LEFT JOIN users lu ON lu.id=s.leader_id LEFT JOIN users du ON du.id=s.deputy_id WHERE s.id=$1",[sectorId]);
      if (!sector.length) return sendJson(res,404,{error:"القطاع غير موجود"});
      const [ranks,members,promotions,violations,reports,activity]=await Promise.all([
        query("SELECT * FROM ranks WHERE sector_id=$1 AND active=TRUE ORDER BY level DESC,name",[sectorId]),
        query("SELECT sm.*,r.name AS rank_name,u.username FROM sector_members sm LEFT JOIN ranks r ON r.id=sm.rank_id LEFT JOIN users u ON u.id=sm.user_id WHERE sm.sector_id=$1 ORDER BY sm.joined_at DESC",[sectorId]),
        query("SELECT * FROM promotions WHERE sector_id=$1 ORDER BY id DESC LIMIT 100",[sectorId]),
        query("SELECT * FROM violations WHERE sector_id=$1 ORDER BY id DESC LIMIT 100",[sectorId]),
        query("SELECT * FROM sector_reports WHERE sector_id=$1 ORDER BY id DESC LIMIT 100",[sectorId]),
        query("SELECT * FROM sector_activity WHERE sector_id=$1 ORDER BY id DESC LIMIT 100",[sectorId])
      ]);
      return sendJson(res,200,{sector:sector[0],ranks,members:members.map(row=>({...row,id:Number(row.id),user_id:row.user_id===null?null:Number(row.user_id),rank_id:row.rank_id===null?null:Number(row.rank_id)})),promotions,violations,reports,activity});
    }
    if (path.length === 3 && path[0] === "sectors" && path[2] === "reports" && method === "POST") {
      const sectorId=path[1];
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const title=String(body.title || "").trim(),details=String(body.details || "").trim();
      if (!title || title.length>120 || !details || details.length>3000) return sendJson(res,400,{error:"أدخل عنوان التقرير وتفاصيله بشكل صحيح"});
      const rows=await query("INSERT INTO sector_reports(sector_id,title,details,actor_id) VALUES($1,$2,$3,$4) RETURNING id",[sectorId,title,details,user.id]);
      const id=Number(rows[0].id);
      await query("INSERT INTO sector_activity(sector_id,actor_id,action,details) VALUES($1,$2,'report_created',$3::jsonb)",[sectorId,user.id,JSON.stringify({report_id:id})]);
      await audit(user.id,"sector_report_created",sectorId,{report_id:id});
      return sendJson(res,201,{ok:true,id});
    }
    if (path.length === 5 && path[0] === "sectors" && path[2] === "reports" && path[4] === "status" && method === "POST") {
      const sectorId=path[1],id=Number(path[3]),status=body.status;
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      if (!Number.isSafeInteger(id) || !["open","closed"].includes(status)) return sendJson(res,400,{error:"حالة التقرير غير صالحة"});
      const rows=await query("UPDATE sector_reports SET status=$1 WHERE id=$2 AND sector_id=$3 RETURNING id",[status,id,sectorId]);
      if (!rows.length) return sendJson(res,404,{error:"التقرير غير موجود"});
      await audit(user.id,"sector_report_status_changed",sectorId,{report_id:id,status});
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 3 && path[0] === "sectors" && path[2] === "ranks" && method === "POST") {
      const sectorId=path[1];
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const name=String(body.name || "").trim().slice(0,80),level=Number(body.level);
      if (!name || !Number.isInteger(level) || level<1 || level>100) return sendJson(res,400,{error:"بيانات الرتبة غير صالحة"});
      const rows=await query("INSERT INTO ranks(sector_id,name,level) VALUES($1,$2,$3) ON CONFLICT(sector_id,name) DO NOTHING RETURNING id",[sectorId,name,level]);
      if (!rows.length) return sendJson(res,409,{error:"الرتبة موجودة مسبقاً"});
      await query("INSERT INTO sector_activity(sector_id,actor_id,action,details) VALUES($1,$2,'rank_created',$3::jsonb)",[sectorId,user.id,JSON.stringify({rank_id:Number(rows[0].id)})]);
      await audit(user.id,"rank_created",sectorId,{rank_id:Number(rows[0].id)});
      return sendJson(res,201,{ok:true,id:Number(rows[0].id)});
    }
    if (path.length === 4 && path[0] === "sectors" && path[2] === "ranks" && method === "PUT") {
      const sectorId=path[1],id=Number(path[3]);
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const name=String(body.name || "").trim().slice(0,80),level=Number(body.level);
      if (!name || !Number.isInteger(level) || level<1 || level>100) return sendJson(res,400,{error:"بيانات الرتبة غير صالحة"});
      const rows=await query("UPDATE ranks SET name=$1,level=$2 WHERE id=$3 AND sector_id=$4 AND active=TRUE RETURNING id",[name,level,id,sectorId]);
      if (!rows.length) return sendJson(res,404,{error:"الرتبة غير موجودة"});
      await audit(user.id,"rank_updated",sectorId,{rank_id:id});
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 4 && path[0] === "sectors" && path[2] === "ranks" && method === "DELETE") {
      const sectorId=path[1],id=Number(path[3]);
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const rows=await query("UPDATE ranks SET active=FALSE WHERE id=$1 AND sector_id=$2 AND active=TRUE RETURNING id",[id,sectorId]);
      if (!rows.length) return sendJson(res,404,{error:"الرتبة غير موجودة"});
      await query("UPDATE sector_members SET rank_id=NULL WHERE rank_id=$1",[id]);
      await audit(user.id,"rank_deleted",sectorId,{rank_id:id});
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 3 && path[0] === "sectors" && path[2] === "members" && method === "POST") {
      const sectorId=path[1];
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const memberName=String(body.member_name || "").trim().slice(0,80);
      const rankId=body.rank_id == null ? null : Number(body.rank_id);
      const userId=body.user_id == null ? null : Number(body.user_id);
      if (!memberName) return sendJson(res,400,{error:"اسم العضو مطلوب"});
      if (rankId !== null && !(await query("SELECT id FROM ranks WHERE id=$1 AND sector_id=$2 AND active=TRUE",[rankId,sectorId])).length) return sendJson(res,400,{error:"رتبة غير صالحة"});
      if (userId !== null && !(await query("SELECT id FROM users WHERE id=$1",[userId])).length) return sendJson(res,400,{error:"حساب العضو غير موجود"});
      const rows=await query("INSERT INTO sector_members(sector_id,user_id,member_name,rank_id) VALUES($1,$2,$3,$4) RETURNING id",[sectorId,userId,memberName,rankId]);
      await query("INSERT INTO sector_activity(sector_id,actor_id,action,details) VALUES($1,$2,'member_added',$3::jsonb)",[sectorId,user.id,JSON.stringify({member_id:Number(rows[0].id)})]);
      await audit(user.id,"member_added",sectorId,{member_id:Number(rows[0].id)});
      return sendJson(res,201,{ok:true,id:Number(rows[0].id)});
    }
    if (path.length === 4 && path[0] === "sectors" && path[2] === "members" && method === "DELETE") {
      const sectorId=path[1],id=Number(path[3]);
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const rows=await query("UPDATE sector_members SET active=FALSE WHERE id=$1 AND sector_id=$2 RETURNING id",[id,sectorId]);
      if (!rows.length) return sendJson(res,404,{error:"العضو غير موجود"});
      await audit(user.id,"member_removed",sectorId,{member_id:id});
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 5 && path[0] === "sectors" && path[2] === "members" && path[4] === "promote" && method === "POST") {
      const sectorId=path[1],memberId=Number(path[3]),rankId=Number(body.rank_id);
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const [member,rank]=await Promise.all([
        query("SELECT id FROM sector_members WHERE id=$1 AND sector_id=$2 AND active=TRUE",[memberId,sectorId]),
        query("SELECT id FROM ranks WHERE id=$1 AND sector_id=$2 AND active=TRUE",[rankId,sectorId])
      ]);
      if (!member.length || !rank.length) return sendJson(res,404,{error:"العضو أو الرتبة غير موجودة"});
      await query("UPDATE sector_members SET rank_id=$1 WHERE id=$2",[rankId,memberId]);
      await query("INSERT INTO promotions(sector_id,member_id,rank_id,actor_id,note) VALUES($1,$2,$3,$4,$5)",[sectorId,memberId,rankId,user.id,String(body.note || "").slice(0,1000)]);
      await query("INSERT INTO sector_activity(sector_id,actor_id,action,details) VALUES($1,$2,'promotion',$3::jsonb)",[sectorId,user.id,JSON.stringify({member_id:memberId,rank_id:rankId})]);
      await audit(user.id,"member_promoted",sectorId,{member_id:memberId,rank_id:rankId});
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 5 && path[0] === "sectors" && path[2] === "members" && path[4] === "violation" && method === "POST") {
      const sectorId=path[1],memberId=Number(path[3]),reason=String(body.reason || "").trim().slice(0,1500);
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      if (!(await query("SELECT id FROM sector_members WHERE id=$1 AND sector_id=$2",[memberId,sectorId])).length) return sendJson(res,404,{error:"العضو غير موجود"});
      if (!reason) return sendJson(res,400,{error:"سبب المخالفة مطلوب"});
      await query("INSERT INTO violations(sector_id,member_id,reason,actor_id) VALUES($1,$2,$3,$4)",[sectorId,memberId,reason,user.id]);
      await audit(user.id,"violation_recorded",sectorId,{member_id:memberId});
      return sendJson(res,201,{ok:true});
    }
    if (path.length === 3 && path[0] === "sectors" && path[2] === "vault" && method === "GET") {
      const sectorId=path[1];
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const totals=await query(`
        SELECT COALESCE(SUM(CASE WHEN kind='deposit' AND status='posted' THEN amount
          WHEN kind='withdrawal' AND status='posted' THEN -amount ELSE 0 END),0) AS balance
        FROM vault_ledger WHERE sector_id=$1
      `,[sectorId]);
      const transactions=await query("SELECT * FROM vault_ledger WHERE sector_id=$1 ORDER BY id DESC LIMIT 100",[sectorId]);
      for (const tx of transactions) {
        tx.id=Number(tx.id); tx.amount=Number(tx.amount); tx.created_by=Number(tx.created_by);
        tx.posted_by=tx.posted_by===null?null:Number(tx.posted_by);
        tx.approvals=await query("SELECT approver_id,decision FROM withdrawal_approvals WHERE transaction_id=$1",[tx.id]);
        tx.approvals=tx.approvals.map(item=>({...item,approver_id:Number(item.approver_id)}));
      }
      return sendJson(res,200,{balance:Number(totals[0].balance),transactions});
    }
    if (path.length === 4 && path[0] === "sectors" && path[2] === "vault" && path[3] === "deposit" && method === "POST") {
      const sectorId=path[1],amount=Number(body.amount),reason=String(body.reason || "").trim().slice(0,500);
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      if (!Number.isSafeInteger(amount) || amount<=0 || !reason) return sendJson(res,400,{error:"أدخل مبلغاً صحيحاً وسبب الإيداع"});
      const rows=await query("INSERT INTO vault_ledger(sector_id,kind,amount,reason,created_by,status,posted_by) VALUES($1,'deposit',$2,$3,$4,'posted',$4) RETURNING id",[sectorId,amount,reason,user.id]);
      await audit(user.id,"vault_deposit",sectorId,{transaction_id:Number(rows[0].id),amount});
      return sendJson(res,201,{ok:true,id:Number(rows[0].id)});
    }
    if (path.length === 4 && path[0] === "sectors" && path[2] === "vault" && path[3] === "withdrawals" && method === "POST") {
      const sectorId=path[1],amount=Number(body.amount),reason=String(body.reason || "").trim().slice(0,500);
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      if (!Number.isSafeInteger(amount) || amount<=0 || !reason) return sendJson(res,400,{error:"أدخل مبلغاً صحيحاً وسبب السحب"});
      let rows;
      try { rows=await query("SELECT * FROM rmh_request_withdrawal($1,$2,$3,$4)",[sectorId,amount,reason,user.id]); }
      catch(error) {
        if (String(error.message).includes("INSUFFICIENT")) return sendJson(res,409,{error:"الرصيد غير كافٍ"});
        throw error;
      }
      await audit(user.id,"vault_withdrawal_requested",sectorId,{transaction_id:Number(rows[0].id),amount});
      return sendJson(res,201,{ok:true,id:Number(rows[0].id)});
    }
    if (path.length === 6 && path[0] === "sectors" && path[2] === "vault" && path[3] === "withdrawals" && ["approve","reject"].includes(path[5]) && method === "POST") {
      const sectorId=path[1];
      const txId=Number(path[4]),decision=path[5];
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await authorizeSector(user,sectorId)) return sendJson(res,403,{error:"لا تملك صلاحية هذا القطاع"});
      const leadership=await query("SELECT leader_id,deputy_id FROM sectors WHERE id=$1",[sectorId]);
      const appointed=decision==="approve"
        ? ((Number(leadership[0]?.leader_id)===user.id && user.role==="sector_leader") || (Number(leadership[0]?.deputy_id)===user.id && user.role==="sector_deputy"))
        : ((Number(leadership[0]?.leader_id)===user.id && user.role==="sector_leader") || (Number(leadership[0]?.deputy_id)===user.id && user.role==="sector_deputy"));
      if (!appointed) return sendJson(res,403,{error:decision==="approve"?"الموافق يجب أن يكون قائد القطاع أو نائبه":"المراجع يجب أن يكون قائد القطاع أو نائبه"});
      const tx=await query("SELECT * FROM vault_ledger WHERE id=$1 AND sector_id=$2 AND kind='withdrawal'",[txId,sectorId]);
      if (!tx.length || tx[0].status!=="pending") return sendJson(res,404,{error:"طلب السحب غير موجود أو مغلق"});
      if (decision==="reject" && Number(tx[0].created_by)===user.id) return sendJson(res,403,{error:"لا يمكنك رفض طلب أنشأته"});
      const prior=await query("SELECT id FROM withdrawal_approvals WHERE transaction_id=$1 AND approver_id=$2",[txId,user.id]);
      if (prior.length) return sendJson(res,409,{error:"سجلت موافقة مسبقاً"});
      let status;
      try {
        const result=await query("SELECT rmh_decide_withdrawal($1,$2,$3,$4) AS status",[sectorId,txId,user.id,decision]);
        status=result[0].status;
      } catch(error) {
        if (String(error.message).includes("withdrawal_approvals_transaction_id_approver_id_key")) return sendJson(res,409,{error:"سجلت موافقة مسبقاً"});
        throw error;
      }
      if (!status) return sendJson(res,404,{error:"طلب السحب غير موجود أو مغلق"});
      await audit(user.id,decision==="approve"?"vault_withdrawal_approval":"vault_withdrawal_rejected",sectorId,{transaction_id:txId,status});
      return sendJson(res,200,{ok:true,status});
    }

    if (path.length === 2 && path[0] === "intelligence" && path[1] === "unlock" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (user.sector_id!=="intelligence" || !["sector_leader","sector_deputy"].includes(user.role)) return sendJson(res,403,{error:"غير مصرح لك بتشغيل الاستخبارات"});
      const now=Date.now();
      const attempts=await query("SELECT attempt_count,reset_at FROM intelligence_attempts WHERE user_id=$1",[user.id]);
      if (attempts.length && Number(attempts[0].reset_at)>now && Number(attempts[0].attempt_count)>=5) return sendJson(res,429,{error:"تم إيقاف محاولات فتح الاستخبارات مؤقتاً"});
      const supplied=Buffer.from(String(body.code || "")),expected=Buffer.from(String(process.env.INTELLIGENCE_ACCESS_CODE || ""));
      if (!expected.length || !safeEqual(supplied,expected)) {
        await query(`
          INSERT INTO intelligence_attempts(user_id,attempt_count,reset_at) VALUES($1,1,$2)
          ON CONFLICT(user_id) DO UPDATE SET
            attempt_count=CASE WHEN intelligence_attempts.reset_at<=$2 THEN 1 ELSE intelligence_attempts.attempt_count+1 END,
            reset_at=CASE WHEN intelligence_attempts.reset_at<=$2 THEN EXCLUDED.reset_at ELSE intelligence_attempts.reset_at END
        `,[user.id,now+900000]);
        await audit(user.id,"intelligence_unlock_failed","intelligence",{});
        return sendJson(res,401,{error:"رمز الدخول غير صحيح"});
      }
      await query("DELETE FROM intelligence_attempts WHERE user_id=$1",[user.id]);
      await query("INSERT INTO intelligence_sessions(user_id) VALUES($1) ON CONFLICT(user_id) DO UPDATE SET unlocked_at=NOW()",[user.id]);
      await audit(user.id,"intelligence_unlocked","intelligence",{});
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 2 && path[0] === "intelligence" && path[1] === "revoke" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await hasIntelAccess(user)) return sendJson(res,403,{error:"منطقة الاستخبارات مقفلة"});
      const id=Number(body.user_id);
      const target=await query("SELECT id,sector_id FROM users WHERE id=$1",[id]);
      if (!target.length || target[0].sector_id!=="intelligence") return sendJson(res,404,{error:"المستخدم غير موجود في الاستخبارات"});
      await query("DELETE FROM intelligence_sessions WHERE user_id=$1",[id]);
      await query("UPDATE users SET active=FALSE WHERE id=$1 AND sector_id='intelligence'",[id]);
      await destroyAllSessionsForUser(id);
      await audit(user.id,"intelligence_member_revoked","intelligence",{user_id:id});
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 2 && path[0] === "intelligence" && path[1] === "search" && method === "GET") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (!await hasIntelAccess(user)) return sendJson(res,403,{error:"منطقة الاستخبارات مقفلة"});
      const url=new URL(req.url,"https://portal.invalid");
      const search=String(url.searchParams.get("q") || "").trim().slice(0,80);
      if (search.length<2) return sendJson(res,400,{error:"اكتب حرفين على الأقل"});
      const pattern=`%${search}%`;
      const [users,applications]=await Promise.all([
        query("SELECT id,username,display_name,role,sector_id,active,created_at FROM users WHERE username ILIKE $1 OR display_name ILIKE $1 LIMIT 50",[pattern]),
        query("SELECT id,applicant_name,sector_id,status,created_at FROM applications WHERE applicant_name ILIKE $1 LIMIT 50",[pattern])
      ]);
      await audit(user.id,"intelligence_search","intelligence",{users_found:users.length,applications_found:applications.length});
      return sendJson(res,200,{users:users.map(item=>({...item,id:Number(item.id)})),applications:applications.map(item=>({...item,id:Number(item.id)}))});
    }
    if (path.length === 2 && path[0] === "owner" && path[1] === "users" && method === "GET") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (user.role!=="owner") return sendJson(res,403,{error:"هذه العملية للأونر الأعلى فقط"});
      const users=await query("SELECT id,username,display_name,role,sector_id,active,created_at FROM users ORDER BY id DESC");
      return sendJson(res,200,users.map(item=>({...item,id:Number(item.id)})));
    }
    if (path.length === 2 && path[0] === "owner" && path[1] === "dashboard" && method === "GET") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (user.role!=="owner") return sendJson(res,403,{error:"هذه العملية للأونر الأعلى فقط"});
      const rows=await query(`
        SELECT
          (SELECT COUNT(*) FROM users WHERE active=TRUE) AS active_users,
          (SELECT COUNT(*) FROM sectors) AS sectors,
          (SELECT COUNT(*) FROM applications) AS applications,
          (SELECT COUNT(*) FROM applications WHERE status='pending') AS pending_applications,
          (SELECT COUNT(*) FROM sector_reports WHERE status='open') AS open_reports,
          (SELECT COUNT(*) FROM vault_ledger WHERE kind='withdrawal' AND status='pending') AS pending_withdrawals,
          (SELECT COUNT(*) FROM discord_outbox WHERE sent_at IS NULL) AS pending_discord
      `);
      return sendJson(res,200,Object.fromEntries(Object.entries(rows[0]).map(([key,value])=>[key,Number(value)])));
    }
    if (path.length === 2 && path[0] === "owner" && path[1] === "users" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (user.role!=="owner") return sendJson(res,403,{error:"هذه العملية للأونر الأعلى فقط"});
      const username=String(body.username || "").trim().slice(0,80),password=String(body.password || "");
      const displayName=String(body.display_name || "").trim().slice(0,80),role=body.role;
      const sectorId=body.sector_id || null;
      if (!username || !displayName || password.length<12 || Buffer.byteLength(password,"utf8")>72 ||
        !["owner","sector_leader","sector_deputy","member"].includes(role)) return sendJson(res,400,{error:"تحقق من بيانات الحساب وكلمة المرور"});
      if (role!=="owner" && !(await query("SELECT id FROM sectors WHERE id=$1",[sectorId])).length) return sendJson(res,400,{error:"قطاع غير صالح"});
      if (["sector_leader","sector_deputy"].includes(role)) {
        const col=role==="sector_leader"?"leader_id":"deputy_id";
        const leader=await query(`SELECT ${col} AS id FROM sectors WHERE id=$1`,[sectorId]);
        if (leader[0]?.id) return sendJson(res,409,{error:"القطاع لديه قائد أو نائب معيّن بالفعل"});
      }
      const hash=bcrypt.hashSync(password,12);
      const inserted=await query(`
        WITH new_user AS (
          INSERT INTO users(username,password_hash,display_name,role,sector_id)
          VALUES($1,$2,$3,$4,$5) ON CONFLICT(username) DO NOTHING RETURNING id
        ), assigned AS (
          UPDATE sectors SET
            leader_id=CASE WHEN $4='sector_leader' THEN (SELECT id FROM new_user) ELSE leader_id END,
            deputy_id=CASE WHEN $4='sector_deputy' THEN (SELECT id FROM new_user) ELSE deputy_id END
          WHERE id=$6 AND $4 IN ('sector_leader','sector_deputy') AND EXISTS(SELECT 1 FROM new_user)
          RETURNING id
        )
        SELECT id FROM new_user
      `,[username,hash,displayName,role,role==="owner"?null:sectorId,sectorId]);
      if (!inserted.length) return sendJson(res,409,{error:"اسم المستخدم مستخدم مسبقاً"});
      const id=Number(inserted[0].id);
      await audit(user.id,"user_created",role==="owner"?null:sectorId,{new_user_id:id,role});
      return sendJson(res,201,{ok:true,id});
    }
    if (path.length === 4 && path[0] === "owner" && path[1] === "users" && path[3] === "status" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (user.role!=="owner") return sendJson(res,403,{error:"هذه العملية للأونر الأعلى فقط"});
      const id=Number(path[2]),active=body.active===true;
      const target=await query("SELECT id,role FROM users WHERE id=$1",[id]);
      if (!target.length) return sendJson(res,404,{error:"الحساب غير موجود"});
      if (target[0].role==="owner" && !active) return sendJson(res,403,{error:"لا يمكن تعطيل الأونر الأعلى"});
      await query("UPDATE users SET active=$1 WHERE id=$2",[active,id]);
      if (!active) {
        await destroyAllSessionsForUser(id);
        await query("DELETE FROM intelligence_sessions WHERE user_id=$1",[id]);
      }
      await audit(user.id,active?"user_enabled":"user_disabled",null,{target_user_id:id});
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 4 && path[0] === "owner" && path[1] === "users" && path[3] === "password" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (user.role!=="owner") return sendJson(res,403,{error:"هذه العملية للأونر الأعلى فقط"});
      const id=Number(path[2]),password=String(body.password || "");
      if (password.length<12 || Buffer.byteLength(password,"utf8")>72) return sendJson(res,400,{error:"كلمة المرور يجب أن تكون 12 حرفاً على الأقل ولا تتجاوز 72 بايت"});
      const rows=await query("UPDATE users SET password_hash=$1 WHERE id=$2 RETURNING id",[bcrypt.hashSync(password,12),id]);
      if (!rows.length) return sendJson(res,404,{error:"الحساب غير موجود"});
      await destroyAllSessionsForUser(id);
      await audit(user.id,"password_changed",null,{target_user_id:id});
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 4 && path[0] === "owner" && path[1] === "sectors" && path[3] === "leadership" && method === "PUT") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (user.role!=="owner") return sendJson(res,403,{error:"هذه العملية للأونر الأعلى فقط"});
      const sectorId=path[2],leaderId=body.leader_id==null?null:Number(body.leader_id),deputyId=body.deputy_id==null?null:Number(body.deputy_id);
      const sector=await query("SELECT leader_id,deputy_id FROM sectors WHERE id=$1",[sectorId]);
      if (!sector.length) return sendJson(res,404,{error:"القطاع غير موجود"});
      if (leaderId!==null && leaderId===deputyId) return sendJson(res,400,{error:"القائد والنائب يجب أن يكونا حسابين مختلفين"});
      for (const id of [leaderId,deputyId]) {
        if (id!==null && !(await query("SELECT id FROM users WHERE id=$1 AND sector_id=$2 AND active=TRUE",[id,sectorId])).length) return sendJson(res,400,{error:"عضو القيادة غير صالح لهذا القطاع"});
      }
      await query(`
        WITH previous AS (
          SELECT leader_id,deputy_id FROM sectors WHERE id=$1
        ), changed_sector AS (
          UPDATE sectors SET leader_id=$2,deputy_id=$3 WHERE id=$1 RETURNING id
        )
        UPDATE users SET
          role=CASE
            WHEN id=$2 THEN 'sector_leader'
            WHEN id=$3 THEN 'sector_deputy'
            WHEN id IN (SELECT leader_id FROM previous UNION SELECT deputy_id FROM previous) THEN 'member'
            ELSE role
          END,
          sector_id=CASE WHEN id=$2 OR id=$3 THEN $1 ELSE sector_id END
        WHERE (id=$2 OR id=$3 OR id IN (SELECT leader_id FROM previous UNION SELECT deputy_id FROM previous))
          AND EXISTS(SELECT 1 FROM changed_sector)
      `,[sectorId,leaderId,deputyId]);
      await audit(user.id,"sector_leadership_updated",sectorId,{leader_id:leaderId,deputy_id:deputyId});
      return sendJson(res,200,{ok:true});
    }
    if (path.length === 2 && path[0] === "owner" && path[1] === "audit" && method === "GET") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (user.role!=="owner") return sendJson(res,403,{error:"هذه العملية للأونر الأعلى فقط"});
      const rows=await query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 500");
      return sendJson(res,200,rows.map(row=>({...row,id:Number(row.id),actor_id:row.actor_id===null?null:Number(row.actor_id)})));
    }
    if (path.length === 2 && path[0] === "owner" && path[1] === "backup" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (user.role!=="owner") return sendJson(res,403,{error:"هذه العملية للأونر الأعلى فقط"});
      const tableNames=["users","sectors","applications","ranks","sector_members","promotions","violations","sector_reports","sector_activity","vault_ledger","withdrawal_approvals","audit_log","intelligence_sessions"];
      const backup={format:"rmh-rp-postgres-backup-v1",created_at:new Date().toISOString(),tables:{}};
      const tableData=await Promise.all(tableNames.map(table=>query(`SELECT * FROM ${table}`)));
      tableNames.forEach((table,index)=>{backup.tables[table]=tableData[index];});
      const filename=`rmh-backup-${new Date().toISOString().replace(/[:.]/g,"-")}.json`;
      await audit(user.id,"database_backup_created",null,{backup_name:filename});
      return sendJson(res,201,{ok:true,backup:filename,data:backup});
    }
    if (path.length === 3 && path[0] === "owner" && path[1] === "discord" && path[2] === "retry" && method === "POST") {
      if (!user) return sendJson(res,401,{error:"سجّل الدخول أولاً"});
      if (user.role!=="owner") return sendJson(res,403,{error:"هذه العملية للأونر الأعلى فقط"});
      if (!webhookUrl()) return sendJson(res,400,{error:"Webhook غير مضبوط أو رابطه غير صالح"});
      return sendJson(res,200,await retryDiscordOutbox(true));
    }
    return sendJson(res,404,{error:"المسار غير موجود"});
  } catch(error) {
    jsonResponseError(res,error);
  }
}

module.exports = handler;
