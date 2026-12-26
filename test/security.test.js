const { test } = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const net = require("node:net");
const Database = require("better-sqlite3");

async function freePort() {
  const server = net.createServer();
  await new Promise(resolve => server.listen(0,"127.0.0.1",resolve));
  const port = server.address().port;
  await new Promise(resolve => server.close(resolve));
  return port;
}

test("authentication, CSRF, sector isolation, intelligence, applications and two-party withdrawals", async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(),"rmh-portal-"));
  const port = await freePort();
  const ownerPassword = "test-owner-password-123";
  const intelligenceCode = "test-intelligence-code-123456";
  const legacyDb = new Database(path.join(directory,"test.sqlite"));
  legacyDb.exec(`CREATE TABLE applications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,sector_id TEXT NOT NULL,applicant_name TEXT NOT NULL,
    discord_name TEXT,answers_json TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',
    reviewed_by INTEGER,review_note TEXT,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  )`);
  legacyDb.close();
  const child = spawn(process.execPath,["server.js"],{
    cwd:path.resolve(__dirname,".."),
    env:{ ...process.env,NODE_ENV:"test",PORT:String(port),DB_FILE:path.join(directory,"test.sqlite"),
      SESSION_SECRET:"test-session-secret-long-random-value",BOOTSTRAP_OWNER_USERNAME:"test-owner",
      BOOTSTRAP_OWNER_PASSWORD:ownerPassword,INTELLIGENCE_ACCESS_CODE:intelligenceCode },
    stdio:["ignore","ignore","pipe"]
  });
  let stderr="";
  child.stderr.on("data",chunk => { stderr += chunk; });
  const origin=`http://127.0.0.1:${port}`;
  t.after(() => { child.kill(); fs.rmSync(directory,{ recursive:true,force:true }); });
  let ready=false;
  for (let attempt=0;attempt<60;attempt++) {
    if (child.exitCode !== null) break;
    try { if ((await fetch(`${origin}/api/sectors`)).ok) { ready=true; break; } } catch {}
    await new Promise(resolve => setTimeout(resolve,100));
  }
  assert.equal(ready,true,`server did not start: ${stderr}`);
  let cookie="",csrfToken="";
  async function call(url,{ method="GET",body,token=true }={}) {
    if (token && method !== "GET") {
      const csrf=await fetch(`${origin}/api/csrf`,{ headers:cookie?{Cookie:cookie}:{}}); const csrfData=await csrf.json();
      csrfToken=csrfData.csrfToken;
      const setCookie=csrf.headers.get("set-cookie"); if(setCookie) cookie=setCookie.split(";")[0];
    }
    const headers={}; if(cookie) headers.Cookie=cookie;
    if(method !== "GET") headers["Content-Type"]="application/json";
    if(token && method !== "GET") headers["X-CSRF-Token"]=csrfToken;
    const response=await fetch(`${origin}${url}`,{ method,headers,body:body===undefined?undefined:JSON.stringify(body) });
    const setCookie=response.headers.get("set-cookie"); if(setCookie) cookie=setCookie.split(";")[0];
    return { response,data:await response.json().catch(()=>({})) };
  }
  async function login(username,password) {
    const result=await call("/api/login",{ method:"POST",body:{ username,password } });
    assert.equal(result.response.status,200,JSON.stringify(result.data)); csrfToken=result.data.csrfToken; return result.data.user;
  }
  let result=await call("/api/health"); assert.deepEqual(result.data,{ok:true});
  result=await call("/api/sectors"); assert.equal(result.response.status,200); assert.equal(result.data.length,10);
  result=await call("/api/owner/dashboard"); assert.equal(result.response.status,401);
  result=await call("/api/sectors/finance/vault"); assert.equal(result.response.status,401);
  result=await call("/api/sectors/intelligence/public"); assert.equal(result.response.status,401);
  const firstApplication={
    sector_id:"finance",applicant_name:"مقدم اختبار",applicant_age:24,
    discord_name:"tester",answers:["طلب انضمام"],request_id:"request-test-application-01"
  };
  result=await call("/api/applications",{method:"POST",body:{...firstApplication,applicant_age:12,request_id:"request-test-age-001"}});
  assert.equal(result.response.status,400);
  result=await call("/api/applications",{method:"POST",body:{...firstApplication,website:"bot"}});
  assert.equal(result.response.status,400);
  result=await call("/api/applications",{ method:"POST",body:firstApplication });
  assert.equal(result.response.status,201);
  const applicationId=result.data.id;
  assert.equal(result.data.notification,"not_configured");
  result=await call("/api/applications",{ method:"POST",body:firstApplication });
  assert.equal(result.response.status,200);
  assert.equal(result.data.duplicate,true);
  const secondApplication={...firstApplication,applicant_name:"مقدم آخر",request_id:"request-test-application-02"};
  result=await call("/api/applications",{ method:"POST",body:secondApplication });
  assert.equal(result.response.status,201);
  const rejectedApplicationId=result.data.id;

  await login("test-owner",ownerPassword);
  result=await call("/api/applications/"+applicationId+"/decision",{ method:"POST",body:{ decision:"accepted" },token:false }); assert.equal(result.response.status,403);
  result=await call("/api/applications/"+applicationId+"/decision",{ method:"POST",body:{ decision:"accepted" } });
  assert.equal(result.response.status,200); assert.equal(result.data.notification,"not_configured");
  result=await call("/api/applications/"+applicationId+"/decision",{ method:"POST",body:{ decision:"rejected" } }); assert.equal(result.response.status,409);
  result=await call("/api/applications/"+rejectedApplicationId+"/decision",{ method:"POST",body:{ decision:"rejected",note:"لا تنطبق الشروط" } }); assert.equal(result.response.status,200);

  async function createUser(username,role,sectorId,password) {
    const response=await call("/api/owner/users",{ method:"POST",body:{ username,password,display_name:username,role,sector_id:sectorId } });
    assert.equal(response.response.status,201,JSON.stringify(response.data));
    return response.data.id;
  }
  await createUser("test-leader","sector_leader","finance","leader-password-123");
  await createUser("test-deputy","sector_deputy","finance","deputy-password-123");
  await createUser("test-intel","sector_leader","intelligence","intel-password-123");
  await createUser("test-intel-deputy","sector_deputy","intelligence","intel-deputy-password-123");

  result=await call("/api/sectors/finance/vault/deposit",{ method:"POST",body:{ amount:100,reason:"اختبار" } }); assert.equal(result.response.status,201);
  result=await call("/api/sectors/finance/vault/withdrawals",{ method:"POST",body:{ amount:60,reason:"اختبار موافقات" } }); assert.equal(result.response.status,201);
  const withdrawalId=result.data.id;

  await login("test-leader","leader-password-123");
  result=await call("/api/owner/dashboard"); assert.equal(result.response.status,403);
  result=await call("/api/sectors/finance/applications");
  assert.equal(result.response.status,200);
  assert.equal(result.data.find(application=>application.id===applicationId).applicant_age,24);
  assert.equal(result.data.find(application=>application.id===applicationId).reviewer_name,"الأونر الأعلى");
  assert.equal(result.data.find(application=>application.id===rejectedApplicationId).status,"rejected");
  result=await call("/api/sectors/finance/ranks",{method:"POST",body:{name:"رتبة اختبار",level:2}});
  assert.equal(result.response.status,201);
  const rankId=result.data.id;
  result=await call("/api/sectors/finance/members",{method:"POST",body:{member_name:"عضو اختبار",rank_id:rankId}});
  assert.equal(result.response.status,201);
  const memberId=result.data.id;
  result=await call(`/api/sectors/finance/members/${memberId}/violation`,{method:"POST",body:{reason:"مخالفة اختبار"}});
  assert.equal(result.response.status,201);
  result=await call("/api/sectors/finance/reports",{method:"POST",body:{title:"تقرير اختبار",details:"تفاصيل التقرير"}});
  assert.equal(result.response.status,201);
  const reportId=result.data.id;
  result=await call("/api/sectors/finance/details");
  assert.equal(result.response.status,200);
  assert.equal(result.data.reports.find(report=>report.id===reportId).status,"open");
  assert.equal(result.data.violations.some(violation=>violation.member_id===memberId),true);
  result=await call(`/api/sectors/finance/reports/${reportId}/status`,{method:"POST",body:{status:"closed"}});
  assert.equal(result.response.status,200);
  result=await call("/api/sectors/finance/details");
  assert.equal(result.data.reports.find(report=>report.id===reportId).status,"closed");
  result=await call("/api/sectors/finance/public");
  assert.equal(result.data.ranks.some(rank=>rank.name==="رتبة اختبار"),true);
  assert.equal(result.data.members.some(member=>member.member_name==="عضو اختبار"),true);
  result=await call(`/api/sectors/finance/vault/withdrawals/${withdrawalId}/approve`,{ method:"POST",body:{} }); assert.equal(result.response.status,200); assert.equal(result.data.status,"pending");
  result=await call(`/api/sectors/finance/vault/withdrawals/${withdrawalId}/approve`,{ method:"POST",body:{} }); assert.equal(result.response.status,409);
  result=await call("/api/sectors/intelligence/details"); assert.equal(result.response.status,403);

  await login("test-deputy","deputy-password-123");
  result=await call(`/api/sectors/finance/vault/withdrawals/${withdrawalId}/approve`,{ method:"POST",body:{} }); assert.equal(result.response.status,200); assert.equal(result.data.status,"posted");
  result=await call(`/api/sectors/finance/vault/withdrawals/${withdrawalId}/approve`,{ method:"POST",body:{} }); assert.equal(result.response.status,404);

  await login("test-intel","intel-password-123");
  for(let attempt=0;attempt<5;attempt++) {
    result=await call("/api/intelligence/unlock",{ method:"POST",body:{ code:"wrong-code" } }); assert.equal(result.response.status,401);
  }
  result=await call("/api/intelligence/unlock",{ method:"POST",body:{ code:intelligenceCode } }); assert.equal(result.response.status,429);
  await login("test-intel-deputy","intel-deputy-password-123");
  result=await call("/api/intelligence/unlock",{ method:"POST",body:{ code:intelligenceCode } }); assert.equal(result.response.status,200);
  result=await call("/api/sectors/intelligence/public"); assert.equal(result.response.status,200);
  result=await call("/api/intelligence/search?q=test"); assert.equal(result.response.status,200);
  await call("/api/logout",{ method:"POST" });
  await login("test-intel-deputy","intel-deputy-password-123");
  result=await call("/api/intelligence/search?q=test"); assert.equal(result.response.status,403);

  await login("test-owner",ownerPassword);
  result=await call("/api/owner/audit"); assert.equal(result.response.status,200);
  result=await call("/api/owner/dashboard"); assert.equal(result.response.status,200);
  assert.equal(result.data.active_users,5);
  assert.equal(result.data.sectors,10);
  assert.equal(result.data.applications,2);
  assert.equal(result.data.pending_applications,0);
  assert.equal(result.data.open_reports,0);
  assert.equal(JSON.stringify(result.data).includes(ownerPassword),false);

  for(let attempt=0;attempt<5;attempt++) {
    result=await call("/api/login",{ method:"POST",body:{ username:"bad-login",password:"guess" } }); assert.equal(result.response.status,401);
  }
  result=await call("/api/login",{ method:"POST",body:{ username:"bad-login",password:"guess" } }); assert.equal(result.response.status,429);
});
