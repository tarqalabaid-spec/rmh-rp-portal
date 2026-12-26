const $ = selector => document.querySelector(selector);
let csrfToken = "";
let me = null;
let applicationRequestId = null;
const sectors = [
 ["admin","الإدارة العليا"],["general","الإدارة العامة"],["finance","الإدارة المالية"],
 ["legal","الإدارة القانونية"],["media","الإدارة الإعلامية"],["military","القطاع العسكري"],
 ["police","قطاع الشرطة"],["traffic","قطاع المرور"],["intelligence","قطاع الاستخبارات"],
 ["gangs","قطاع العصابات"]
];
const adminQuestions = ["ما اسمك داخل الرول بلاي؟","ما خبرتك السابقة في الإدارة؟","لماذا تريد الانضمام إلى RMH RP؟","كيف تتعامل مع مخالفة يرتكبها صديقك؟","كيف تحل خلافاً بين عضوين؟","كم ساعة تستطيع التواجد يومياً؟","كيف تحافظ على سرية معلومات الإدارة؟","هل تتعهد بعدم إساءة استخدام الصلاحيات؟"];
const sectorQuestions = ["ما اسمك داخل الرول بلاي؟","ما خبرتك في هذا القطاع؟","لماذا تريد الانضمام؟","ما المهارات التي تقدمها؟","كيف تتعامل مع مخالفة لقوانين القطاع؟","كم ساعة تستطيع التواجد يومياً؟"];

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, char => ({ "&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;" }[char]));
}
async function api(url, options = {}) {
  if (!csrfToken) {
    const csrfResponse = await fetch("/api/csrf");
    const csrfData = await csrfResponse.json().catch(() => ({}));
    if (!csrfResponse.ok || !csrfData.csrfToken) throw new Error(csrfData.error || "تعذر تهيئة جلسة الحماية");
    csrfToken = csrfData.csrfToken;
  }
  const headers = { "Content-Type":"application/json", "X-CSRF-Token":csrfToken, ...(options.headers || {}) };
  const response = await fetch(url,{ ...options, headers });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "حدث خطأ");
  return data;
}
async function initialize() {
  renderSectors();
  renderQuestions();
  try {
    await api("/api/csrf");
    await openSectorPage();
    const meResponse = await fetch("/api/me");
    if (!meResponse.ok) throw new Error("تعذر التحقق من جلسة الإدارة");
    me = (await meResponse.json()).user;
    if (me) await loadWorkspace();
  } catch (error) {
    const message = document.createElement("p");
    message.className = "msg";
    message.textContent = "القطاعات ظاهرة، لكن خدمات الإدارة والتقديم غير متاحة حالياً. يلزم ضبط الخادم وقاعدة البيانات.";
    message.dataset.backendWarning = "true";
    const main = document.querySelector("main");
    if (main && !main.querySelector("[data-backend-warning]")) main.prepend(message);
    console.error("RMH RP backend initialization failed:", error);
  }
}
function sectorName(sectorId) {
  return sectors.find(sector => sector[0] === sectorId)?.[1] || sectorId;
}
function renderSectors() {
  $("#sectorGrid").innerHTML = sectors.map(([id,name]) => `<a class="sector sector-link" href="#sector/${id}"><div class="eyebrow">RMH RP SECTOR</div><h3>${escapeHtml(name)}</h3><p>صفحة القطاع · القيادة · الرتب · الأعضاء</p></a>`).join("");
  $("#applySector").innerHTML = sectors.map(([id,name]) => `<option value="${id}">${escapeHtml(name)}</option>`).join("");
}
function renderQuestions() {
  const questions = $("#applySector").value === "admin" ? adminQuestions : sectorQuestions;
  $("#questions").innerHTML = questions.map((question,index) => `<label>${index+1}. ${escapeHtml(question)}<textarea required maxlength="1500" data-answer="${index}"></textarea></label>`).join("");
}
$("#applySector").addEventListener("change",renderQuestions);
$("#applyForm").addEventListener("submit",async event => {
  event.preventDefault();
  try {
    if (!applicationRequestId) applicationRequestId = crypto.randomUUID();
    const answers = [...document.querySelectorAll("[data-answer]")].map(input => input.value.trim());
    const data = await api("/api/applications",{ method:"POST",body:JSON.stringify({
      sector_id:$("#applySector").value,applicant_name:$("#appName").value,
      applicant_age:Number($("#appAge").value),discord_name:$("#discordName").value,
      answers,request_id:applicationRequestId,website:$('[name="website"]').value
    }) });
    const notification = data.notification === "sent" ? " أُرسل إشعار Discord."
      : data.notification === "not_configured"
      ? " تعذّر إرسال إشعار Discord لأن الرابط غير مضبوط."
      : data.notification === "queued" ? " الإشعار محفوظ لإعادة المحاولة من لوحة الأونر."
      : "";
    $("#applyMsg").textContent = `تم استلام طلبك بنجاح. رقم الطلب: ${data.id}.${notification}`;
    applicationRequestId = null;
    event.target.reset();
    renderQuestions();
  } catch (error) { $("#applyMsg").textContent = error.message; }
});
$("#loginOpen").onclick = () => $("#loginModal").classList.remove("hidden");
$("#loginClose").onclick = () => $("#loginModal").classList.add("hidden");
$("#loginForm").addEventListener("submit",async event => {
  event.preventDefault();
  try {
    const data = await api("/api/login",{ method:"POST",body:JSON.stringify({ username:$("#loginUser").value,password:$("#loginPass").value }) });
    me = data.user; csrfToken = data.csrfToken;
    $("#loginModal").classList.add("hidden");
    await loadWorkspace();
  } catch (error) { $("#loginMsg").textContent = error.message; }
});
$("#logout").onclick = async () => {
  await api("/api/logout",{ method:"POST" }); me=null;
  $("#workspace").classList.add("hidden");
};
$("#logoutAll").onclick = async () => {
  try { await api("/api/logout-all",{ method:"POST" }); me=null; $("#workspace").classList.add("hidden"); }
  catch(error) { alert(error.message); }
};
window.addEventListener("hashchange",openSectorPage);

async function openSectorPage() {
  const match = location.hash.match(/^#sector\/([a-z0-9_-]+)$/);
  const page = $("#sectorPage");
  if (!match) { page.classList.add("hidden"); return; }
  page.classList.remove("hidden");
  page.innerHTML = "<p>جارٍ تحميل القطاع…</p>";
  try {
    const sector = await api(`/api/sectors/${encodeURIComponent(match[1])}/public`);
    page.innerHTML = `<div class="row"><a class="outline" href="#sectors">العودة إلى القطاعات</a><a class="btn" href="#apply" data-action="apply-sector" data-sector="${escapeHtml(sector.id)}">تقديم طلب</a></div>
      <div class="eyebrow">RMH RP SECTOR</div><h2>${escapeHtml(sector.name)}</h2><p>${escapeHtml(sector.description || "")}</p>
      <p>القائد: ${escapeHtml(sector.leader_name || "غير معيّن")} · النائب: ${escapeHtml(sector.deputy_name || "غير معيّن")}</p>
      <h3>الرتب</h3>${sector.ranks.map(rank => `<div class="item">${escapeHtml(rank.name)} · ${rank.level}</div>`).join("") || "<p>لا توجد رتب منشورة.</p>"}
      <h3>الأعضاء</h3>${sector.members.map(member => `<div class="item">${escapeHtml(member.member_name)} · ${escapeHtml(member.rank_name || "بدون رتبة")}</div>`).join("") || "<p>لا توجد أسماء أعضاء منشورة.</p>"}`;
  } catch(error) {
    page.innerHTML = `<p class="msg">${escapeHtml(error.message)}</p>${match[1] === "intelligence" ? `<button class="outline" data-action="login">دخول المصرح لهم</button>` : ""}`;
  } finally {
    if (location.hash === `#sector/${match[1]}`) page.scrollIntoView({ behavior:"smooth", block:"start" });
  }
}

async function loadWorkspace() {
  const workspace = $("#workspace");
  workspace.classList.remove("hidden");
  const body = $("#workspaceBody");
  body.innerHTML = `<h3>مرحباً ${escapeHtml(me.display_name)}</h3><p class="small">الدور: ${escapeHtml(me.role)} · القطاع: ${escapeHtml(me.sector_id || "جميع القطاعات")}</p>`;
  body.innerHTML += `<details class="item"><summary>تغيير كلمة المرور</summary><form id="changePassword"><label>كلمة المرور الحالية<input name="current_password" type="password" required></label><label>كلمة المرور الجديدة (12 حرفاً على الأقل)<input name="new_password" type="password" minlength="12" required></label><button class="outline">تغيير كلمة المرور</button></form></details>`;
  $("#changePassword").onsubmit = async event => {
    event.preventDefault();
    try {
      await api("/api/me/password",{ method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(event.target))) });
      alert("تغيرت كلمة المرور وتم إنهاء الجلسات. سجّل الدخول مجدداً."); location.reload();
    } catch(error) { alert(error.message); }
  };
  if (me.role === "owner") renderOwner(body);
  else if (["sector_leader","sector_deputy"].includes(me.role)) renderSectorManager(body,me.sector_id);
  else body.innerHTML += "<p>لا توجد صلاحيات إدارية لحسابك.</p>";
}

function renderOwner(body) {
  body.innerHTML += `
    <h3>إنشاء حساب إداري</h3><form id="createUser" class="panel">
      <label>اسم المستخدم<input name="username" required maxlength="80"></label>
      <label>الاسم الظاهر<input name="display_name" required maxlength="80"></label>
      <label>كلمة مرور مؤقتة<input name="password" type="password" minlength="12" maxlength="72" required></label>
      <label>الدور<select name="role"><option value="sector_leader">قائد قطاع</option><option value="sector_deputy">نائب قطاع</option><option value="member">عضو</option><option value="owner">أونر</option></select></label>
      <label>القطاع<select name="sector_id">${sectors.map(([id,name]) => `<option value="${id}">${escapeHtml(name)}</option>`).join("")}</select></label>
      <button class="btn">إنشاء الحساب</button><p id="createMsg" class="msg"></p>
    </form><div class="row"><button id="showDashboard" class="outline">ملخص الإدارة</button><button id="showUsers" class="outline">الحسابات</button><button id="showSectors" class="outline">إدارة قيادة القطاعات</button><button id="showAudit" class="outline">سجل التدقيق</button><button id="createBackup" class="outline">تنزيل نسخة احتياطية</button><button id="retryDiscord" class="outline">إعادة إرسال إشعارات Discord</button></div><div id="ownerData"></div>`;
  $("#createUser").onsubmit = async event => {
    event.preventDefault();
    try { await api("/api/owner/users",{ method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(event.target))) }); $("#createMsg").textContent="تم إنشاء الحساب"; event.target.reset(); }
    catch(error) { $("#createMsg").textContent=error.message; }
  };
  $("#showDashboard").onclick = async () => {
    try {
      const totals = await api("/api/owner/dashboard");
      const cards = [
        ["المستخدمون النشطون",totals.active_users],["القطاعات",totals.sectors],
        ["إجمالي التقديمات",totals.applications],["التقديمات المعلقة",totals.pending_applications],
        ["التقارير المفتوحة",totals.open_reports],["طلبات السحب المعلقة",totals.pending_withdrawals],
        ["إشعارات Discord المعلقة",totals.pending_discord]
      ];
      $("#ownerData").innerHTML = `<div class="stats-grid">${cards.map(([label,value]) => `<div class="item stat-card"><span class="small">${escapeHtml(label)}</span><strong>${Number(value)}</strong></div>`).join("")}</div>`;
    } catch(error) { alert(error.message); }
  };
  $("#showAudit").onclick = async () => {
    const logs = await api("/api/owner/audit");
    $("#ownerData").innerHTML = logs.map(log => `<div class="item"><b>${escapeHtml(log.action)}</b> · ${escapeHtml(log.sector_id || "عام")}<div class="small">${escapeHtml(log.created_at)}</div></div>`).join("");
  };
  $("#showUsers").onclick = async () => {
    const users = await api("/api/owner/users");
    $("#ownerData").innerHTML = users.map(user => `<div class="item"><b>${escapeHtml(user.display_name)}</b> · ${escapeHtml(user.username)} · ${escapeHtml(user.role)} · ${escapeHtml(user.sector_id || "عام")}${user.role !== "owner" ? `<div class="row"><button class="outline" data-action="user-status" data-id="${user.id}" data-active="${user.active ? 0 : 1}">${user.active ? "تعطيل" : "تفعيل"}</button></div>` : ""}</div>`).join("");
  };
  $("#showSectors").onclick = async () => {
    const [sectorList,users] = await Promise.all([api("/api/sectors"),api("/api/owner/users")]);
    $("#ownerData").innerHTML = sectorList.map(sector => {
      const eligible = users.filter(user => user.active && user.sector_id === sector.id);
      return `<form class="item leadershipForm" data-sector="${escapeHtml(sector.id)}"><b>${escapeHtml(sector.name)}</b>
        <label>القائد<select name="leader_id"><option value="">غير معيّن</option>${eligible.map(user => `<option value="${user.id}" ${user.id===sector.leader_id?"selected":""}>${escapeHtml(user.display_name)}</option>`).join("")}</select></label>
        <label>النائب<select name="deputy_id"><option value="">غير معيّن</option>${eligible.map(user => `<option value="${user.id}" ${user.id===sector.deputy_id?"selected":""}>${escapeHtml(user.display_name)}</option>`).join("")}</select></label><button class="outline">حفظ القيادة</button></form>`;
    }).join("");
    document.querySelectorAll(".leadershipForm").forEach(form => form.onsubmit = async event => {
      event.preventDefault();
      const values = Object.fromEntries(new FormData(form));
      try { await api(`/api/owner/sectors/${form.dataset.sector}/leadership`,{ method:"PUT",body:JSON.stringify({ leader_id:values.leader_id ? Number(values.leader_id) : null,deputy_id:values.deputy_id ? Number(values.deputy_id) : null }) }); $("#showSectors").click(); }
      catch(error) { alert(error.message); }
    });
  };
  $("#createBackup").onclick = async () => {
    try {
      const data=await api("/api/owner/backup",{ method:"POST" });
      if (data.data) {
        const blob=new Blob([JSON.stringify(data.data,null,2)],{type:"application/json"});
        const link=document.createElement("a");
        link.href=URL.createObjectURL(blob); link.download=data.backup; link.click();
        setTimeout(() => URL.revokeObjectURL(link.href),1000);
        $("#ownerData").innerHTML=`<div class="item">تم تنزيل النسخة: ${escapeHtml(data.backup)}</div>`;
      } else {
        $("#ownerData").innerHTML=`<div class="item">تم إنشاء النسخة على الخادم: ${escapeHtml(data.backup)}</div>`;
      }
    }
    catch(error) { alert(error.message); }
  };
  $("#retryDiscord").onclick = async () => {
    try {
      const result=await api("/api/owner/discord/retry",{method:"POST",body:"{}"});
      $("#ownerData").innerHTML=`<div class="item">تمت معالجة ${result.processed} إشعاراً؛ أُرسل ${result.sent} وبقي ${result.pending} في الانتظار.</div>`;
    } catch(error) { alert(error.message); }
  };
}
window.setUserStatus = async (id,active) => {
  try { await api(`/api/owner/users/${id}/status`,{ method:"POST",body:JSON.stringify({ active:!!active }) }); $("#showUsers").click(); }
  catch(error) { alert(error.message); }
};

function renderSectorManager(body,sectorId) {
  body.innerHTML += `
    <h3>إدارة ${escapeHtml(sectorName(sectorId))}</h3>
    <div class="row"><button id="loadApps" class="outline">التقديمات</button><button id="loadVault" class="outline">الخزنة</button><button id="loadDetails" class="outline">الأعضاء والرتب والتقارير</button>${sectorId === "intelligence" ? `<button id="intelUnlock" class="outline">منطقة الاستخبارات</button>` : ""}</div><div id="sectorData"></div>`;
  $("#loadApps").onclick = async () => {
    const applications = await api(`/api/sectors/${sectorId}/applications`);
    $("#sectorData").innerHTML = applications.map(application => `<div class="item"><b>#${application.id} · ${escapeHtml(application.applicant_name)} · ${Number(application.applicant_age)} سنة</b><p>${escapeHtml(application.status)}${application.reviewer_name ? ` · راجعه ${escapeHtml(application.reviewer_name)}` : ""}</p><p>Discord: ${escapeHtml(application.discord_name || "غير مذكور")}</p>${application.answers.map((answer,index) => `<p>${index+1}. ${escapeHtml(answer)}</p>`).join("")}${application.status === "pending" ? `<textarea id="note${application.id}" maxlength="1000" placeholder="ملاحظة القرار"></textarea><div class="row"><button class="btn" data-action="application-decision" data-id="${application.id}" data-decision="accepted">قبول</button><button class="outline" data-action="application-decision" data-id="${application.id}" data-decision="rejected">رفض</button></div>` : `<p>${escapeHtml(application.review_note || "")}</p>`}</div>`).join("") || "لا توجد طلبات";
  };
  $("#loadVault").onclick = () => loadVault(sectorId);
  $("#loadDetails").onclick = async () => {
    const details = await api(`/api/sectors/${sectorId}/details`);
    $("#sectorData").innerHTML = `<p>القائد: ${escapeHtml(details.sector.leader_name || "غير معيّن")} · النائب: ${escapeHtml(details.sector.deputy_name || "غير معيّن")}</p>
      <form id="createRank"><label>اسم الرتبة<input name="name" required maxlength="80"></label><label>المستوى<input name="level" type="number" min="1" max="100" value="1" required></label><button class="outline">إضافة رتبة</button></form>
      <form id="createMember"><label>اسم العضو<input name="member_name" required maxlength="80"></label><label>الرتبة<select name="rank_id"><option value="">بدون رتبة</option>${details.ranks.map(rank => `<option value="${rank.id}">${escapeHtml(rank.name)}</option>`).join("")}</select></label><button class="outline">إضافة عضو</button></form>
      <h3>التقارير</h3><form id="createReport"><label>عنوان التقرير<input name="title" required maxlength="120"></label><label>التفاصيل<textarea name="details" required maxlength="3000"></textarea></label><button class="outline">إرسال التقرير</button></form>
      ${details.reports.map(report => `<div class="item"><b>#${report.id} · ${escapeHtml(report.title)}</b><p>${escapeHtml(report.details)}</p><p>${escapeHtml(report.status)} · ${escapeHtml(report.created_at)}</p><button class="outline" data-action="report-status" data-sector="${escapeHtml(sectorId)}" data-id="${report.id}" data-status="${report.status === "open" ? "closed" : "open"}">${report.status === "open" ? "إغلاق التقرير" : "إعادة فتح التقرير"}</button></div>`).join("") || "<p>لا توجد تقارير.</p>"}
      <h3>الرتب</h3>${details.ranks.map(rank => `<form class="item rankEdit" data-rank="${rank.id}"><input name="name" value="${escapeHtml(rank.name)}" maxlength="80" required><input name="level" type="number" min="1" max="100" value="${rank.level}" required><button class="outline">حفظ</button><button type="button" class="outline" data-action="rank-delete" data-sector="${escapeHtml(sectorId)}" data-id="${rank.id}">حذف</button></form>`).join("")}
      <h3>الأعضاء</h3>${details.members.filter(member => member.active).map(member => `<div class="item">${escapeHtml(member.member_name)} · ${escapeHtml(member.rank_name || "بدون رتبة")}
        <select id="promotion${member.id}"><option value="">ترقية إلى…</option>${details.ranks.map(rank => `<option value="${rank.id}">${escapeHtml(rank.name)}</option>`).join("")}</select>
        <button class="outline" data-action="member-promote" data-sector="${escapeHtml(sectorId)}" data-id="${member.id}">تسجيل ترقية</button>
        <button class="outline" data-action="member-violation" data-sector="${escapeHtml(sectorId)}" data-id="${member.id}">تسجيل مخالفة</button>
        <button class="outline" data-action="member-remove" data-sector="${escapeHtml(sectorId)}" data-id="${member.id}">إزالة</button></div>`).join("")}
      <h3>سجل الترقيات</h3>${details.promotions.map(item => `<div class="item">ترقية عضو #${item.member_id} · ${escapeHtml(item.created_at)}</div>`).join("")}
      <h3>سجل المخالفات</h3>${details.violations.map(item => `<div class="item">عضو #${item.member_id} · ${escapeHtml(item.reason)}</div>`).join("")}
      <h3>سجل النشاط</h3>${details.activity.map(item => `<div class="item">${escapeHtml(item.action)} · ${escapeHtml(item.created_at)}</div>`).join("")}`;
    $("#createRank").onsubmit = async event => {
      event.preventDefault();
      try { await api(`/api/sectors/${sectorId}/ranks`,{ method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(event.target))) }); $("#loadDetails").click(); }
      catch(error) { alert(error.message); }
    };
    $("#createMember").onsubmit = async event => {
      event.preventDefault();
      const member = Object.fromEntries(new FormData(event.target));
      if (!member.rank_id) delete member.rank_id;
      try { await api(`/api/sectors/${sectorId}/members`,{ method:"POST",body:JSON.stringify(member) }); $("#loadDetails").click(); }
      catch(error) { alert(error.message); }
    };
    $("#createReport").onsubmit = async event => {
      event.preventDefault();
      try { await api(`/api/sectors/${sectorId}/reports`,{ method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(event.target))) }); $("#loadDetails").click(); }
      catch(error) { alert(error.message); }
    };
    document.querySelectorAll(".rankEdit").forEach(form => form.onsubmit = async event => {
      event.preventDefault();
      try { await api(`/api/sectors/${sectorId}/ranks/${form.dataset.rank}`,{ method:"PUT",body:JSON.stringify(Object.fromEntries(new FormData(form))) }); $("#loadDetails").click(); }
      catch(error) { alert(error.message); }
    });
  };
  if (sectorId === "intelligence") $("#intelUnlock").onclick = unlockIntel;
}

window.deleteRank = async (sectorId,rankId) => {
  try { await api(`/api/sectors/${sectorId}/ranks/${rankId}`,{ method:"DELETE" }); $("#loadDetails").click(); }
  catch(error) { alert(error.message); }
};
window.removeMember = async (sectorId,memberId) => {
  try { await api(`/api/sectors/${sectorId}/members/${memberId}`,{ method:"DELETE" }); $("#loadDetails").click(); }
  catch(error) { alert(error.message); }
};
window.promoteMember = async (sectorId,memberId) => {
  const rankId = document.querySelector(`#promotion${memberId}`).value;
  if (!rankId) return alert("اختر رتبة أولاً");
  try { await api(`/api/sectors/${sectorId}/members/${memberId}/promote`,{ method:"POST",body:JSON.stringify({ rank_id:Number(rankId) }) }); $("#loadDetails").click(); }
  catch(error) { alert(error.message); }
};
window.recordViolation = async (sectorId,memberId) => {
  const reason = prompt("سبب المخالفة");
  if (!reason) return;
  try { await api(`/api/sectors/${sectorId}/members/${memberId}/violation`,{ method:"POST",body:JSON.stringify({ reason }) }); $("#loadDetails").click(); }
  catch(error) { alert(error.message); }
};
window.updateReportStatus = async (sectorId,reportId,status) => {
  try { await api(`/api/sectors/${sectorId}/reports/${reportId}/status`,{ method:"POST",body:JSON.stringify({ status }) }); $("#loadDetails").click(); }
  catch(error) { alert(error.message); }
};
async function loadVault(sectorId) {
  const vault = await api(`/api/sectors/${sectorId}/vault`);
  $("#sectorData").innerHTML = `<h3>الرصيد: ${vault.balance} RP</h3>
    <form id="deposit"><label>إيداع<input name="amount" type="number" min="1" required></label><label>سبب الإيداع<input name="reason" maxlength="500" required></label><button class="btn">إيداع</button></form>
    <form id="withdraw"><label>طلب سحب<input name="amount" type="number" min="1" required></label><label>سبب السحب<input name="reason" maxlength="500" required></label><button class="outline">طلب موافقة</button></form>
    <div id="vaultRows">${vault.transactions.map(tx => `<div class="item">${escapeHtml(tx.kind)} · ${tx.amount} RP · ${escapeHtml(tx.reason)} · ${escapeHtml(tx.status)}${tx.status==="pending" ? ` <button class="outline" data-action="withdrawal-approve" data-sector="${escapeHtml(sectorId)}" data-id="${tx.id}">موافقة</button> <button class="outline" data-action="withdrawal-reject" data-sector="${escapeHtml(sectorId)}" data-id="${tx.id}">رفض</button>` : ""}</div>`).join("")}</div>`;
  $("#deposit").onsubmit = async event => { event.preventDefault(); try { await api(`/api/sectors/${sectorId}/vault/deposit`,{ method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(event.target))) }); loadVault(sectorId); } catch(error) { alert(error.message); } };
  $("#withdraw").onsubmit = async event => { event.preventDefault(); try { await api(`/api/sectors/${sectorId}/vault/withdrawals`,{ method:"POST",body:JSON.stringify(Object.fromEntries(new FormData(event.target))) }); loadVault(sectorId); } catch(error) { alert(error.message); } };
}
window.applicationDecision = async (id,decision) => {
  try {
    const result=await api(`/api/applications/${id}/decision`,{ method:"POST",body:JSON.stringify({ decision,note:$("#note"+id)?.value || "" }) });
    const message=result.notification==="sent" ? "تم حفظ القرار وإرسال إشعار Discord." :
      result.notification==="queued" ? "تم حفظ القرار؛ إشعار Discord في قائمة إعادة الإرسال." :
      "تم حفظ القرار، لكن Webhook غير مضبوط.";
    alert(message);
    $("#loadApps").click();
  }
  catch(error) { alert(error.message); }
};
window.approveWithdrawal = async (sectorId,id) => {
  try { await api(`/api/sectors/${sectorId}/vault/withdrawals/${id}/approve`,{ method:"POST",body:"{}" }); loadVault(sectorId); }
  catch(error) { alert(error.message); }
};
window.rejectWithdrawal = async (sectorId,id) => {
  try { await api(`/api/sectors/${sectorId}/vault/withdrawals/${id}/reject`,{ method:"POST",body:"{}" }); loadVault(sectorId); }
  catch(error) { alert(error.message); }
};
async function unlockIntel() {
  const code = prompt("رمز دخول الاستخبارات");
  if (code === null) return;
  try {
    await api("/api/intelligence/unlock",{ method:"POST",body:JSON.stringify({ code }) });
    const query = prompt("ابحث عن اسم عضو أو مستخدم");
    if (!query) return;
    const result = await api("/api/intelligence/search?q="+encodeURIComponent(query));
    $("#sectorData").innerHTML = result.users.map(user => `<div class="item">${escapeHtml(user.display_name)} · ${escapeHtml(user.role)} · ${escapeHtml(user.sector_id || "عام")}</div>`).join("") || "لا توجد نتائج";
  } catch(error) { alert(error.message); }
}

document.addEventListener("click",event => {
  const control = event.target.closest("[data-action]");
  if (!control) return;
  const { action,id,sector } = control.dataset;
  if (action === "apply-sector") { $("#applySector").value=sector; renderQuestions(); }
  else if (action === "login") $("#loginOpen").click();
  else if (action === "user-status") window.setUserStatus(Number(id),Number(control.dataset.active));
  else if (action === "application-decision") window.applicationDecision(Number(id),control.dataset.decision);
  else if (action === "rank-delete") window.deleteRank(sector,Number(id));
  else if (action === "member-promote") window.promoteMember(sector,Number(id));
  else if (action === "member-violation") window.recordViolation(sector,Number(id));
  else if (action === "member-remove") window.removeMember(sector,Number(id));
  else if (action === "report-status") window.updateReportStatus(sector,Number(id),control.dataset.status);
  else if (action === "withdrawal-approve") window.approveWithdrawal(sector,Number(id));
  else if (action === "withdrawal-reject") window.rejectWithdrawal(sector,Number(id));
});
initialize().catch(error => {
  const message=document.createElement("p");
  message.className="msg";
  message.textContent=error.message || "تعذر تحميل الموقع. تحقق من إعدادات النشر.";
  document.querySelector("main").prepend(message);
});
