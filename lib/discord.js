function parseWebhookUrl(value) {
  const raw=String(value || "").trim();
  if (!raw) return null;
  try {
    const url=new URL(raw);
    if (url.protocol!=="https:" || !["discord.com","discordapp.com"].includes(url.hostname.toLowerCase()) ||
      url.username || url.password || url.port ||
      !/^\/api\/webhooks\/\d+\/[A-Za-z0-9._-]+$/.test(url.pathname)) return null;
    return url;
  } catch {
    return null;
  }
}

function safeDiscordText(value,max=900) {
  return String(value ?? "—").replace(/@/g,"@\u200b").replace(/```/g,"'''").slice(0,max);
}

function applicationEmbed(application,sectorName) {
  const answers=Array.isArray(application.answers) ? application.answers : [];
  const answerText=answers.map((answer,index)=>`**${index+1}.** ${safeDiscordText(answer,140)}`).join("\n").slice(0,850) || "—";
  return {
    title:"طلب انضمام جديد | RMH RP",
    color:0xC62828,
    fields:[
      {name:"المتقدم",value:safeDiscordText(application.applicant_name,256),inline:true},
      {name:"العمر",value:String(application.applicant_age),inline:true},
      {name:"القطاع",value:safeDiscordText(sectorName,256),inline:true},
      {name:"Discord",value:safeDiscordText(application.discord_name || "غير مذكور",256),inline:true},
      {name:"الإجابات (معاينة)",value:`${answerText}\n\nالإجابات كاملة في الملف المرفق.`,inline:false}
    ],
    footer:{text:`RMH RP · طلب #${application.id}`},
    timestamp:new Date().toISOString()
  };
}

function applicationNotification(application,sectorName) {
  const answers=Array.isArray(application.answers) ? application.answers : [];
  const answerFile=answers.map((answer,index)=>`${index+1}. ${String(answer ?? "").replace(/\r\n?/g,"\n")}`).join("\n\n");
  return {
    embeds:[applicationEmbed(application,sectorName)],
    allowed_mentions:{parse:[]},
    files:[{
      filename:`rmh-application-${application.id}.txt`,
      content:`طلب RMH RP #${application.id}\nالمتقدم: ${application.applicant_name}\nالعمر: ${application.applicant_age}\nالقطاع: ${sectorName}\n\nالإجابات:\n${answerFile}`
    }]
  };
}

function decisionEmbed(application,sectorName,decision) {
  const accepted=decision==="accepted";
  return {
    title:accepted ? "تم قبول الطلب | RMH RP" : "تم رفض الطلب | RMH RP",
    color:accepted ? 0xC0C0C0 : 0xC62828,
    fields:[
      {name:"رقم الطلب",value:`#${application.id}`,inline:true},
      {name:"المتقدم",value:safeDiscordText(application.applicant_name,256),inline:true},
      {name:"العمر",value:String(application.applicant_age),inline:true},
      {name:"القطاع",value:safeDiscordText(sectorName,256),inline:true},
      {name:"الإداري",value:safeDiscordText(application.reviewer_name || "غير معروف",256),inline:true},
      {name:"ملاحظة القرار",value:safeDiscordText(application.review_note || "لا توجد",1000),inline:false}
    ],
    footer:{text:"RMH RP · إدارة التقديمات"},
    timestamp:new Date().toISOString()
  };
}

async function postWebhook(value,payload,fetchImpl=fetch) {
  const url=parseWebhookUrl(value);
  if (!url) return {sent:false,reason:"not_configured"};
  url.searchParams.set("wait","true");
  try {
    let body,headers={"Content-Type":"application/json"};
    if (Array.isArray(payload.files) && payload.files.length) {
      const {files,...message}=payload;
      const form=new FormData();
      form.set("payload_json",JSON.stringify(message));
      files.forEach((file,index)=>form.append(`files[${index}]`,new Blob([file.content],{type:"text/plain;charset=utf-8"}),file.filename));
      body=form;
      headers=undefined;
    } else body=JSON.stringify(payload);
    const response=await fetchImpl(url,{
      method:"POST",
      ...(headers ? {headers} : {}),
      body,
      signal:AbortSignal.timeout(6000)
    });
    if (!response.ok) return {sent:false,reason:`http_${response.status}`};
    return {sent:true,reason:null};
  } catch(error) {
    return {sent:false,reason:error.name || "network_error"};
  }
}

module.exports={parseWebhookUrl,safeDiscordText,applicationEmbed,applicationNotification,decisionEmbed,postWebhook};
