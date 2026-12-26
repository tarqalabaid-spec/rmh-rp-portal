const { test } = require("node:test");
const assert = require("node:assert/strict");
const { parseWebhookUrl,applicationEmbed,applicationNotification,decisionEmbed,postWebhook } = require("../lib/discord");

test("Discord webhook URLs are restricted to HTTPS Discord webhook endpoints", () => {
  assert.equal(parseWebhookUrl(""),null);
  assert.equal(parseWebhookUrl("http://discord.com/api/webhooks/123/token"),null);
  assert.equal(parseWebhookUrl("https://example.com/api/webhooks/123/token"),null);
  assert.equal(parseWebhookUrl("https://user:pass@discord.com/api/webhooks/123/token"),null);
  assert.equal(parseWebhookUrl("https://discord.com/api/webhooks/123/token")?.hostname,"discord.com");
});

test("application and decision notifications include the expected embed data and colors", () => {
  const application={id:42,applicant_name:"متقدم @everyone",applicant_age:21,discord_name:"member",answers:["إجابة 1","إجابة 2"]};
  const submitted=applicationEmbed(application,"المالية");
  assert.equal(submitted.color,0xC62828);
  assert.equal(submitted.fields.find(field=>field.name==="العمر").value,"21");
  assert.equal(submitted.fields.find(field=>field.name==="القطاع").value,"المالية");
  assert.match(submitted.fields.find(field=>field.name==="الإجابات (معاينة)").value,/إجابة 2/);
  assert.equal(submitted.fields.find(field=>field.name==="المتقدم").value.includes("@everyone"),false);
  const accepted=decisionEmbed({...application,reviewer_name:"إداري",review_note:"ملاحظة"},"المالية","accepted");
  const rejected=decisionEmbed(application,"المالية","rejected");
  assert.equal(accepted.color,0xC0C0C0);
  assert.equal(accepted.fields.find(field=>field.name==="الإداري").value,"إداري");
  assert.equal(rejected.color,0xC62828);
});

test("webhook delivery sends an embed payload and reports Discord's response", async () => {
  let captured;
  const result=await postWebhook("https://discord.com/api/webhooks/123/token",{embeds:[{title:"test"}]},async (url,options)=>{
    captured={url:String(url),options};
    return {ok:true,status:200};
  });
  assert.deepEqual(result,{sent:true,reason:null});
  assert.equal(new URL(captured.url).searchParams.get("wait"),"true");
  assert.equal(captured.options.method,"POST");
  assert.deepEqual(JSON.parse(captured.options.body),{embeds:[{title:"test"}]});
  const failed=await postWebhook("https://discord.com/api/webhooks/123/token",{},async()=>({ok:false,status:404}));
  assert.deepEqual(failed,{sent:false,reason:"http_404"});
});

test("full application answers are attached while the Embed carries applicant details", async () => {
  const application={id:77,applicant_name:"متقدم",applicant_age:19,discord_name:"member",answers:["x".repeat(1500)]};
  const payload=applicationNotification(application,"الشرطة");
  assert.equal(payload.embeds[0].fields.find(field=>field.name==="العمر").value,"19");
  assert.equal(payload.embeds[0].fields.find(field=>field.name==="القطاع").value,"الشرطة");
  assert.equal(payload.files[0].filename,"rmh-application-77.txt");
  const result=await postWebhook("https://discord.com/api/webhooks/123/token",payload,async(_url,options)=>{
    assert.equal(options.body instanceof FormData,true);
    const message=JSON.parse(options.body.get("payload_json"));
    assert.equal(message.embeds[0].title,"طلب انضمام جديد | RMH RP");
    const file=options.body.get("files[0]");
    assert.equal((await file.text()).includes("x".repeat(1500)),true);
    return {ok:true,status:200};
  });
  assert.equal(result.sent,true);
});
