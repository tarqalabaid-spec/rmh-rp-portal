const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");

const envPath = path.join(__dirname, ".env");
const examplePath = path.join(__dirname, ".env.example");

if (fs.existsSync(envPath)) {
  console.error(".env موجود مسبقاً. لم أغيّره حفاظاً على إعداداتك وأسرارك.");
  process.exit(1);
}

const values = {
  NODE_ENV: "development",
  PORT: "3000",
  TRUST_PROXY: "",
  DB_FILE: "./data/rmh.sqlite",
  SESSION_SECRET: crypto.randomBytes(32).toString("hex"),
  BOOTSTRAP_OWNER_USERNAME: "rmh_owner",
  BOOTSTRAP_OWNER_PASSWORD: crypto.randomBytes(24).toString("base64url"),
  INTELLIGENCE_ACCESS_CODE: crypto.randomBytes(24).toString("hex")
};
const template = fs.readFileSync(examplePath, "utf8");
const output = template.replace(/^([A-Z_]+)=.*$/gm, line => {
  const key = line.slice(0, line.indexOf("="));
  return Object.hasOwn(values, key) ? `${key}=${values[key]}` : line;
});
fs.writeFileSync(envPath, output, { flag: "wx", mode: 0o600 });
console.log("تم إنشاء .env محلياً. احتفظ بكلمة المرور التالية ولا تشاركها:");
console.log(`اسم المستخدم: ${values.BOOTSTRAP_OWNER_USERNAME}`);
console.log(`كلمة مرور الأونر: ${values.BOOTSTRAP_OWNER_PASSWORD}`);
console.log("رمز الاستخبارات موجود في .env ولا حاجة لإظهاره هنا.");
