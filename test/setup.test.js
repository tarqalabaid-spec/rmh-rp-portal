const { test } = require("node:test");
const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

test("setup creates private local secrets and refuses to overwrite existing .env", () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(),"rmh-setup-"));
  try {
    fs.copyFileSync(path.join(__dirname,"..","setup.js"),path.join(directory,"setup.js"));
    fs.copyFileSync(path.join(__dirname,"..",".env.example"),path.join(directory,".env.example"));
    const setup = spawnSync(process.execPath,["setup.js"],{ cwd:directory,encoding:"utf8" });
    assert.equal(setup.status,0,setup.stderr);
    const envPath = path.join(directory,".env");
    const env = fs.readFileSync(envPath,"utf8");
    assert.match(env,/^SESSION_SECRET=.{32,}$/m);
    assert.match(env,/^BOOTSTRAP_OWNER_PASSWORD=.{12,}$/m);
    assert.match(env,/^INTELLIGENCE_ACCESS_CODE=.{24,}$/m);
    assert.match(setup.stdout,/كلمة مرور الأونر:/);
    if (process.platform !== "win32") assert.equal(fs.statSync(envPath).mode & 0o777,0o600);
    const original = fs.readFileSync(envPath,"utf8");
    const second = spawnSync(process.execPath,["setup.js"],{ cwd:directory,encoding:"utf8" });
    assert.notEqual(second.status,0);
    assert.equal(fs.readFileSync(envPath,"utf8"),original);
  } finally { fs.rmSync(directory,{ recursive:true,force:true }); }
});
