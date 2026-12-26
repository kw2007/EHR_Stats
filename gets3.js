const fs = require('fs');
const crypto = require('crypto');

const HOST = "s3.cstcloud.cn";
const REGION = "us-east-1";
const SERVICE = "s3";
const USER_AGENT = "rclone/v1.68.0";
const ACCESS_KEY = process.env.NAME;
const SECRET_KEY = process.env.KEY;
const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const DIR = "/kaiwen/EHR/";

const safe = (s) => typeof s === "string" ? s.replace(/[^\x00-\xff]/g, "") : s;
function sha256Hex(str) { return crypto.createHash('sha256').update(str, 'utf8').digest('hex'); }
function hmacBuf(key, str) { return crypto.createHmac('sha256', key).update(str, 'utf8').digest(); }

function signS3(canonicalUri) {
  if (!ACCESS_KEY || !SECRET_KEY) throw new Error("缺少环境变量 NAME / KEY");
  const now = new Date();
  const amzDate = safe(now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, ""));
  const dateStamp = safe(amzDate.slice(0, 8));
  const canonicalRequest = [
    "GET", safe(canonicalUri), "",
    `host:${safe(HOST)}`, `x-amz-content-sha256:${safe(emptyHash)}`, `x-amz-date:${safe(amzDate)}`,
    "", "host;x-amz-content-sha256;x-amz-date", safe(emptyHash)
  ].join("\n");
  const scope = `${dateStamp}/${REGION}/${SERVICE}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", safe(amzDate), safe(credentialScope(scope)), sha256Hex(canonicalRequest)].join("\n");
  const kDate = hmacBuf("AWS4" + safe(SECRET_KEY), dateStamp);
  const kSigning = hmacBuf(hmacBuf(hmacBuf(kDate, REGION), SERVICE), "aws4_request");
  const signature = hmacBuf(kSigning, stringToSign).toString("hex");
  return {
    amzDate,
    authorization: `AWS4-HMAC-SHA256 Credential=${safe(ACCESS_KEY)}/${scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=${safe(signature)}`
  };
}
function credentialScope(scope) { return scope; }
function objectUri(name) { return DIR + name.split('/').map(encodeURIComponent).join('/'); }

async function getS3(name) {
  const uri = objectUri(name);
  const { amzDate, authorization } = signS3(uri);
  const res = await fetch(`https://${safe(HOST)}${uri}`, {
    method: "GET",
    headers: {
      "Authorization": safe(authorization),
      "x-amz-content-sha256": safe(emptyHash),
      "x-amz-date": safe(amzDate),
      "User-Agent": safe(USER_AGENT)
    }
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return await res.text();
}

function maskName(name) {
  const chars = Array.from(name || "");
  return chars.length <= 1 ? name : chars[0] + "x".repeat(chars.length - 1);
}

function beijingTime(d = new Date()) {
  const bj = new Date(d.getTime() + 8 * 60 * 60 * 1000);
  return `${bj.getUTCMonth() + 1}月${bj.getUTCDate()}日 ` +
    [bj.getUTCHours(), bj.getUTCMinutes(), bj.getUTCSeconds()]
      .map(x => String(x).padStart(2, "0")).join("时") + "秒";
}

function statsMasked(text, now) {
  try {
    let obj = JSON.parse(text);
    // 兼容误写入的网页格式：{updatedAt, content:{...}} 取内层
    if (obj && typeof obj === "object" && obj.content && typeof obj.content === "object") {
      obj = obj.content;
    }
    const masked = {};
    Object.keys(obj).forEach(function (n) {
      const v = obj[n];
      if (typeof v === "number" || typeof v === "string" && /^-?\d+(\.\d+)?$/.test(v.trim())) {
        masked[maskName(n)] = Number(v);
      }
    });
    return JSON.stringify({ updatedAt: now, content: masked }, null, 2);
  } catch (e) { return JSON.stringify({ updatedAt: now, content: {} }, null, 2); }
}

function tableMasked(text, now) {
  try {
    const obj = JSON.parse(text);
    obj.rows = (obj.rows || []).map(r => Object.assign({}, r, { name: maskName(r.name) }));
    return JSON.stringify(Object.assign({ updatedAt: now }, obj), null, 2);
  } catch (e) { return null; }
}

async function syncKind(kind, months, now) {
  const dir = kind === "统计" ? "统计" : (kind === "系统表" ? "系统表" : "排班表");
  fs.mkdirSync(dir, { recursive: true });
  const out = [];
  for (const m of months) {
    let text;
    try { text = await getS3(`${dir}/${m}.json`); } catch (e) { console.warn(`${dir}/${m}.json 跳过:`, e.message); continue; }
    const content = kind === "统计" ? statsMasked(text, now) :
      (kind === "系统表" ? tableMasked(text, now) : text);
    if (content === null) continue;
    fs.writeFileSync(`${dir}/${m}.json`, content, "utf-8");
    out.push(Number(m));
  }
  return out.sort((a, b) => a - b);
}

async function run() {
  const target = process.argv[2] || "all";
  const now = beijingTime();
  let months = [];
  try {
    const manifest = JSON.parse(await getS3("months.json"));
    months = (manifest.months || []).map(String).filter(x => /^\d{2}-\d{1,2}$/.test(x));
  } catch (e) { console.warn("读取 months.json 失败:", e.message); }
  fs.writeFileSync("months.json", JSON.stringify({ months: months.sort((a, b) => { const [ay,am]=a.split("-").map(Number), [by,bm]=b.split("-").map(Number); return ay*12+am-(by*12+bm); }) }, null, 2), "utf-8");

  const kinds = target === "all" ? ["统计", "系统表", "排班表"] :
    ["统计", "系统表", "排班表"].filter(k => k === target);
  for (const kind of kinds) {
    const ok = await syncKind(kind, months, now);
    console.log(`${kind}: ${ok.join(",") || "无"}`);
  }
  console.log("✅同步完成 target=" + target);
}

run().catch(err => { console.error("❌脚本异常：", err); process.exit(1); });
