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
const KINDS = ["统计", "系统表", "排班表"];
const RAW = "/tmp/gets3-raw";

const safe = (s) => typeof s === "string" ? s.replace(/[^\x00-\xff]/g, "") : s;
function sha256Hex(str) { return crypto.createHash('sha256').update(str, 'utf8').digest('hex'); }
function hmacBuf(key, str) { return crypto.createHmac('sha256', key).update(str, 'utf8').digest(); }

function signS3(method, canonicalUri, canonicalQuery, payloadHash) {
  if (!ACCESS_KEY || !SECRET_KEY) throw new Error("缺少环境变量 NAME / KEY");
  const now = new Date();
  const amzDate = safe(now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, ""));
  const dateStamp = safe(amzDate.slice(0, 8));
  const canonicalRequest = [
    safe(method), safe(canonicalUri), safe(canonicalQuery),
    `host:${safe(HOST)}`, `x-amz-content-sha256:${safe(payloadHash)}`, `x-amz-date:${safe(amzDate)}`,
    "", "host;x-amz-content-sha256;x-amz-date", safe(payloadHash)
  ].join("\n");
  const scope = `${dateStamp}/${REGION}/${SERVICE}/aws4_request`;
  const stringToSign = ["AWS4-HMAC-SHA256", safe(amzDate), safe(scope), sha256Hex(canonicalRequest)].join("\n");
  const kDate = hmacBuf("AWS4" + safe(SECRET_KEY), dateStamp);
  const kSigning = hmacBuf(hmacBuf(hmacBuf(kDate, REGION), SERVICE), "aws4_request");
  const signature = hmacBuf(kSigning, stringToSign).toString("hex");
  return {
    amzDate,
    authorization: `AWS4-HMAC-SHA256 Credential=${safe(ACCESS_KEY)}/${scope}, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=${safe(signature)}`
  };
}
function objectUri(name) { return DIR + name.split('/').map(encodeURIComponent).join('/'); }
async function s3Request(method, canonicalUri, canonicalQuery, payload) {
  const payloadHash = payload ? sha256Hex(payload) : emptyHash;
  const { amzDate, authorization } = signS3(method, canonicalUri, canonicalQuery, payloadHash);
  const url = `https://${safe(HOST)}${safe(canonicalUri)}${canonicalQuery ? "?" + canonicalQuery : ""}`;
  const res = await fetch(url, {
    method,
    headers: { "Authorization": safe(authorization), "x-amz-content-sha256": safe(payloadHash), "x-amz-date": safe(amzDate), "User-Agent": safe(USER_AGENT) }
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return await res.text();
}
function getS3(name) { return s3Request("GET", objectUri(name), "", ""); }

function monthOrder(a, b) {
  const [ay, am] = a.split("-").map(Number), [by, bm] = b.split("-").map(Number);
  return ay * 12 + am - (by * 12 + bm);
}
function normalizeMonth(m) {
  const p = String(m).split("-");
  if (p.length !== 2) return null;
  const y = Number(p[0]), mo = Number(p[1]);
  if (!Number.isInteger(y) || !Number.isInteger(mo) || mo < 1 || mo > 12) return null;
  return `${String(y).padStart(2, "0")}-${mo}`;
}

/** 列出 S3 上每类实际存在的月份（ListObjectsV2，按分类逐页列出，不依赖旧清单） */
async function listKindMonths(kind) {
  const prefix = `EHR/${kind}/`;
  const prefixEnc = encodeURIComponent(prefix);
  const found = new Set();
  let token = "";
  for (let page = 0; page < 10; page++) {
    let qs = `list-type=2&max-keys=1000&prefix=${prefixEnc}`;
    if (token) qs += `&continuation-token=${encodeURIComponent(token)}`;
    const xml = await s3Request("GET", "/kaiwen", qs, "");
    const keys = [...xml.matchAll(/<Key>([^<]+)<\/Key>/g)].map(m => m[1]);
    for (const key of keys) {
      if (!key.startsWith(prefix) || !key.endsWith(".json")) continue;
      const m = normalizeMonth(key.slice(prefix.length, -5));
      if (m) found.add(m);
    }
    const truncated = /<IsTruncated>true<\/IsTruncated>/i.test(xml);
    const next = xml.match(/<NextContinuationToken>([^<]+)<\/NextContinuationToken>/);
    if (!truncated || !next) break;
    token = next[1].trim();
  }
  return [...found].sort(monthOrder);
}

function maskName(name) {
  const chars = Array.from(name || "");
  return chars.length <= 1 ? name : chars[0] + "x".repeat(chars.length - 1);
}
function beijingTime(d = new Date()) {
  const bj = new Date(d.getTime() + 8 * 60 * 60 * 1000);
  return `${bj.getUTCMonth() + 1}月${bj.getUTCDate()}日 ` +
    [bj.getUTCHours(), bj.getUTCMinutes()].map(x => String(x).padStart(2, "0")).join("时") + "分" +
    String(bj.getUTCSeconds()).padStart(2, "0") + "秒";
}
function statsMasked(text, now) {
  try {
    let obj = JSON.parse(text);
    if (obj && typeof obj === "object" && obj.content && typeof obj.content === "object") obj = obj.content;
    const masked = {};
    Object.keys(obj).forEach(function (n) {
      const v = obj[n];
      if (typeof v === "number" || (typeof v === "string" && /^-?\d+(\.\d+)?$/.test(v.trim()))) masked[maskName(n)] = Number(v);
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
function rawPath(kind, m) { return `${RAW}/${kind}/${m}.json`; }
function sameText(path, text) {
  try { return fs.readFileSync(path, "utf-8") === text; } catch (e) { return false; }
}

async function syncKind(kind, months, now) {
  fs.mkdirSync(kind, { recursive: true });
  fs.mkdirSync(`${RAW}/${kind}`, { recursive: true });
  // 清理该分类旧的月份文件（避免 S3 删除后网页残留）
  for (const f of fs.readdirSync(kind)) {
    if (/^\d{2}-\d{1,2}\.json$/.test(f) && !months.includes(f.slice(0, -5))) {
      fs.unlinkSync(`${kind}/${f}`);
      try { fs.unlinkSync(rawPath(kind, f.slice(0, -5))); } catch (e) {}
    }
  }
  // 并发拉取所有月份，避免串行跨境 S3 延迟叠加
  const results = await Promise.all(months.map(async (m) => {
    try {
      const text = await getS3(`${kind}/${m}.json`);
      const rp = rawPath(kind, m);
      // S3 原文未变则不写文件，避免随机 IV / 时间戳造成无意义的重复提交和 rebase 冲突
      if (sameText(rp, text)) return m;
      const oldPath = `${kind}/${m}.json`;
      let content = kind === "统计" ? statsMasked(text, now) :
        (kind === "系统表" ? tableMasked(text, now) : text);
      // 兼容没有 raw 基线的旧文件：数据未变时沿用原 updatedAt
      if (content !== null && fs.existsSync(oldPath)) {
        const old = JSON.parse(fs.readFileSync(oldPath, "utf-8"));
        const parsed = JSON.parse(content);
        if (JSON.stringify(old.content) === JSON.stringify(parsed.content)
            && JSON.stringify(old.dates) === JSON.stringify(parsed.dates)
            && JSON.stringify(old.rows) === JSON.stringify(parsed.rows)
            && old.updatedAt) {
          content = JSON.stringify(Object.assign({}, parsed, { updatedAt: old.updatedAt }), null, 2);
        }
      }
      if (content === null) return null;
      fs.writeFileSync(rp, text, "utf-8");
      fs.writeFileSync(`${kind}/${m}.json`, content, "utf-8");
      return m;
    } catch (e) {
      console.warn(`${kind}/${m}.json 跳过:`, e.message);
      return null;
    }
  }));
  return results.filter(Boolean);
}

async function run() {
  const target = process.argv[2] || "all";
  const now = beijingTime();
  const kinds = target === "all" ? KINDS : KINDS.filter(k => k === target);
  // 并发列出各分类实际月份，再写 months.json（前端按分类各自取月）
  const lists = await Promise.all(KINDS.map(async (kind) => {
    try { return await listKindMonths(kind); }
    catch (e) { console.warn(`列出 ${kind} 月份失败:`, e.message); return []; }
  }));
  const manifest = {};
  KINDS.forEach((k, i) => { manifest[k] = lists[i]; });
  fs.writeFileSync("months.json", JSON.stringify(manifest, null, 2), "utf-8");
  console.log("月份清单:", JSON.stringify(manifest));
  await Promise.all(kinds.map(async (kind) => {
    const ok = await syncKind(kind, manifest[kind], now);
    console.log(`${kind}: ${ok.join(",") || "无"}`);
  }));
  console.log("✅同步完成 target=" + target);
}
run().catch(err => { console.error("❌脚本异常：", err); process.exit(1); });
