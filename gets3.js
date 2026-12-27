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
  return { text: await res.text(), lastModified: res.headers.get("last-modified") };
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

/** 北京时间格式化：统计用「12月27日 17时56分00秒」，系统表用「2026-12-27 17:56:00」 */
function 北京时间(d, kind) {
  const bj = new Date(d.getTime() + 8 * 60 * 60 * 1000);
  const pad = (n) => String(n).padStart(2, "0");
  const y = bj.getUTCFullYear(), mo = bj.getUTCMonth() + 1, day = bj.getUTCDate();
  const hh = pad(bj.getUTCHours()), mm = pad(bj.getUTCMinutes()), ss = pad(bj.getUTCSeconds());
  return kind === "系统表"
    ? `${y}-${pad(mo)}-${pad(day)} ${hh}:${mm}:${ss}`
    : `${mo}月${day}日 ${hh}时${mm}分${ss}秒`;
}

/** 列出 S3 上每类实际存在的月份与最新 Last-Modified（ListObjectsV2） */
async function listKind(kind) {
  const prefix = `EHR/${kind}/`;
  const prefixEnc = encodeURIComponent(prefix);
  const months = new Map();
  let token = "";
  for (let page = 0; page < 10; page++) {
    let qs = `list-type=2&max-keys=1000&prefix=${prefixEnc}`;
    if (token) qs += `&continuation-token=${encodeURIComponent(token)}`;
    const { text: xml } = await s3Request("GET", "/kaiwen", qs, "");
    // 每个 <Contents>...</Contents> 块里取 Key 与 LastModified
    for (const block of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
      const body = block[1];
      const km = body.match(/<Key>([^<]+)<\/Key>/);
      const lm = body.match(/<LastModified>([^<]+)<\/LastModified>/);
      if (!km || !lm) continue;
      const key = km[1];
      if (!key.startsWith(prefix) || !key.endsWith(".json")) continue;
      const m = normalizeMonth(key.slice(prefix.length, -5));
      if (!m) continue;
      const d = new Date(lm[1]);
      if (isNaN(d.getTime())) continue;
      const prev = months.get(m);
      if (!prev || d > prev) months.set(m, d);
    }
    const truncated = /<IsTruncated>true<\/IsTruncated>/i.test(xml);
    const next = xml.match(/<NextContinuationToken>([^<]+)<\/NextContinuationToken>/);
    if (!truncated || !next) break;
    token = next[1].trim();
  }
  const sorted = [...months.keys()].sort(monthOrder);
  let latest = null;
  for (const d of months.values()) if (!latest || d > latest) latest = d;
  return { months: sorted, updatedAt: latest ? 北京时间(latest, kind) : "" };
}

function maskName(name) {
  const chars = Array.from(name || "");
  return chars.length <= 1 ? name : chars[0] + "x".repeat(chars.length - 1);
}
function statsMasked(text) {
  try {
    let obj = JSON.parse(text);
    if (obj && typeof obj === "object" && obj.content && typeof obj.content === "object") obj = obj.content;
    const masked = {};
    Object.keys(obj).forEach(function (n) {
      const v = obj[n];
      if (typeof v === "number" || (typeof v === "string" && /^-?\d+(\.\d+)?$/.test(v.trim()))) masked[maskName(n)] = Number(v);
    });
    return JSON.stringify({ content: masked }, null, 2);
  } catch (e) { return JSON.stringify({ content: {} }, null, 2); }
}
function tableMasked(text) {
  try {
    const obj = JSON.parse(text);
    delete obj.updatedAt;
    obj.rows = (obj.rows || []).map(r => Object.assign({}, r, { name: maskName(r.name) }));
    return JSON.stringify(obj, null, 2);
  } catch (e) { return null; }
}
function sameText(path, text) {
  try { return fs.readFileSync(path, "utf-8") === text; } catch (e) { return false; }
}

async function syncKind(kind, months) {
  fs.mkdirSync(kind, { recursive: true });
  // 清理该分类旧的月份文件（避免 S3 删除后网页残留）
  for (const f of fs.readdirSync(kind)) {
    if (/^\d{2}-\d{1,2}\.json$/.test(f) && !months.includes(f.slice(0, -5))) {
      fs.unlinkSync(`${kind}/${f}`);
    }
  }
  // 并发拉取所有月份，避免串行跨境 S3 延迟叠加
  const results = await Promise.all(months.map(async (m) => {
    try {
      const { text } = await getS3(`${kind}/${m}.json`);
      // 排班表密文原样写；统计/系统表脱敏后写。仓库内容没变就不重写文件
      let content = kind === "统计" ? statsMasked(text) :
        (kind === "系统表" ? tableMasked(text) : text);
      if (content === null) return null;
      const path = `${kind}/${m}.json`;
      if (!sameText(path, content)) fs.writeFileSync(path, content, "utf-8");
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
  const kinds = target === "all" ? KINDS : KINDS.filter(k => k === target);
  // 并发列出各分类实际月份与最新上传时间，写 months.json
  const lists = await Promise.all(KINDS.map(async (kind) => {
    try { return await listKind(kind); }
    catch (e) { console.warn(`列出 ${kind} 月份失败:`, e.message); return { months: [], updatedAt: "" }; }
  }));
  const manifest = {};
  KINDS.forEach((k, i) => { manifest[k] = lists[i]; });
  const manifestText = JSON.stringify(manifest, null, 2);
  if (!sameText("months.json", manifestText)) fs.writeFileSync("months.json", manifestText, "utf-8");
  console.log("月份清单:", manifestText);
  await Promise.all(kinds.map(async (kind) => {
    const ok = await syncKind(kind, manifest[kind].months);
    console.log(`${kind}: ${ok.join(",") || "无"}`);
  }));
  console.log("✅同步完成 target=" + target);
}
run().catch(err => { console.error("❌脚本异常：", err); process.exit(1); });
