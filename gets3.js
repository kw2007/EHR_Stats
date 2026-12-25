const fs = require('fs');
const crypto = require('crypto');

// 配置项（密钥从环境变量读取，不要写在这里）
const HOST = "s3.cstcloud.cn";
const REGION = "us-east-1";
const SERVICE = "s3";
const USER_AGENT = "rclone/v1.68.0";
const DIR = "/kaiwen/EHR/";

const ACCESS_KEY = process.env.NAME;
const SECRET_KEY = process.env.KEY;

const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

// 北京时间：X月X日 X时X分X秒
function beijingTime(d = new Date()) {
  const bj = new Date(d.getTime() + 8 * 60 * 60 * 1000);
  const M = bj.getUTCMonth() + 1;
  const D = bj.getUTCDate();
  const h = String(bj.getUTCHours()).padStart(2, "0");
  const m = String(bj.getUTCMinutes()).padStart(2, "0");
  const sec = String(bj.getUTCSeconds()).padStart(2, "0");
  return M + "月" + D + "日 " + h + "时" + m + "分" + sec + "秒";
}

function maskName(name) {
  const chars = Array.from(name || "");
  if (chars.length <= 1) return name;
  return chars[0] + "x".repeat(chars.length - 1);
}

const safe = (s) => {
  if (typeof s !== "string") return s;
  return s.replace(/[^\x00-\xff]/g, "");
};

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function hmacBuf(key, str) {
  return crypto.createHmac('sha256', key).update(str, 'utf8').digest();
}

function signS3(canonicalUri) {
  if (!ACCESS_KEY || !SECRET_KEY) {
    throw new Error("缺少环境变量 NAME / KEY");
  }
  const now = new Date();
  const amzDate = safe(now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, ""));
  const dateStamp = safe(amzDate.slice(0, 8));

  const canonicalRequest = [
    "GET",
    safe(canonicalUri),
    "",
    `host:${safe(HOST)}`,
    `x-amz-content-sha256:${safe(emptyHash)}`,
    `x-amz-date:${safe(amzDate)}`,
    "",
    "host;x-amz-content-sha256;x-amz-date",
    safe(emptyHash)
  ].join("\n");

  const credentialScope = `${dateStamp}/${REGION}/${SERVICE}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    safe(amzDate),
    safe(credentialScope),
    sha256Hex(canonicalRequest)
  ].join("\n");

  const kDate = hmacBuf("AWS4" + safe(SECRET_KEY), dateStamp);
  const kRegion = hmacBuf(kDate, REGION);
  const kService = hmacBuf(kRegion, SERVICE);
  const kSigning = hmacBuf(kService, "aws4_request");
  const signature = hmacBuf(kSigning, stringToSign).toString("hex");

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${safe(ACCESS_KEY)}/${safe(credentialScope)}, ` +
    `SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=${safe(signature)}`;

  return { amzDate, authorization };
}

// 中文对象名：canonical URI 与请求 URL 都用同一份百分号编码路径
function objectUri(name) {
  return DIR + encodeURIComponent(name);
}

async function getS3(name) {
  const uri = objectUri(name);
  const { amzDate, authorization } = signS3(uri);
  const url = `https://${safe(HOST)}${uri}`;
  const res = await fetch(url, {
    method: "GET",
    headers: {
      "Authorization": safe(authorization),
      "x-amz-content-sha256": safe(emptyHash),
      "x-amz-date": safe(amzDate),
      "User-Agent": safe(USER_AGENT)
    }
  });
  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`HTTP ${res.status} ${errText}`);
  }
  return await res.text();
}

async function run() {
  const target = process.argv[2] || "all";
  console.log("target=" + target);
  const want = (name) => target === "all" || target === name;

  if (want("统计")) {
    // 纯统计：统计.json -> 姓名脱敏 -> 统计.json（仓库根目录）
    let statsText;
    try {
      statsText = await getS3("统计.json");
    } catch (e) {
      console.warn("读取 S3 统计.json 失败：", e.message);
      statsText = "";
    }
    let maskedStats = statsText;
    if (statsText) {
      try {
        const obj = JSON.parse(statsText);
        const masked = {};
        Object.keys(obj).forEach(function (name) {
          masked[maskName(name)] = obj[name];
        });
        maskedStats = JSON.stringify(masked);
      } catch (e) {
        console.warn("统计.json 非标准 JSON，跳过脱敏：", e.message);
      }
    }
    fs.writeFileSync("统计.json", JSON.stringify({
      updatedAt: beijingTime(),
      content: maskedStats
    }, null, 2), "utf-8");
  }

  if (want("系统表")) {
    // 系统考勤表：系统表.json -> 姓名脱敏 -> 系统表.json
    let attText;
    try {
      attText = await getS3("系统表.json");
    } catch (e) {
      console.warn("读取 S3 系统表.json 失败：", e.message);
      attText = "";
    }
    let attendance = null;
    if (attText) {
      try {
        const obj = JSON.parse(attText);
        obj.rows = (obj.rows || []).map(function (r) {
          return Object.assign({}, r, { name: maskName(r.name) });
        });
        attendance = Object.assign({ updatedAt: beijingTime() }, obj);
      } catch (e) {
        console.warn("系统表.json 非标准 JSON：", e.message);
      }
    }
    fs.writeFileSync("系统表.json", JSON.stringify(attendance, null, 2), "utf-8");
  }

  if (want("排班表")) {
    // 排班表（已加密）：排班表.json -> 原样保存密文 -> 排班表.json
    let rosterText;
    try {
      rosterText = await getS3("排班表.json");
    } catch (e) {
      console.warn("读取 S3 排班表.json 失败：", e.message);
      rosterText = "";
    }
    fs.writeFileSync("排班表.json", rosterText || "", "utf-8");
  }

  console.log("✅成功生成目标文件");
}

run().catch((err) => {
  console.error("❌脚本异常：", err);
  process.exit(1);
});
