const fs = require('fs');
const crypto = require('crypto');

// 配置项（密钥从环境变量读取，不要写在这里）
const HOST = "s3.cstcloud.cn";
const REGION = "us-east-1";
const SERVICE = "s3";
const USER_AGENT = "rclone/v1.68.0";

const ACCESS_KEY = process.env.NAME;
const SECRET_KEY = process.env.KEY;

const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

// 北京时间：X月X日 X时X分X秒（UTC+8 偏移取 UTC 字段，不依赖运行环境时区）
function beijingTime(d = new Date()) {
  const bj = new Date(d.getTime() + 8 * 60 * 60 * 1000);
  const M = bj.getUTCMonth() + 1;
  const D = bj.getUTCDate();
  const h = String(bj.getUTCHours()).padStart(2, "0");
  const m = String(bj.getUTCMinutes()).padStart(2, "0");
  const sec = String(bj.getUTCSeconds()).padStart(2, "0");
  return M + "月" + D + "日 " + h + "时" + m + "分" + sec + "秒";
}

// 名字脱敏：只留姓，其余每个字符换成 x（刘文凯->刘xx，柯容->柯x）
function maskName(name) {
  const chars = Array.from(name || "");
  if (chars.length <= 1) return name;
  return chars[0] + "x".repeat(chars.length - 1);
}

// 清洗函数：过滤掉大于255的特殊Unicode字符，解决 8209 ByteString报错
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

async function getS3(canonicalUri) {
  const { amzDate, authorization } = signS3(canonicalUri);
  const url = `https://${safe(HOST)}${safe(canonicalUri)}`;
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
  const now = beijingTime();

  // 1. 休息天数：ehr_rest.json -> 脱敏 -> data.json
  let restText;
  try {
    restText = await getS3("/kaiwen/ehr_rest.json");
  } catch (e) {
    console.warn("读取 ehr_rest.json 失败：", e.message);
    restText = "";
  }
  let maskedRest = restText;
  if (restText) {
    try {
      const obj = JSON.parse(restText);
      const masked = {};
      Object.keys(obj).forEach(function (name) {
        const val = obj[name];
        if (val && typeof val === "object") {
          masked[maskName(name)] = Object.assign({}, val, { name: undefined });
          delete masked[maskName(name)].name;
        } else {
          masked[maskName(name)] = val;
        }
      });
      maskedRest = JSON.stringify(masked);
    } catch (e) {
      console.warn("ehr_rest.json 非标准 JSON，跳过脱敏：", e.message);
    }
  }
  fs.writeFileSync("data.json", JSON.stringify({
    updatedAt: now,
    content: maskedRest
  }, null, 2), "utf-8");

  // 2. 当月排班考勤表（带差异）：ehr_schedule.json -> 脱敏 -> schedule.json
  let schedText;
  try {
    schedText = await getS3("/kaiwen/ehr_schedule.json");
  } catch (e) {
    console.warn("读取 ehr_schedule.json 失败：", e.message);
    schedText = "";
  }
  let schedule = null;
  if (schedText) {
    try {
      const obj = JSON.parse(schedText);
      obj.rows = (obj.rows || []).map(function (r) {
        return Object.assign({}, r, { name: maskName(r.name) });
      });
      schedule = Object.assign({ updatedAt: now }, obj);
    } catch (e) {
      console.warn("ehr_schedule.json 非标准 JSON：", e.message);
    }
  }
  fs.writeFileSync("schedule.json", JSON.stringify(schedule, null, 2), "utf-8");

  console.log("✅成功生成 data.json 与 schedule.json");
}

run().catch((err) => {
  console.error("❌脚本异常：", err);
  process.exit(1);
});
