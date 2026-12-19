const fs = require('fs');
const crypto = require('crypto');

// 从环境变量读取，绝对不要硬编码密钥到源码！
const HOST = "s3.cstcloud.cn";
const CANONICAL_URI = "/kaiwen/cookie.txt";
const REGION = "us-east-1";
const SERVICE = "s3";
const USER_AGENT = "rclone/v1.68.0";

const ACCESS_KEY = process.env.S3_ACCESS_KEY;
const SECRET_KEY = process.env.S3_SECRET_KEY;

const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function hmacBuf(key, str) {
  return crypto.createHmac('sha256', key).update(str, 'utf8').digest();
}

async function signS3() {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const dateStamp = amzDate.slice(0, 8);

  const canonicalRequest = [
    "GET",
    CANONICAL_URI,
    "",
    `host:${HOST}`,
    `x-amz-content-sha256:${emptyHash}`,
    `x-amz-date:${amzDate}`,
    "",
    "host;x-amz-content-sha256;x-amz-date",
    emptyHash
  ].join("\n");

  const credentialScope = `${dateStamp}/${REGION}/${SERVICE}/aws4_request`;
  const stringToSign = [
    "AWS4‑HMAC‑SHA256",
    amzDate,
    credentialScope,
    sha256Hex(canonicalRequest)
  ].join("\n");

  const kDate = hmacBuf("AWS4" + SECRET_KEY, dateStamp);
  const kRegion = hmacBuf(kDate, REGION);
  const kService = hmacBuf(kRegion, SERVICE);
  const kSigning = hmacBuf(kService, "aws4_request");
  const signature = hmacBuf(kSigning, stringToSign).toString("hex");

  const authorization =
    `AWS4‑HMAC‑SHA256 Credential=${ACCESS_KEY}/${credentialScope}, ` +
    `SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=${signature}`;

  return { amzDate, emptyHash, authorization };
}

async function run() {
  if (!ACCESS_KEY || !SECRET_KEY) {
    throw new Error("缺少环境变量 S3_ACCESS_KEY / S3_SECRET_KEY");
  }

  const { amzDate, emptyHash, authorization } = await signS3();

  const url = `https://${HOST}${CANONICAL_URI}`;
  const res = await fetch(url, {
    method: "GET",
    headers: {
      "Authorization": authorization,
      "x-amz-content-sha256": emptyHash,
      "x-amz-date": amzDate,
      "User-Agent": USER_AGENT
    }
  });

  if (!res.ok) {
    const errText = await res.text();
    throw new Error(`HTTP ${res.status} ${errText}`);
  }

  const contentText = await res.text();

  const output = {
    updatedAt: new Date().toISOString(),
    content: contentText
  };

  fs.writeFileSync("data.json", JSON.stringify(output, null, 2), "utf‑8");
  console.log("成功写入 data.json");
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
