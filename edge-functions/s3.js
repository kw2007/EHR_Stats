const HOST = "s3.cstcloud.cn";
const CANONICAL_URI = "/kaiwen/cookie.txt";
const REGION = "us-east-1";
const SERVICE = "s3";
const ACCESS_KEY = "AKIA4A25FT8J7I5LT08O";
const SECRET_KEY = "VSU3=CTM15DM53YL4VJYQ6=MV+42OHJKJ5BD47QE";
const USER_AGENT = "rclone/v1.68.0";

const enc = new TextEncoder();
const toHex = (buf) =>
  [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function sha256Hex(str) {
  const hash = await crypto.subtle.digest("SHA-256", enc.encode(str));
  return toHex(hash);
}

async function hmac(key, str) {
  const keyBuf = typeof key === "string" ? enc.encode(key) : key;
  const k = await crypto.subtle.importKey(
    "raw",
    keyBuf,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(str)));
}

async function signS3() {
  const now = new Date();
  const amzDate = now.toISOString().replace(/[-:]/g, "").replace(/\.\d{3}/, "");
  const dateStamp = amzDate.slice(0, 8);

  const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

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
    "AWS4-HMAC-SHA256",
    amzDate,
    credentialScope,
    await sha256Hex(canonicalRequest)
  ].join("\n");

  const kDate = await hmac("AWS4" + SECRET_KEY, dateStamp);
  const kRegion = await hmac(kDate, REGION);
  const kService = await hmac(kRegion, SERVICE);
  const kSigning = await hmac(kService, "aws4_request");

  const signature = toHex(await hmac(kSigning, stringToSign));

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${ACCESS_KEY}/${credentialScope}, ` +
    `SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=${signature}`;

  return { amzDate, emptyHash, authorization };
}

async function handler() {
  try {
    const { amzDate, emptyHash, authorization } = await signS3();

    const resp = await fetch(`https://${HOST}${CANONICAL_URI}`, {
      method: "GET",
      headers: {
        "Authorization": authorization,
        "x-amz-content-sha256": emptyHash,
        "x-amz-date": amzDate,
        "User-Agent": USER_AGENT
      }
    });

    const text = await resp.text();

    return new Response(text, {
      status: resp.status,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store"
      }
    });
  } catch (e) {
    return new Response("Error: " + (e && e.message ? e.message : String(e)), {
      status: 500,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "no-store"
      }
    });
  }
}

export const onRequest = handler;
export default handler;
