/**
 * 한강공원 기상상황보고 원스톱 자동화 (Vercel Serverless · 서울 icn1)
 * 제작: 서울특별시 미래한강본부 수상안전과 위성일 주무관
 * [Vercel Environment Variables]
 *   KMA_API_KEY     : 공공데이터포털 인증키 (기상청 + 국립해양조사원 공용)
 *   HRFCO_API_KEY   : 한강홍수통제소 인증키 (팔당댐 + 잠수교)
 *   ACCESS_PASSWORD : 접속 비밀번호 (미설정 시 잠금 해제, 설정 시 로그인 필수)
 */

const crypto = require("crypto");

const DEFAULT_JAMSU_REF = 11.70;
const PALDANG_DAM_CODE = "1017310";
const JAMSUGYO_WL_CODE = "1018680";
const SEOUL_NX = 60;
const SEOUL_NY = 127;
const MID_DAYS_COUNT = 10;
const DAYS_KO = ["일", "월", "화", "수", "목", "금", "토"];
const MULTAE_15 = [
  "턱사리", "한사리", "목사리", "어깨사리", "허리사리",
  "한꺽기", "두꺽기", "선조금", "앉은조금", "한조금",
  "한매", "두매", "무릎사리", "배꼽사리", "가슴사리",
];

const hrfcoMemCache = new Map();

module.exports = async function handler(req, res) {
  const secret = String(process.env.ACCESS_PASSWORD || "").trim();
  const parsedUrl = new URL(req.url || "/", "http://localhost");
  const route = String(parsedUrl.searchParams.get("route") || "").trim();
  const targetTime = String(parsedUrl.searchParams.get("targetTime") || "").trim();
  const fresh = String(parsedUrl.searchParams.get("fresh") || "").trim();
  const method = String(req.method || "GET").toUpperCase();
  const headersObj = req.headers || {};
  const isHttps = String(headersObj["x-forwarded-proto"] || "https").toLowerCase() === "https";

  if (route === "login" && method === "POST") return handleLogin(res, await readJsonBody(req), secret, isHttps);
  if (route === "logout" && method === "POST") return handleLogout(res, isHttps);

  if (secret && !isAuthorized(headersObj, secret)) {
    if (route === "weather" || route === "hrfco" || route === "logo" || route === "ship_api") return sendJson(res, 401, { error: "인증이 필요합니다." });
    return sendHtml(res, 200, LOGIN_HTML);
  }

  if (route === "weather") return handleWeatherApi(res, { KMA_API_KEY: process.env.KMA_API_KEY, KHOA_API_KEY: process.env.KHOA_API_KEY, targetTime });
  if (route === "hrfco") return handleHrfcoApi(res, { HRFCO_API_KEY: process.env.HRFCO_API_KEY, targetTime, fresh });
  if (route === "logo") return handleLogoProxy(res);
  if (route === "ship_api") return handleShipApi(res, parsedUrl, { KMA_API_KEY: process.env.KMA_API_KEY, HRFCO_API_KEY: process.env.HRFCO_API_KEY });
  if (route === "ship") return sendHtml(res, 200, HTML_SHIP);

  return sendHtml(res, 200, HTML_APP.replace("__AUTH_ENABLED__", secret ? "true" : "false"));
};

async function readJsonBody(req) {
  if (req.body && typeof req.body === "object") return req.body;
  if (typeof req.body === "string") { try { return JSON.parse(req.body); } catch { return {}; } }
  return new Promise((resolve) => {
    let raw = "";
    req.on("data", (c) => { raw += c; });
    req.on("end", () => { try { resolve(raw ? JSON.parse(raw) : {}); } catch { resolve({}); } });
    req.on("error", () => resolve({}));
  });
}

function sendJson(res, statusCode, obj, extraHeaders = {}) {
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  res.end(JSON.stringify(obj));
}

function sendHtml(res, statusCode, html, extraHeaders = {}) {
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "text/html; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  res.end(html);
}

/* ============================================================================
0. 비밀번호 HMAC-SHA256 쿠키 인증
============================================================================ */
const signToken = (secret, expMs) => crypto.createHmac("sha256", "hangang-vercel-v1:" + secret).update(String(expMs)).digest("hex");

function isAuthorized(headersObj, secret) {
  const m = String(headersObj.cookie || headersObj.Cookie || "").match(/(?:^|;\s*)hg_auth=([^;]+)/);
  if (!m) return false;
  const parts = m[1].split(".");
  if (parts.length !== 2) return false;
  const expMs = Number(parts[0]), sig = parts[1];
  if (!expMs || Date.now() > expMs || !/^[0-9a-f]{64}$/i.test(sig)) return false;
  try {
    const a = Buffer.from(sig, "hex"), b = Buffer.from(signToken(secret, expMs), "hex");
    return a.length === b.length && crypto.timingSafeEqual(a, b);
  } catch { return false; }
}

function handleLogin(res, body, secret, isHttps) {
  if (!secret) return sendJson(res, 200, { ok: true });
  if (String(body?.password || "") !== secret) return sendJson(res, 401, { ok: false, message: "비밀번호가 일치하지 않습니다." });
  const remember = body?.remember !== false && body?.remember !== "false";
  const maxAge = remember ? 60 * 60 * 24 * 30 : 60 * 60 * 12;
  const expMs = Date.now() + maxAge * 1000;
  const cookie = `hg_auth=${expMs}.${signToken(secret, expMs)}; Path=/; HttpOnly; SameSite=Lax; ${isHttps ? "Secure; " : ""}${remember ? `Max-Age=${maxAge}` : ""}`;
  return sendJson(res, 200, { ok: true }, { "Set-Cookie": cookie });
}

function handleLogout(res, isHttps) {
  return sendJson(res, 200, { ok: true }, { "Set-Cookie": `hg_auth=; Path=/; HttpOnly; SameSite=Lax; ${isHttps ? "Secure; " : ""}Max-Age=0` });
}

/* ============================================================================
1. 네트워크 유틸 · 로고 프록시 · 천문(일출/일몰/음력) · 날씨누리 아이콘 매핑
============================================================================ */
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const getKstNow = () => new Date(Date.now() + 9 * 3600 * 1000);
const addDaysUtc = (d, n) => new Date(d.getTime() + n * 86400 * 1000);
const addMinutesUtc = (d, n) => new Date(d.getTime() + n * 60 * 1000);
const floor10Min = (d) => new Date(Math.floor(d.getTime() / 600000) * 600000);
const fmtYmd = (d) => `${d.getUTCFullYear()}${String(d.getUTCMonth() + 1).padStart(2, "0")}${String(d.getUTCDate()).padStart(2, "0")}`;
const fmtYmdh = (d) => `${fmtYmd(d)}${String(d.getUTCHours()).padStart(2, "0")}`;
const fmtYmdhm = (d) => `${fmtYmdh(d)}${String(d.getUTCMinutes()).padStart(2, "0")}`;
const fmtMd = (d) => `${String(d.getUTCMonth() + 1).padStart(2, "0")}.${String(d.getUTCDate()).padStart(2, "0")}`;
const safeEncodeKey = (k) => (!k ? "" : k.trim().includes("%") ? k.trim() : encodeURIComponent(k.trim()));

async function fetchWithTimeout(url, options = {}, timeoutMs = 8000) {
  const c = new AbortController();
  const t = setTimeout(() => c.abort(), timeoutMs);
  try { return await fetch(url, Object.assign({}, options, { signal: c.signal })); }
  finally { clearTimeout(t); }
}

async function fetchJsonSafe(url, timeoutMs = 8000) {
  try {
    const res = await fetchWithTimeout(url, {}, timeoutMs);
    const text = await res.text();
    try { return { ok: res.ok, status: res.status, json: JSON.parse(text), rawError: null }; }
    catch {
      const msg = text.match(/<(?:returnAuthMsg|resultMsg|errMsg)>([^<]+)<\//i)?.[1] || `비JSON(HTTP ${res.status})`;
      return { ok: false, status: res.status, json: null, rawError: msg };
    }
  } catch (e) {
    return { ok: false, status: 0, json: null, rawError: e?.name === "AbortError" ? "응답시간 초과" : String(e.message || e) };
  }
}

async function fetchHrfcoPath(key, path, timeoutMs = 9000) {
  const cleanKey = String(key || "").trim();
  const url = `http://api.hrfco.go.kr/${cleanKey}${path}`;
  try {
    const res = await fetchWithTimeout(url, { headers: { "User-Agent": "Mozilla/5.0", "Accept": "application/json" } }, timeoutMs);
    if (!res.ok) return { ok: false, json: null, error: `HTTP ${res.status}` };
    const json = await res.json();
    if (!json || !Array.isArray(json.content)) return { ok: false, json: null, error: "빈 응답" };
    return { ok: true, json, error: null };
  } catch (e) {
    return { ok: false, json: null, error: e?.name === "AbortError" ? "응답시간 초과" : String(e?.message || "HRFCO 호출 실패") };
  }
}

function extractItems(json) {
  const raw = json?.response?.body?.items?.item ?? json?.body?.items?.item;
  return Array.isArray(raw) ? raw : (raw && typeof raw === "object" ? [raw] : []);
}

async function handleLogoProxy(res) {
  try {
    const pageUrl = "https://hangang.seoul.go.kr/www/contents/838.do?mid=627";
    const pageRes = await fetchWithTimeout(pageUrl, { headers: { "User-Agent": "Mozilla/5.0 Chrome/126.0", "Accept-Language": "ko-KR,ko;q=0.9" } }, 5000);
    if (!pageRes.ok) { res.statusCode = 404; return res.end("404"); }
    const html = await pageRes.text();
    const piMatch = html.match(/장소정체성\s*\(\s*PI[^<]*/i);
    const startIdx = piMatch ? piMatch.index : html.lastIndexOf("장소정체성");
    if (startIdx < 0) { res.statusCode = 404; return res.end("404"); }
    let endIdx = html.indexOf("디자인매뉴얼", startIdx);
    if (endIdx < 0 || endIdx - startIdx > 5000) endIdx = startIdx + 2500;
    const sec = html.slice(startIdx, endIdx);
    const imgRegex = /<img\b[^>]*>/gi;
    let targetSrc = null, m;
    while ((m = imgRegex.exec(sec)) !== null) {
      const src = m[0].match(/src=["']([^"']+)["']/i)?.[1];
      if (!src || /^(?:data:|javascript:)/i.test(src) || /(?:icon|bul|btn|dot|arrow|ico_|print|bg_|down|common\/|header|top_logo)/i.test(src)) continue;
      targetSrc = src; break;
    }
    if (!targetSrc) {
      const bg = sec.match(/url\(["']?([^"')]+?\.(?:png|jpg|jpeg|gif|webp))["']?\)/i)?.[1];
      if (bg && !/(?:icon|bul|btn|dot|arrow|ico_|bg_|common\/)/i.test(bg)) targetSrc = bg;
    }
    if (!targetSrc) { res.statusCode = 404; return res.end("404"); }
    const imgRes = await fetchWithTimeout(new URL(targetSrc, pageUrl).toString(), { headers: { "User-Agent": "Mozilla/5.0 Chrome/126.0", Referer: pageUrl } }, 5000);
    const ctype = imgRes.headers.get("content-type") || "";
    if (!imgRes.ok || !ctype.startsWith("image/")) { res.statusCode = 404; return res.end("404"); }
    res.statusCode = 200;
    res.setHeader("Content-Type", ctype);
    res.setHeader("Cache-Control", "public, max-age=3600");
    res.end(Buffer.from(await imgRes.arrayBuffer()));
  } catch { res.statusCode = 502; res.end("502"); }
}

function parseTargetKst(param, fb) {
  if (!param || !/^\d{12}$/.test(param)) return fb;
  const dt = new Date(Date.UTC(+param.slice(0, 4), +param.slice(4, 6) - 1, +param.slice(6, 8), +param.slice(8, 10), +param.slice(10, 12), 0));
  return isNaN(dt.getTime()) ? fb : dt;
}

function formatObsTime(raw) {
  const d = String(raw || "").replace(/\D/g, "");
  return d.length >= 12 ? `${d.slice(8, 10)}:${d.slice(10, 12)}` : d.length >= 10 ? `${d.slice(8, 10)}:00` : "";
}

function pickClosestByYmdhm(list, targetYmdhm, field) {
  if (!Array.isArray(list) || !list.length) return null;
  const tNum = Number(targetYmdhm);
  let bp = null, bpd = Infinity, ba = null, bad = Infinity;
  for (const r of list) {
    const v = r?.[field];
    if (v === undefined || v === null || !String(v).trim() || String(v).trim() === "-") continue;
    const dg = String(r.ymdhm || "").replace(/\D/g, "").padEnd(12, "0").slice(0, 12);
    if (dg.length < 12) continue;
    const diff = tNum - Number(dg);
    if (diff >= 0 && diff < bpd) { bpd = diff; bp = r; }
    if (Math.abs(diff) < bad) { bad = Math.abs(diff); ba = r; }
  }
  return bp || ba;
}

function calcSunTimesKst(kstDate, lat = 37.5665, lon = 126.9780) {
  const y = kstDate.getUTCFullYear(), m = kstDate.getUTCMonth() + 1, d = kstDate.getUTCDate();
  const a = Math.floor((14 - m) / 12), yy = y + 4800 - a, mm = m + 12 * a - 3;
  const jdn = d + Math.floor((153 * mm + 2) / 5) + 365 * yy + Math.floor(yy / 4) - Math.floor(yy / 100) + Math.floor(yy / 400) - 32045;
  const T = (jdn - 0.5 + 3 / 24 - 2451545.0) / 36525.0, rad = Math.PI / 180;
  const L0 = ((280.46646 + T * (36000.76983 + 0.0003032 * T)) % 360 + 360) % 360;
  const M = 357.52911 + T * (35999.05029 - 0.0001537 * T);
  const e = 0.016708634 - T * (0.000042037 + 0.0000001267 * T);
  const C = Math.sin(M * rad) * (1.914602 - T * (0.004817 + 0.000014 * T)) + Math.sin(2 * M * rad) * (0.019993 - 0.000101 * T) + Math.sin(3 * M * rad) * 0.000289;
  const lambda = L0 + C - 0.00569 - 0.00478 * Math.sin((125.04 - 1934.136 * T) * rad);
  const obliq = 23 + (26 + (21.448 - T * (46.815 + T * (0.00059 - T * 0.001813))) / 60) / 60 + 0.00256 * Math.cos((125.04 - 1934.136 * T) * rad);
  const decl = Math.asin(Math.sin(obliq * rad) * Math.sin(lambda * rad));
  const yv = Math.pow(Math.tan((obliq / 2) * rad), 2);
  const eqTime = (4 / rad) * (yv * Math.sin(2 * L0 * rad) - 2 * e * Math.sin(M * rad) + 4 * e * yv * Math.sin(M * rad) * Math.cos(2 * L0 * rad) - 0.5 * yv * yv * Math.sin(4 * L0 * rad) - 1.25 * e * e * Math.sin(2 * M * rad));
  const cosHa = Math.cos(90.833 * rad) / (Math.cos(lat * rad) * Math.cos(decl)) - Math.tan(lat * rad) * Math.tan(decl);
  if (cosHa > 1 || cosHa < -1) return { sunrise: "--:--", sunset: "--:--" };
  const haDeg = Math.acos(cosHa) / rad, noon = 720 - 4 * lon - eqTime + 540;
  const fmt = (min) => { const r = ((Math.round(min) % 1440) + 1440) % 1440; return `${String(Math.floor(r / 60)).padStart(2, "0")}:${String(r % 60).padStart(2, "0")}`; };
  return { sunrise: fmt(noon - 4 * haDeg), sunset: fmt(noon + 4 * haDeg) };
}

function getLunarInfo(kstDate) {
  const sample = new Date(Date.UTC(kstDate.getUTCFullYear(), kstDate.getUTCMonth(), kstDate.getUTCDate(), 3, 0, 0));
  try {
    const parts = new Intl.DateTimeFormat("en-u-ca-chinese", { timeZone: "Asia/Seoul", month: "numeric", day: "numeric" }).formatToParts(sample);
    const lM = parseInt((parts.find((p) => p.type === "month")?.value || "1").replace(/\D/g, ""), 10) || 1;
    const lD = parseInt((parts.find((p) => p.type === "day")?.value || "1").replace(/\D/g, ""), 10) || 1;
    return { lunarStr: `${String(lM).padStart(2, "0")}.${String(lD).padStart(2, "0")}`, lunarDay: lD, multae: MULTAE_15[(lD - 1) % 15] };
  } catch { return { lunarStr: "-", lunarDay: 15, multae: "-" }; }
}

function parseSeoulWarnings(t6) {
  const norm = String(t6 || "").replace(/\r\n/g, "\n").trim();
  if (!norm || norm === "없음" || /^o\s*없음$/i.test(norm)) return "없음";
  const out = [];
  for (const b of norm.split(/(?:^|\n)\s*o\s+/).map((s) => s.trim()).filter(Boolean)) {
    const idx = b.indexOf(":");
    if (idx < 0) continue;
    const title = b.slice(0, idx).trim();
    if (b.slice(idx + 1).includes("서울") && title && !out.includes(title)) out.push(title);
  }
  return out.length ? out.join(", ") : "없음";
}

const degToDirKo = (deg) => ["북풍", "북동풍", "동풍", "남동풍", "남풍", "남서풍", "서풍", "북서풍"][Math.round(((Number(deg) % 360) / 45)) % 8] || "서풍";
function getLatestVilageBase(refDate) {
  const adj = addMinutesUtc(refDate, -15);
  const h = adj.getUTCHours();
  const slots = [2, 5, 8, 11, 14, 17, 20, 23];
  let picked = -1;
  for (const s of slots) { if (h >= s) picked = s; }
  return picked < 0 ? { d: addDaysUtc(adj, -1), t: "2300" } : { d: adj, t: String(picked).padStart(2, "0") + "00" };
}
function getLatestNcstBase(refDate) {
  const adj = addMinutesUtc(refDate, -10);
  return { d: adj, t: String(adj.getUTCHours()).padStart(2, "0") + "00" };
}

/**
 * 날씨누리 공식 기호(NB01~NB23, DB10, DB12) 기준 단기 아이콘 매핑
 */
function skyPtyToIcon(skyArr, ptyArr) {
  const ptys = (Array.isArray(ptyArr) ? ptyArr : [Number(ptyArr || 0)]).map((x) => Number(x || 0));
  const skys = (Array.isArray(skyArr) ? skyArr : [Number(skyArr || 1)]).map((x) => Number(x || 1));

  const hasShower = ptys.some((p) => p === 4);
  const hasRainSnow = ptys.some((p) => p === 2 || p === 6);
  const hasSnow = ptys.some((p) => p === 3);
  const hasFlurry = ptys.some((p) => p === 7);
  const hasRain = ptys.some((p) => p === 1);
  const hasDrizzle = ptys.some((p) => p === 5);
  const hasDryOrClear = ptys.some((p) => p === 0) || skys.some((s) => s === 1 || s === 3);

  if (hasRainSnow || (hasRain && hasSnow)) return hasDryOrClear ? "rain_snow_sun" : "rain_snow";
  if (hasSnow) return hasDryOrClear ? "snow_sun" : "snow";
  if (hasShower) return "shower";
  if (hasRain) return hasDryOrClear ? "rain_sun" : "rain";
  if (hasDrizzle) return "drizzle";
  if (hasFlurry) return "flurry";

 // 강수 없을 때: 흐림(4)이 절반 이상이면 cloud, 맑음(1)이 절반 초과면 sun, 그 외 partly(태양+구름)
  const cloudCnt = skys.filter((s) => s === 4).length;
  const sunCnt = skys.filter((s) => s === 1).length;
 if (sunCnt >= skys.length / 2) return "sun";
  if (cloudCnt > skys.length / 2) return "cloud";
  return "partly";
}

function wfTextToIcon(t) {
  const s = String(t || "").trim();
  if (!s || s === "-") return "cloud";
  const hasSnow = s.includes("눈");
  const hasRain = s.includes("비");
  const hasShower = s.includes("소나기");
  const hasOccasional = s.includes("가끔") || s.includes("한때") || s.includes("맑");
  if (hasSnow && hasRain) return hasOccasional ? "rain_snow_sun" : "rain_snow";
  if (hasSnow) return hasOccasional ? "snow_sun" : "snow";
  if (hasShower) return "shower";
  if (hasRain) return hasOccasional ? "rain_sun" : "rain";
  if (s.includes("흐림") || s.includes("흐리")) return "cloud";
  if (s.includes("구름")) return "partly";
  if (s.includes("맑")) return "sun";
  return "cloud";
}

function popToMidLabel(popVal) {
  const n = Number(popVal);
  if (isNaN(n)) return String(popVal || "조금");
  if (n <= 10) return "거의없음";
  if (n <= 40) return "조금";
  if (n <= 70) return "보통";
  return "높음";
}

const diffUtcDays = (dtA, dtB) => Math.round((Date.UTC(dtA.getUTCFullYear(), dtA.getUTCMonth(), dtA.getUTCDate()) - Date.UTC(dtB.getUTCFullYear(), dtB.getUTCMonth(), dtB.getUTCDate())) / 86400000);

/* ============================================================================
2-A. 기상청 + 인천조석 API
============================================================================ */
async function handleWeatherApi(res, params) {
  const now = getKstNow();
  const targetDate = parseTargetKst(params.targetTime, now);
  const diffMin = Math.round((now.getTime() - targetDate.getTime()) / 60000);
  const status = { kma: "미설정", khoa: "미설정" }, errors = {};
  const publicKey = params.KMA_API_KEY || params.KHOA_API_KEY || "";

  const [kmaRes, khoaRes] = await Promise.all([
    fetchKmaAll(params.KMA_API_KEY, now, targetDate),
    fetchKhoaTides(publicKey, targetDate),
  ]);

  if (kmaRes.ok) {
    status.kma = kmaRes.midWarning ? "단기만 연동" : "연동완료";
    if (kmaRes.midWarning) errors.midTerm = kmaRes.midWarning;
    if (kmaRes.wrnError) errors.기상특보 = kmaRes.wrnError;
  } else { status.kma = kmaRes.reason; errors.kma = kmaRes.detail; }

  if (khoaRes.ok) status.khoa = "연동완료";
  else { status.khoa = khoaRes.reason; errors.khoa = khoaRes.detail; }

  return sendJson(res, 200, {
    generatedAt: {
      year: targetDate.getUTCFullYear(), month: targetDate.getUTCMonth() + 1, day: targetDate.getUTCDate(),
      dow: DAYS_KO[targetDate.getUTCDay()],
      hhmm: `${String(targetDate.getUTCHours()).padStart(2, "0")}:${String(targetDate.getUTCMinutes()).padStart(2, "0")}`,
      ymdhm: fmtYmdhm(targetDate), isHistorical: diffMin >= 15, isFuture: diffMin <= -15,
    },
    status, errors,
    shortTerm: kmaRes.shortTerm || buildDefaultShortTerm(targetDate),
    midTerm: kmaRes.midTerm || buildDefaultMidTerm(targetDate),
    tides: khoaRes.tides || buildDefaultTides(targetDate),
  });
}

/* ============================================================================
2-B. 한강홍수통제소 전용 API (5분 캐시 + 병렬 경주 호출)
============================================================================ */
async function handleHrfcoApi(res, params) {
  const now = getKstNow();
  const targetDate = parseTargetKst(params.targetTime, now);
  const isHistorical = Math.round((now.getTime() - targetDate.getTime()) / 60000) >= 15;
  const forceFresh = String(params.fresh || "") === "1";
  const cacheBucket = fmtYmdhm(floor10Min(targetDate.getTime() > now.getTime() ? now : targetDate));

  if (!forceFresh) {
    const hit = hrfcoMemCache.get(cacheBucket);
    if (hit && Date.now() < hit.exp) return sendJson(res, 200, hit.data);
  }

  const status = { hrfco: "미설정", jamsu: "확인중" }, errors = {};
  const [hrfcoRes, jamsuRes] = await Promise.all([
    fetchPaldangDam(params.HRFCO_API_KEY, now, targetDate, isHistorical),
    fetchJamsugyoInfo(params.HRFCO_API_KEY, now, targetDate, isHistorical),
  ]);

  if (hrfcoRes.ok) status.hrfco = hrfcoRes.obsTime ? `연동(${hrfcoRes.obsTime})` : "연동완료";
  else { status.hrfco = hrfcoRes.reason; errors.팔당댐 = hrfcoRes.detail; }

  if (jamsuRes.ok) status.jamsu = jamsuRes.obsTime ? `연동(${jamsuRes.obsTime})` : (jamsuRes.label || "연동완료");
  else { status.jamsu = jamsuRes.reason; errors.잠수교 = jamsuRes.detail; }

  const bodyObj = {
    colo: "VERCEL-ICN1", status, errors,
    paldang: hrfcoRes.value ?? "", paldangObsTime: hrfcoRes.obsTime || "",
    jamsugyo: jamsuRes.clearance ?? "", jamsugyoWaterLevel: jamsuRes.waterLevel ?? "",
    jamsugyoObsTime: jamsuRes.obsTime || "", jamsugyoDefaultRef: DEFAULT_JAMSU_REF,
    jamsugyoSource: jamsuRes.source || "",
  };

  if (hrfcoRes.ok && jamsuRes.ok) hrfcoMemCache.set(cacheBucket, { data: bodyObj, exp: Date.now() + 300000 });
  return sendJson(res, 200, bodyObj);
}

async function fetchMidPair(key, tmFc) {
  const [taW, landW] = await Promise.all([
    fetchJsonSafe(`https://apis.data.go.kr/1360000/MidFcstInfoService/getMidTa?serviceKey=${key}&numOfRows=10&pageNo=1&dataType=JSON&regId=11B10101&tmFc=${tmFc}`),
    fetchJsonSafe(`https://apis.data.go.kr/1360000/MidFcstInfoService/getMidLandFcst?serviceKey=${key}&numOfRows=10&pageNo=1&dataType=JSON&regId=11B00000&tmFc=${tmFc}`),
  ]);
  const taItem = extractItems(taW.json)[0] || null, landItem = extractItems(landW.json)[0] || null;
  const err = taW.rawError || landW.rawError || (taW.json?.response?.header?.resultCode !== "00" ? taW.json?.response?.header?.resultMsg : null) || (landW.json?.response?.header?.resultCode !== "00" ? landW.json?.response?.header?.resultMsg : null);
  return { taItem, landItem, err };
}

async function fetchKmaAll(rawKey, now, targetDate) {
  if (!rawKey) return { ok: false, reason: "키 미등록", detail: "KMA_API_KEY 필요" };
  const key = safeEncodeKey(rawKey);
  try {
    const refNow = targetDate.getTime() < now.getTime() ? targetDate : now;
    const h = refNow.getUTCHours();

    const latestV = getLatestVilageBase(refNow);
    const latestN = getLatestNcstBase(refNow);
    const needBackup = latestV.t !== "0200" && latestV.t !== "0500";
    const needNoon = h >= 11 && latestV.t !== "1100";
    const backupV = h >= 5 ? { d: refNow, t: "0500" } : { d: refNow, t: "0200" };

    const mkV = (d, t, rows = 1000) => `https://apis.data.go.kr/1360000/VilageFcstInfoService_2.0/getVilageFcst?serviceKey=${key}&numOfRows=${rows}&pageNo=1&dataType=JSON&base_date=${fmtYmd(d)}&base_time=${t}&nx=${SEOUL_NX}&ny=${SEOUL_NY}`;
    const mkN = (d, t) => `https://apis.data.go.kr/1360000/VilageFcstInfoService_2.0/getUltraSrtNcst?serviceKey=${key}&numOfRows=10&pageNo=1&dataType=JSON&base_date=${fmtYmd(d)}&base_time=${t}&nx=${SEOUL_NX}&ny=${SEOUL_NY}`;
    const tmC = h >= 18 ? [{ d: refNow, fc: `${fmtYmd(refNow)}1800` }, { d: refNow, fc: `${fmtYmd(refNow)}0600` }]
      : h >= 6 ? [{ d: refNow, fc: `${fmtYmd(refNow)}0600` }, { d: addDaysUtc(refNow, -1), fc: `${fmtYmd(addDaysUtc(refNow, -1))}1800` }]
      : [{ d: addDaysUtc(refNow, -1), fc: `${fmtYmd(addDaysUtc(refNow, -1))}1800` }, { d: addDaysUtc(refNow, -1), fc: `${fmtYmd(addDaysUtc(refNow, -1))}0600` }];

    let [vW, nW, vBackW, vNoonW, mid1, wrnW] = await Promise.all([
      fetchJsonSafe(mkV(latestV.d, latestV.t, 1000)),
      fetchJsonSafe(mkN(latestN.d, latestN.t), 4000),
      needBackup ? fetchJsonSafe(mkV(backupV.d, backupV.t, 500)) : Promise.resolve({ ok: false, json: null }),
      needNoon ? fetchJsonSafe(mkV(refNow, "1100", 400)) : Promise.resolve({ ok: false, json: null }),
      fetchMidPair(key, tmC[0].fc),
      fetchJsonSafe(`https://apis.data.go.kr/1360000/WthrWrnInfoService/getPwnStatus?serviceKey=${key}&numOfRows=10&pageNo=1&dataType=JSON`),
    ]);

    let vItems = extractItems(vW.json);
    if (!vItems.length) {
      const prevV = getLatestVilageBase(addMinutesUtc(refNow, -180));
      vW = await fetchJsonSafe(mkV(prevV.d, prevV.t, 1000));
      vItems = extractItems(vW.json);
    }
    if (!vItems.length && refNow !== now) {
      const nowV = getLatestVilageBase(now);
      vW = await fetchJsonSafe(mkV(nowV.d, nowV.t, 1000));
      vItems = extractItems(vW.json);
    }
    if (!vItems.length) return { ok: false, reason: "호출오류", detail: vW.rawError || vW.json?.response?.header?.resultMsg || "단기예보 응답 없음" };

    const vBackItems = extractItems(vBackW?.json);
    const vNoonItems = extractItems(vNoonW?.json);

    let taItem = mid1.taItem, landItem = mid1.landItem, usedTm = tmC[0].d, midErr = mid1.err;
    if (!taItem || !landItem) {
      const mid2 = await fetchMidPair(key, tmC[1].fc);
      if (mid2.taItem || mid2.landItem) { taItem = mid2.taItem || taItem; landItem = mid2.landItem || landItem; usedTm = tmC[1].d; midErr = mid2.err; }
      else if (mid2.err) midErr = midErr || mid2.err;
    }
    if ((!taItem || !landItem) && refNow !== now) {
      const nh = now.getUTCHours();
      const nowTm = nh >= 18 ? { d: now, fc: `${fmtYmd(now)}1800` } : nh >= 6 ? { d: now, fc: `${fmtYmd(now)}0600` } : { d: addDaysUtc(now, -1), fc: `${fmtYmd(addDaysUtc(now, -1))}1800` };
      const midNow = await fetchMidPair(key, nowTm.fc);
      if (midNow.taItem || midNow.landItem) { taItem = midNow.taItem || taItem; landItem = midNow.landItem || landItem; usedTm = nowTm.d; midErr = null; }
    }

    const targetYmd = fmtYmd(targetDate);
    const targetHour = targetDate.getUTCHours() * 100;

    const byDate = {};
    const ensureDay = (d) => (byDate[d] ||= { tmn: null, tmx: null, tmps: [], remTmps: [], vecs: [], wsds: [], amSky: [], amPty: [], amPop: [], pmSky: [], pmPty: [], pmPop: [], pmPop12: [] });

    for (const it of vItems) {
      const d = it.fcstDate, b = ensureDay(d), t = Number(it.fcstTime), val = it.fcstValue;
      const isPastToday = (d === targetYmd && t < targetHour);

      if (it.category === "TMN") b.tmn = Math.round(Number(val));
      if (it.category === "TMX") b.tmx = Math.round(Number(val));
      if (it.category === "TMP") {
        const nTmp = Number(val);
        b.tmps.push(nTmp);
        if (d === targetYmd && t >= targetHour && t <= 1800) b.remTmps.push(nTmp);
      }
      if (it.category === "VEC" && t >= 900 && t <= 1800) b.vecs.push(Number(val));
      if (it.category === "WSD" && t >= 900 && t <= 1800) b.wsds.push(Number(val));

      if (!isPastToday) {
        if (t >= 600 && t < 1200) {
          if (it.category === "SKY") b.amSky.push(Number(val));
          if (it.category === "PTY") b.amPty.push(Number(val));
          if (it.category === "POP") b.amPop.push(Number(val));
        } else if (t >= 1200 && t <= 2300) {
          if (it.category === "SKY") b.pmSky.push(Number(val));
          if (it.category === "PTY") b.pmPty.push(Number(val));
          if (it.category === "POP") {
            if (t === 1200) b.pmPop12.push(Number(val));
            else if (d === targetYmd || t <= 1800) b.pmPop.push(Number(val));
          }
        }
      }
    }

    if (vNoonItems.length) {
      const tb = ensureDay(targetYmd);
      for (const it of vNoonItems) {
        if (it.fcstDate === targetYmd && it.category === "TMX" && tb.tmx === null) tb.tmx = Math.round(Number(it.fcstValue));
      }
    }
    if (vBackItems.length) {
      const tb = ensureDay(targetYmd), backTmps = [];
      for (const it of vBackItems) {
        if (it.fcstDate !== targetYmd) continue;
        const t = Number(it.fcstTime), val = it.fcstValue;
        if (it.category === "TMN" && tb.tmn === null) tb.tmn = Math.round(Number(val));
        if (it.category === "TMX" && tb.tmx === null) tb.tmx = Math.round(Number(val));
        if (it.category === "TMP") backTmps.push(Number(val));
        if (it.category === "VEC" && t >= 900 && t <= 1800 && tb.vecs.length < 3) tb.vecs.push(Number(val));
        if (it.category === "WSD" && t >= 900 && t <= 1800 && tb.wsds.length < 3) tb.wsds.push(Number(val));
      }
      if (tb.tmn === null && backTmps.length) tb.tmn = Math.round(Math.min(...backTmps));
      if (tb.tmx === null && backTmps.length) tb.tmx = Math.round(Math.max(...backTmps));
    }

    let warningText = "없음", wrnError = null;
    const wrnCode = wrnW.json?.response?.header?.resultCode;
    if (wrnW.rawError) wrnError = wrnW.rawError;
    else if (wrnCode && wrnCode !== "00" && wrnCode !== "03") wrnError = `${wrnCode}:${wrnW.json?.response?.header?.resultMsg || "오류"}`;
    else { const wi = extractItems(wrnW.json); if (wi.length) warningText = parseSeoulWarnings(wi[0].t6); }

    const resolveDayMin = (off, b, fb = "") => {
  if (b?.tmn !== null && b?.tmn !== undefined) return b.tmn;
  return b?.tmps?.length ? Math.round(Math.min(...b.tmps)) : fb;
};

const nItems = extractItems(nW?.json);
const t1hItem = nItems.find((it) => it.category === "T1H");
const obsTemp = t1hItem && t1hItem.obsrValue !== undefined ? Number(t1hItem.obsrValue) : null;

const resolveDayMax = (off, b, fb = "") => {
  let baseMax = b?.tmx ?? (b?.tmps?.length ? Math.round(Math.max(...b.tmps)) : fb);
  if (off === 0 && b?.tmps?.length && baseMax !== "") {
    baseMax = Math.max(Number(baseMax), Math.round(Math.max(...b.tmps)));
  }
  if (off === 0 && obsTemp !== null && !isNaN(obsTemp) && baseMax !== "") {
    baseMax = Math.max(Number(baseMax), Math.round(obsTemp));
  }
  return baseMax;
};

const resolvePmPop = (off, b, midIdx) => {
  const src = b?.pmPop?.length ? b.pmPop : (b?.pmPop12 || []);
  if (src.length) return Math.max(...src);
  if (off >= 3 && landItem?.[`rnSt${midIdx}Pm`] != null) return Number(landItem[`rnSt${midIdx}Pm`]);
  return 0;
};

const shortTerm = ["오늘", "내일", "모레"].map((lbl, off) => {
  const dt = addDaysUtc(targetDate, off), b = byDate[fmtYmd(dt)] || {};
  const vec = b.vecs?.length ? b.vecs[Math.floor(b.vecs.length / 2)] : 270;
  const wsd = b.wsds?.length ? Math.max(1, Math.round(b.wsds.reduce((a, c) => a + c, 0) / b.wsds.length)) : 1;
  return {
    label: `${lbl} (${DAYS_KO[dt.getUTCDay()]})`,
    min: resolveDayMin(off, b, ""),
    max: resolveDayMax(off, b, ""),
    wind: `${degToDirKo(vec)} / ${wsd < 4 ? "약" : wsd < 9 ? "약간 강" : "강"}`,
    warning: off === 0 ? warningText : "없음",
  };
});

const midTerm = [];
for (let off = 0; off < MID_DAYS_COUNT; off++) {
  const dt = addDaysUtc(targetDate, off), dow = DAYS_KO[dt.getUTCDay()], dayNum = dt.getUTCDate();
  const subLabel = off === 0 ? "오늘" : off === 1 ? "내일" : off === 2 ? "모레" : `${dow}`;
  const dateTitle = off <= 2 ? `${dayNum}일(${dow})` : `${dayNum}일`;
  const b = byDate[fmtYmd(dt)];
  const hasShortAm = b && (b.amSky.length > 0 || b.amPty.length > 0 || (off > 0 && b.amPop.length > 0));
  const hasShortPm = b && (b.pmSky.length > 0 || b.pmPty.length > 0 || (off > 0 && (b.pmPop.length > 0 || b.pmPop12.length > 0)));
  const hasShortAny = b && (b.tmn !== null || b.tmx !== null || b.tmps.length >= 2 || hasShortAm || hasShortPm);
  const midIdx = Math.min(10, Math.max(3, diffUtcDays(dt, usedTm)));

  if (hasShortAny && off <= 4 && (hasShortAm || hasShortPm)) {
    let amIcon = hasShortAm ? skyPtyToIcon(b.amSky, b.amPty) : (off === 0 ? "none" : wfTextToIcon(landItem?.[`wf${midIdx}Am`] || landItem?.[`wf${midIdx}`] || "구름많음"));
    const pmIcon = hasShortPm ? skyPtyToIcon(b.pmSky, b.pmPty) : wfTextToIcon(landItem?.[`wf${midIdx}Pm`] || landItem?.[`wf${midIdx}`] || "구름많음");
    if (amIcon === "rain" && pmIcon === "sun") amIcon = "rain_sun";
    midTerm.push({
      dateTitle, subLabel, dow, amIcon, pmIcon,
      min: resolveDayMin(off, b, taItem?.[`taMin${midIdx}`] ?? ""),
      max: resolveDayMax(off, b, taItem?.[`taMax${midIdx}`] ?? ""),
      amPop: hasShortAm ? (b.amPop.length ? Math.max(...b.amPop) : 0) : (off === 0 ? "-" : (landItem?.[`rnSt${midIdx}Am`] ?? 0)),
      pmPop: hasShortPm ? resolvePmPop(off, b, midIdx) : (landItem?.[`rnSt${midIdx}Pm`] ?? 0),
    });
  } else {
    const wfAm = landItem?.[`wf${midIdx}Am`] || landItem?.[`wf${midIdx}`] || "구름많음";
    const wfPm = landItem?.[`wf${midIdx}Pm`] || landItem?.[`wf${midIdx}`] || wfAm;
    const rawMin = taItem?.[`taMin${midIdx}`], rawMax = taItem?.[`taMax${midIdx}`];
    const midMin = (rawMin !== undefined && rawMin !== null && rawMin !== "") ? Math.round(Number(rawMin)) : "";
    const midMax = (rawMax !== undefined && rawMax !== null && rawMax !== "") ? Math.round(Number(rawMax)) : "";
    midTerm.push({
      dateTitle, subLabel, dow,
      amIcon: wfTextToIcon(wfAm),
      pmIcon: wfTextToIcon(wfPm),
      min: midMin !== "" ? midMin : (b?.tmn ?? (hasShortAny && b.tmps.length ? Math.round(Math.min(...b.tmps)) : "")),
      max: midMax !== "" ? midMax : (b?.tmx ?? (hasShortAny && b.tmps.length ? Math.round(Math.max(...b.tmps)) : "")),
      amPop: popToMidLabel(landItem?.[`rnSt${midIdx}Am`] ?? landItem?.[`rnSt${midIdx}`] ?? 0),
      pmPop: popToMidLabel(landItem?.[`rnSt${midIdx}Pm`] ?? landItem?.[`rnSt${midIdx}`] ?? 0),
    });
  }
}
    return { ok: true, shortTerm, midTerm, midWarning: (!taItem || !landItem) ? `중기예보 미수신 (${midErr || "응답없음"})` : null, wrnError };
  } catch (e) {
    return { ok: false, reason: "통신오류", detail: String(e.message || e) };
  }
}

async function fetchKhoaTides(rawKey, baseDate) {
  if (!rawKey) return { ok: false, reason: "키 미등록", detail: "KMA_API_KEY 필요" };
  const key = safeEncodeKey(rawKey);
  try {
    const results = await Promise.all(Array.from({ length: 7 }, (_, i) => {
      const dt = addDaysUtc(baseDate, i);
      return fetchJsonSafe(`https://apis.data.go.kr/1192136/tideFcstHghLw/GetTideFcstHghLwApiService?serviceKey=${key}&pageNo=1&numOfRows=10&type=json&obsCode=DT_0001&reqDate=${fmtYmd(dt)}`, 7000).then((wrap) => ({ dt, wrap }));
    }));
    let okCnt = 0;
    const tides = results.map(({ dt, wrap }) => {
      const lunar = getLunarInfo(dt), sun = calcSunTimesKst(dt), list = extractItems(wrap.json);
      let events = [];
      if (list.length) {
        okCnt++;
        events = list.slice().sort((a, b) => String(a.predcDt || "").localeCompare(String(b.predcDt || ""))).slice(0, 4).map((r) => {
          const dtStr = String(r.predcDt || ""), tp = dtStr.includes(" ") ? dtStr.split(" ")[1] : dtStr;
          const lv = Math.round(Number(r.predcTdlvVl)), se = String(r.extrSe || "");
          return { time: tp.slice(0, 5) || "--:--", level: isNaN(lv) ? "--cm" : `${lv}cm`, type: (se === "1" || se === "3" || se.includes("고조")) ? "H" : "L" };
        });
      }
      while (events.length < 4) events.push({ time: "--:--", level: "--cm", type: "N" });
      return { date: `${fmtMd(dt)} (${DAYS_KO[dt.getUTCDay()]})`, lunar: lunar.lunarStr, lunarDay: lunar.lunarDay, multae: lunar.multae, sunrise: sun.sunrise, sunset: sun.sunset, events };
    });
    if (!okCnt) return { ok: false, reason: "호출오류", detail: String(results[0]?.wrap?.rawError || results[0]?.wrap?.json?.header?.resultMsg || "조석 없음"), tides };
    return { ok: true, tides };
  } catch (e) { return { ok: false, reason: "통신오류", detail: String(e.message || e) }; }
}

async function fetchPaldangDam(rawKey, now, targetDate, isHist) {
  if (!rawKey) return { ok: false, reason: "키 미등록", detail: "HRFCO_API_KEY 필요" };
  const key = rawKey.trim(), ref = floor10Min(targetDate.getTime() > now.getTime() ? now : targetDate), tStr = fmtYmdhm(ref);
  try {
    if (!isHist) {
      const latest = await fetchHrfcoPath(key, `/dam/list/10M.json`, 9000);
      if (latest.ok) {
        const p = (latest.json?.content || []).find((d) => String(d.dmobscd) === PALDANG_DAM_CODE);
        if (p && p.tototf !== undefined && p.tototf !== null && p.tototf !== "") {
          const v = Math.round(Number(p.tototf));
          return { ok: true, value: isNaN(v) ? String(p.tototf) : String(v), obsTime: formatObsTime(p.ymdhm) };
        }
      } else {
        return { ok: false, reason: "호출실패", detail: latest.error || "HRFCO 응답 지연" };
      }
    }
    const r10 = await fetchHrfcoPath(key, `/dam/list/10M/${PALDANG_DAM_CODE}/${fmtYmdhm(addMinutesUtc(ref, -120))}/${tStr}.json`, 9000);
    if (r10.ok) {
      const picked = pickClosestByYmdhm(r10.json?.content, tStr, "tototf");
      if (picked) {
        const v = Math.round(Number(picked.tototf));
        return { ok: true, value: isNaN(v) ? String(picked.tototf) : String(v), obsTime: formatObsTime(picked.ymdhm) };
      }
    }
    return { ok: false, reason: "호출실패", detail: r10.error || "HRFCO 응답 지연" };
  } catch (e) { return { ok: false, reason: "통신오류", detail: String(e.message || e) }; }
}
async function fetchJamsugyoInfo(hrfcoKey, now, targetDate, isHist) {
  if (isHist) {
    const hWl = await fetchHrfcoJamsugyoWl(hrfcoKey, now, targetDate, true);
    if (hWl.wl) return { ok: true, label: "연동완료", clearance: Math.max(0, DEFAULT_JAMSU_REF - Number(hWl.wl)).toFixed(2), waterLevel: hWl.wl, obsTime: hWl.obsTime, source: "hrfco_hist" };
    return { ok: false, reason: "호출실패", detail: hWl.error || "잠수교 수위 조회 지연" };
  }
  const [directVal, wlObj] = await Promise.all([scrapeHangangJamsugyo(), fetchHrfcoJamsugyoWl(hrfcoKey, now, targetDate, false)]);
  if (directVal) return { ok: true, label: "연동완료", clearance: directVal, waterLevel: wlObj.wl || "", obsTime: wlObj.obsTime || "", source: "hangang" };
  if (wlObj.wl) return { ok: true, label: "연동완료", clearance: Math.max(0, DEFAULT_JAMSU_REF - Number(wlObj.wl)).toFixed(2), waterLevel: wlObj.wl, obsTime: wlObj.obsTime, source: "hrfco_calc" };
  return { ok: false, reason: "호출실패", detail: wlObj.error || "잠수교 수위 조회 지연" };
}

async function scrapeHangangJamsugyo() {
  for (const url of ["https://hangang.seoul.go.kr/www/main/waterLevel.layer", "https://hangang.seoul.go.kr/"]) {
    try {
      const res = await fetchWithTimeout(url, { headers: { "User-Agent": "Mozilla/5.0 Chrome/126.0", "Accept-Language": "ko-KR,ko;q=0.9" } }, 2500);
      if (!res.ok) continue;
      const m = (await res.text()).replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").match(/(?:통과높이|형하고)[^0-9]{0,25}(\d+\.\d+)/i);
      if (m?.[1] && Number(m[1]) >= 4.0 && Number(m[1]) <= 11.5) return Number(m[1]).toFixed(2);
    } catch {}
  }
  return "";
}
async function fetchHrfcoJamsugyoWl(rawKey, now, targetDate, isHist) {
  if (!rawKey) return { wl: "", obsTime: "", error: "HRFCO_API_KEY 필요" };
  const key = rawKey.trim(), ref = floor10Min(targetDate.getTime() > now.getTime() ? now : targetDate), tStr = fmtYmdhm(ref);
  try {
    if (!isHist) {
      const latest = await fetchHrfcoPath(key, `/waterlevel/list/10M.json`, 9000);
      if (latest.ok) {
        const f = (latest.json?.content || []).find((d) => String(d.wlobscd) === JAMSUGYO_WL_CODE);
        const n = f ? Number(String(f.wl ?? "").trim()) : NaN;
        if (!isNaN(n)) return { wl: n.toFixed(2), obsTime: formatObsTime(f.ymdhm), error: null };
      } else {
        return { wl: "", obsTime: "", error: latest.error || "HRFCO 응답 지연" };
      }
    }
    const r10 = await fetchHrfcoPath(key, `/waterlevel/list/10M/${JAMSUGYO_WL_CODE}/${fmtYmdhm(addMinutesUtc(ref, -120))}/${tStr}.json`, 9000);
    if (r10.ok) {
      const picked = pickClosestByYmdhm(r10.json?.content, tStr, "wl");
      if (picked) {
        const n = Number(String(picked.wl).trim());
        if (!isNaN(n)) return { wl: n.toFixed(2), obsTime: formatObsTime(picked.ymdhm), error: null };
      }
    }
    return { wl: "", obsTime: "", error: r10.error || "HRFCO 응답 지연" };
  } catch (e) { return { wl: "", obsTime: "", error: String(e.message || e) }; }
}

const buildDefaultShortTerm = (d) => ["오늘", "내일", "모레"].map((l, i) => ({ label: `${l} (${DAYS_KO[addDaysUtc(d, i).getUTCDay()]})`, min: "", max: "", wind: "-", warning: "없음" }));
const buildDefaultMidTerm = (d) => Array.from({ length: MID_DAYS_COUNT }, (_, i) => { const dt = addDaysUtc(d, i), dow = DAYS_KO[dt.getUTCDay()]; return { dateTitle: i <= 2 ? `${dt.getUTCDate()}일(${dow})` : `${dt.getUTCDate()}일`, subLabel: i === 0 ? "오늘" : i === 1 ? "내일" : i === 2 ? "모레" : `(${dow})`, dow, amIcon: "sun", pmIcon: "sun", min: "", max: "", amPop: 0, pmPop: 0 }; });
const buildDefaultTides = (d) => Array.from({ length: 7 }, (_, i) => { const dt = addDaysUtc(d, i), ln = getLunarInfo(dt), sn = calcSunTimesKst(dt); return { date: `${fmtMd(dt)} (${DAYS_KO[dt.getUTCDay()]})`, lunar: ln.lunarStr, lunarDay: ln.lunarDay, multae: ln.multae, sunrise: sn.sunrise, sunset: sn.sunset, events: Array.from({ length: 4 }, () => ({ time: "--:--", level: "--cm", type: "N" })) }; });

/* ============================================================================
2. 비밀번호 잠금 로그인 화면 HTML
============================================================================ */
const LOGIN_HTML = `<!DOCTYPE html>
<html lang="ko"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0,maximum-scale=1.0,user-scalable=no"><title>한강공원 기상상황보고 로그인</title>
<style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#0b2d52;font-family:-apple-system,BlinkMacSystemFont,"Malgun Gothic",sans-serif;padding:18px}.box{width:100%;max-width:360px;background:#fff;border-radius:16px;padding:26px 22px;box-shadow:0 16px 36px rgba(0,0,0,.28)}.badge{display:inline-block;background:#eff6ff;color:#1e40af;font-size:11px;font-weight:800;padding:4px 9px;border-radius:99px;margin-bottom:10px}h1{margin:0 0 6px;font-size:20px;color:#0b2d52;font-weight:900}p{margin:0 0 18px;font-size:12px;color:#64748b;line-height:1.45}input[type=password]{width:100%;padding:12px 13px;border:1.5px solid #cbd5e1;border-radius:10px;font-size:15px;outline:none}input[type=password]:focus{border-color:#1e64c8}label.rem{display:flex;align-items:center;gap:7px;margin:11px 0 14px;font-size:12px;color:#475569;cursor:pointer}button{width:100%;border:none;border-radius:10px;padding:13px;background:#0b2d52;color:#fff;font-size:15px;font-weight:800;cursor:pointer}button:disabled{opacity:.6}.err{margin-top:10px;color:#dc2626;font-size:12px;font-weight:700;min-height:16px;text-align:center}.foot{margin-top:16px;padding-top:12px;border-top:1px solid #e2e8f0;text-align:center;font-size:11px;color:#64748b;font-weight:700}</style></head>
<body><form class="box" onsubmit="doLogin(event)"><div class="badge">🔒 내부 업무 전용</div><h1>한강공원 기상상황보고</h1><p>지정된 비밀번호를 입력해야 접속할 수 있습니다.</p><input type="password" id="pw" placeholder="비밀번호 입력" autocomplete="current-password" autofocus required><label class="rem"><input type="checkbox" id="rem" checked><span>이 기기에서 30일간 로그인 유지</span></label><button type="submit" id="btn">접속하기</button><div class="err" id="err"></div><div class="foot">미래한강본부 수상안전과 위성일 주무관</div></form>
<script>var API_BASE=location.pathname;async function doLogin(e){e.preventDefault();var b=document.getElementById("btn"),er=document.getElementById("err");b.disabled=true;er.textContent="";try{var r=await fetch(API_BASE+"?route=login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({password:document.getElementById("pw").value,remember:document.getElementById("rem").checked})}),j=await r.json();if(r.ok&&j.ok){location.reload();return;}er.textContent=j.message||"비밀번호가 올바르지 않습니다.";document.getElementById("pw").select();}catch{er.textContent="네트워크 오류가 발생했습니다.";}b.disabled=false;}<\/script></body></html>`;

/* ============================================================================
3. 모바일 원스톱 웹앱 HTML (날씨누리 공식 기호 완전 지원 + 접이식 수동 보정)
============================================================================ */
const ICON_OPTIONS = `<option value="none">- (없음)</option><option value="sun">맑음 (NB01)</option><option value="partly">구름많음 (NB03·태양+구름)</option><option value="cloud">흐림 (NB04·구름)</option><option value="rain">비 (NB08·우산)</option><option value="rain_sun">가끔/한때 비 (NB20·우산+해)</option><option value="shower">소나기 (NB07)</option><option value="snow">눈 (NB11)</option><option value="snow_sun">가끔/한때 눈 (NB21)</option><option value="rain_snow">비 또는 눈 (NB12)</option><option value="rain_snow_sun">가끔 비/눈 (NB22)</option><option value="drizzle">빗방울 (DB10)</option><option value="flurry">눈날림 (DB12)</option>`;

const HTML_APP = `<!DOCTYPE html>
<html lang="ko">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
<title>한강공원 기상상황보고 원스톱</title>
<style>
  :root { --navy:#0b2d52; --blue:#1e64c8; --bg:#f1f5f9; --card:#fff; }
  * { box-sizing:border-box; -webkit-tap-highlight-color:transparent; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Malgun Gothic","Apple SD Gothic Neo",sans-serif; background:var(--bg); color:#0f172a; padding-bottom:90px; }
 header { background:var(--navy); color:#fff; padding:12px 14px; position:sticky; top:0; z-index:20; display:flex; justify-content:space-between; align-items:center; gap:8px; }
  header > div:first-child { min-width:0; flex:1; }
  header h1 { margin:0; font-size:15.5px; font-weight:800; letter-spacing:-0.4px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  header small { display:block; font-size:10.5px; color:#cbd5e1; margin-top:2px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .head-btns { display:flex; gap:5px; align-items:center; flex-shrink:0; }
  .btn-ship { background:#1e64c8; color:#fff; border:1px solid #60a5fa; border-radius:8px; padding:6px 8px; font-size:11.5px; font-weight:800; cursor:pointer; text-decoration:none; white-space:nowrap; display:inline-flex; align-items:center; }
  .btn-refresh { background:rgba(255,255,255,0.16); color:#fff; border:1px solid rgba(255,255,255,0.3); border-radius:8px; padding:6px 8px; font-size:11.5px; font-weight:700; cursor:pointer; white-space:nowrap; }
  .btn-refresh:disabled { opacity:0.65; cursor:wait; }
  main { max-width:760px; margin:0 auto; padding:12px; display:flex; flex-direction:column; gap:12px; }
  .card { background:var(--card); border-radius:14px; padding:14px; border:1px solid #e2e8f0; box-shadow:0 2px 6px rgba(15,23,42,0.04); }
  .card-title { font-size:14px; font-weight:800; color:var(--navy); margin:0 0 10px 0; display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap; }
  .badges { display:grid; grid-template-columns:repeat(4,1fr); gap:6px; }
  .badge { background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:6px 4px; text-align:center; font-size:11px; }
  .badge b { display:block; font-size:11px; margin-bottom:2px; color:#334155; }
  .badge.ok { background:#ecfdf5; border-color:#a7f3d0; color:#047857; }
  .badge.wait { background:#eff6ff; border-color:#bfdbfe; color:#1d4ed8; }
  .badge.err { background:#fffbeb; border-color:#fde68a; color:#b45309; }
  .err-note { margin-top:8px; font-size:11px; color:#b45309; background:#fffbeb; border:1px solid #fde68a; border-radius:8px; padding:7px 10px; display:none; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; line-height:1.45; }
  .err-note button { border:1px solid #d97706; background:#fff; color:#b45309; border-radius:6px; padding:4px 8px; font-size:11px; font-weight:800; cursor:pointer; white-space:nowrap; }
  .cctv-grid { display:grid; grid-template-columns:repeat(3,1fr); gap:8px; }
  @media (max-width:480px) { .cctv-grid { grid-template-columns:1fr; } }
  .cctv-box { border:1px solid #cbd5e1; border-radius:10px; padding:8px; background:#f8fafc; }
  .cctv-head { display:flex; justify-content:space-between; align-items:center; font-weight:800; font-size:13px; margin-bottom:6px; }
  .cctv-preview { width:100%; aspect-ratio:4/3; background:#e2e8f0; border-radius:8px; overflow:hidden; display:flex; align-items:center; justify-content:center; color:#64748b; font-size:12px; margin-bottom:6px; }
  .cctv-preview img { width:100%; height:100%; object-fit:cover; display:block; }
  .cctv-btns { display:grid; grid-template-columns:1fr 1fr; gap:6px; }
  .file-btn { position:relative; overflow:hidden; display:flex; align-items:center; justify-content:center; padding:8px 6px; border-radius:8px; font-size:12px; font-weight:700; cursor:pointer; }
  .file-btn.cam { background:var(--blue); color:#fff; }
  .file-btn.alb { background:#fff; color:#1e293b; border:1px solid #cbd5e1; }
  .file-btn input[type=file] { position:absolute; inset:0; opacity:0; width:100%; height:100%; cursor:pointer; }
  .mini-tools { display:flex; gap:6px; margin-top:6px; }
  .mini-tools button { flex:1; border:1px solid #cbd5e1; background:#fff; border-radius:6px; padding:5px; font-size:11px; font-weight:700; color:#334155; cursor:pointer; }
  .row2 { display:grid; grid-template-columns:1fr 1fr; gap:8px; }
  .row3 { display:grid; grid-template-columns:repeat(3,1fr); gap:8px; }
  .row4 { display:grid; grid-template-columns:repeat(4,1fr); gap:6px; }
  @media (max-width:600px) { .row4 { grid-template-columns:repeat(2,1fr); } }
  label.fld { display:block; font-size:11px; font-weight:700; color:#475569; margin-bottom:3px; }
  input[type=text], input[type=datetime-local], select { width:100%; padding:8px 10px; border:1px solid #cbd5e1; border-radius:8px; font-size:13px; background:#fff; color:#0f172a; }
  .base-time-box { background:#f8fafc; border:1px solid #cbd5e1; border-radius:10px; padding:10px; margin-bottom:10px; }
  .base-time-top { display:flex; gap:6px; align-items:center; margin-bottom:7px; flex-wrap:wrap; }
  .base-time-top input[type=datetime-local] { flex:1; min-width:190px; font-weight:700; }
  .quick-pill { border:1px solid #1e64c8; background:#eff6ff; color:#1e40af; border-radius:8px; padding:8px 10px; font-size:12px; font-weight:800; cursor:pointer; white-space:nowrap; }
  .quick-pill.now { border-color:#0b2d52; background:#0b2d52; color:#fff; }
  .shift-btns { display:grid; grid-template-columns:repeat(6,1fr); gap:5px; }
  .shift-btns button { border:1px solid #cbd5e1; background:#fff; color:#1e293b; border-radius:7px; padding:7px 2px; font-size:12px; font-weight:800; cursor:pointer; }
  .base-hint { margin-top:6px; font-size:11px; color:#475569; }
  details.override-box { margin-top:10px; background:#f8fafc; border:1px solid #cbd5e1; border-radius:10px; padding:8px 10px; }
  details.override-box summary { font-size:12px; font-weight:800; color:#0b2d52; cursor:pointer; list-style:none; display:flex; justify-content:space-between; align-items:center; }
  details.override-box[open] summary { margin-bottom:10px; }
  .override-reset { border:1px solid #94a3b8; background:#fff; color:#334155; border-radius:6px; padding:4px 8px; font-size:11px; font-weight:700; cursor:pointer; }
  .jamsu-helper { margin-top:6px; background:#f8fafc; border:1px solid #e2e8f0; border-radius:8px; padding:7px 9px; font-size:11px; color:#334155; display:none; align-items:center; justify-content:space-between; gap:6px; flex-wrap:wrap; }
  .jamsu-helper button { border:1px solid #1e64c8; background:#eff6ff; color:#1e40af; border-radius:6px; padding:4px 8px; font-size:11px; font-weight:700; cursor:pointer; }
  .opt-row { margin-top:10px; display:flex; align-items:center; gap:6px; font-size:12px; color:#475569; }
  .logo-tools { display:flex; gap:6px; align-items:center; }
  .logo-btn { position:relative; overflow:hidden; border:1px solid #cbd5e1; background:#f8fafc; color:#334155; border-radius:6px; padding:4px 8px; font-size:11px; font-weight:700; cursor:pointer; }
  .logo-btn input[type=file] { position:absolute; inset:0; opacity:0; cursor:pointer; }
  canvas#reportCanvas { width:100%; height:auto; background:#fff; display:block; border:1px solid #e2e8f0; }
  .credit-footer { text-align:center; font-size:12px; color:#475569; padding:10px 8px; background:#fff; border-radius:12px; border:1px solid #e2e8f0; font-weight:700; }
  .credit-footer span { color:var(--navy); }
  .bottom-bar { position:fixed; bottom:0; left:0; right:0; background:#fff; border-top:1px solid #cbd5e1; padding:10px 12px; display:flex; z-index:30; max-width:760px; margin:0 auto; }
  .bottom-bar button { width:100%; border:none; border-radius:10px; padding:14px 12px; font-size:15px; font-weight:800; cursor:pointer; background:#0b2d52; color:#fff; }
</style>
</head>
<body>
<header>
  <div>
    <h1>한강공원 기상상황보고</h1>
    <small>공식 공공데이터 자동 연동</small>
  </div>
  <div class="head-btns">
    <a class="btn-ship" href="/?route=ship">🚢 입항신고</a>
    <button id="btnRefresh" class="btn-refresh" onclick="loadOfficialData()">🔄 새로고침</button>
    <button id="btnLogout" class="btn-refresh" style="display:none;" onclick="doLogout()">🔒 로그아웃</button>
  </div>
</header>

<main>
  <section class="card">
    <div class="card-title"><span>1. 공식 데이터 연동 현황</span><span id="syncTime" style="font-size:11px;color:#64748b;">로딩 중...</span></div>
    <div class="badges">
      <div class="badge" id="bdKma"><b>기상청</b><span>대기</span></div>
      <div class="badge" id="bdKhoa"><b>인천조석</b><span>대기</span></div>
      <div class="badge" id="bdHrfco"><b>팔당댐</b><span>대기</span></div>
      <div class="badge" id="bdJamsu"><b>잠수교</b><span>대기</span></div>
    </div>
    <div class="err-note" id="errNote"></div>
  </section>

  <section class="card">
    <div class="card-title"><span>2. 강서 · 여의도 · 잠실 CCTV 사진 (3장)</span></div>
    <div class="cctv-grid" id="cctvGrid"></div>
  </section>

  <section class="card">
    <div class="card-title"><span>3. 보고 시각 · 기준 시점 · 예보/결빙/시정 · 방류량 확인</span></div>
    <div class="row2" style="margin-bottom:8px;">
      <div><label class="fld">보고 날짜·시각 표기 (보고서 출력문구)</label><input type="text" id="inReportTime" oninput="renderCanvas()"></div>
      <div><label class="fld">기상특보 현황 (서울 기준 · 특보 시 빨강 강조)</label><input type="text" id="inWarning" value="없음" oninput="syncQuickFields()"></div>
    </div>
    <div class="base-time-box">
      <label class="fld">데이터 기준 시점 선택 (선택 시각 기준으로 보고표기 · 팔당댐 · 잠수교 자동 작성)</label>
      <div class="base-time-top">
        <input type="datetime-local" id="inBaseTime" onchange="onBaseTimeChange()">
        <button type="button" class="quick-pill" onclick="snapToHour()">정시(:00)</button>
        <button type="button" class="quick-pill now" onclick="resetToNow()">현재시각</button>
      </div>
      <div class="shift-btns">
        <button type="button" onclick="shiftBaseHours(-6)">-6시간</button>
        <button type="button" onclick="shiftBaseHours(-3)">-3시간</button>
        <button type="button" onclick="shiftBaseHours(-1)">-1시간</button>
        <button type="button" onclick="shiftBaseHours(1)">+1시간</button>
        <button type="button" onclick="shiftBaseHours(3)">+3시간</button>
        <button type="button" onclick="shiftBaseHours(6)">+6시간</button>
      </div>
      <div class="base-hint" id="baseHint">예) 07:30 작성 시 [정시(:00)] 또는 시간 조절 버튼을 누르면 해당 시각 기준 관측치를 불러옵니다.</div>
    </div>

    <details class="override-box">
      <summary>
        <span>🛠️ 날씨누리 일별 예보 미세 수동 보정 (필요 시 클릭해 열기)</span>
        <button type="button" class="override-reset" onclick="event.preventDefault(); clearManualOverrides();">자동값 초기화</button>
      </summary>
      <div class="row3" style="margin-bottom:8px;">
        <div><label class="fld">오늘 최저 / 최고 (℃)</label><div class="row2"><input type="text" id="stMin0" placeholder="최저" oninput="onShortOverride()"><input type="text" id="stMax0" placeholder="최고" oninput="onShortOverride()"></div></div>
        <div><label class="fld">내일 최저 / 최고 (℃)</label><div class="row2"><input type="text" id="stMin1" placeholder="최저" oninput="onShortOverride()"><input type="text" id="stMax1" placeholder="최고" oninput="onShortOverride()"></div></div>
        <div><label class="fld">모레 최저 / 최고 (℃)</label><div class="row2"><input type="text" id="stMin2" placeholder="최저" oninput="onShortOverride()"><input type="text" id="stMax2" placeholder="최고" oninput="onShortOverride()"></div></div>
      </div>
      <div class="row4" style="margin-bottom:6px;">
        <div><label class="fld">대상 날짜 선택</label><select id="midDaySel" onchange="loadDayOverrideToForm()"></select></div>
        <div><label class="fld">오전 아이콘</label><select id="midAmIcon" onchange="saveDayOverrideFromForm()">${ICON_OPTIONS}</select></div>
        <div><label class="fld">오후 아이콘</label><select id="midPmIcon" onchange="saveDayOverrideFromForm()">${ICON_OPTIONS}</select></div>
        <div><label class="fld">기온 최저 / 최고</label><div class="row2"><input type="text" id="midMin" placeholder="최저" oninput="saveDayOverrideFromForm()"><input type="text" id="midMax" placeholder="최고" oninput="saveDayOverrideFromForm()"></div></div>
      </div>
      <div class="row2">
        <div><label class="fld">오전 강수확률 (예: 0%, 30%, 보통, 조금, -)</label><input type="text" id="midAmPop" placeholder="예: 0% 또는 보통" oninput="saveDayOverrideFromForm()"></div>
        <div><label class="fld">오후 강수확률 (예: 30%, 60%, 보통, 조금, -)</label><input type="text" id="midPmPop" placeholder="예: 30% 또는 보통" oninput="saveDayOverrideFromForm()"></div>
      </div>
      </div>
      <div style="margin-top:8px;font-size:11px;color:#64748b;line-height:1.4;">※ 기상청 공공데이터 API 특성상 날씨누리 화면과 기온(±1℃) 및 아이콘에 미세한 차이가 있을 수 있으며, 필요 시 위 항목에서 즉시 보정할 수 있습니다.</div>
    </details>
   
    <div class="row2" style="margin-top:8px; margin-bottom:8px;">
      <div><label class="fld">팔당댐 방류량 (㎡/s)</label><input type="text" id="inPaldang" placeholder="자동 연동" oninput="renderCanvas()"></div>
      <div><label class="fld">잠수교 통과높이 (m)</label><input type="text" id="inJamsu" placeholder="자동 변환" oninput="renderCanvas()"></div>
    </div>
    <div class="jamsu-helper" id="jamsuHelper">
      <span id="jamsuWlText">잠수교 수위: -</span>
      <button type="button" onclick="calibrateJamsu()">현재 입력값으로 기준고 자동보정</button>
    </div>
    <div class="row3" style="margin-top:8px;">
      <div><label class="fld">강서 결빙 / 시정</label><select id="ice0" onchange="renderCanvas()"><option value="이상없음">이상없음</option><option value="-">-</option><option value="일부결빙">일부결빙</option><option value="전면결빙">전면결빙</option></select><select id="vis0" style="margin-top:4px;" onchange="renderCanvas()"><option value="1km 이상">1km 이상</option><option value="1km 미만">1km 미만</option></select></div>
      <div><label class="fld">여의도 결빙 / 시정</label><select id="ice1" onchange="renderCanvas()"><option value="이상없음">이상없음</option><option value="-">-</option><option value="일부결빙">일부결빙</option><option value="전면결빙">전면결빙</option></select><select id="vis1" style="margin-top:4px;" onchange="renderCanvas()"><option value="1km 이상">1km 이상</option><option value="1km 미만">1km 미만</option></select></div>
      <div><label class="fld">잠실 결빙 / 시정</label><select id="ice2" onchange="renderCanvas()"><option value="이상없음">이상없음</option><option value="-">-</option><option value="일부결빙">일부결빙</option><option value="전면결빙">전면결빙</option></select><select id="vis2" style="margin-top:4px;" onchange="renderCanvas()"><option value="1km 이상">1km 이상</option><option value="1km 미만">1km 미만</option></select></div>
    </div>
    <label class="opt-row"><input type="checkbox" id="chkCreditOnReport" onchange="renderCanvas()"><span>A4 보고서 하단에도 제작자 표기 (미래한강본부 수상안전과 위성일 주무관)</span></label>
  </section>

  <section class="card" style="padding:10px;">
    <div class="card-title" style="padding:0 4px;">
      <span>4. A4 보고서 실시간 미리보기 (고화질 JPG)</span>
      <div class="logo-tools">
        <label class="logo-btn">🖼️ 로고 직접변경<input type="file" accept="image/*" onchange="onPickCustomLogo(this)"></label>
        <button type="button" class="logo-btn" id="btnResetLogo" style="display:none;" onclick="resetCustomLogo()">기본복원</button>
      </div>
    </div>
    <canvas id="reportCanvas" width="1240" height="1754"></canvas>
  </section>

  <div class="credit-footer">제작 · 운영 : <span>미래한강본부 수상안전과 위성일 주무관</span></div>
</main>

<div class="bottom-bar"><button onclick="downloadJpg()">💾 보고서 이미지 저장 (JPG)</button></div>

<script>
var AUTH_ENABLED = __AUTH_ENABLED__, API_BASE = location.pathname, MID_DAYS_UI = 10;
var SITES = ["강서", "여의도", "잠실"], DAYS_KO_UI = ["일", "월", "화", "수", "목", "금", "토"];
var photos = [null, null, null], rotations = [0, 0, 0];
var apiData = null, hrfcoData = null, weatherErrors = {}, hrfcoErrors = {};
var shortOverrides = [null, null, null];
var midOverrides = Array.from({ length: MID_DAYS_UI }, function() { return null; });
var JAMSU_REF_KEY = "hangang_jamsu_ref_v5", CUSTOM_LOGO_KEY = "hangang_custom_logo_v6";
var officialLogoImg = null, logoLoaded = false, fetchSeq = 0, fetchTimer = null;

if (AUTH_ENABLED) document.getElementById("btnLogout").style.display = "inline-block";
async function doLogout() { await fetch(API_BASE + "?route=logout", { method: "POST" }); location.reload(); }

function pad2(n) { return String(n).padStart(2, "0"); }
function dateToLocalInput(d) { return d.getFullYear() + "-" + pad2(d.getMonth() + 1) + "-" + pad2(d.getDate()) + "T" + pad2(d.getHours()) + ":" + pad2(d.getMinutes()); }
function parseLocalInput(v) { if (!v) return new Date(); var p = v.split("T"); if (p.length !== 2) return new Date(); var d = p[0].split("-"), t = p[1].split(":"); return new Date(+d[0], +d[1] - 1, +d[2], +t[0], +t[1], 0); }
function fmtReportDate(d) { return d.getFullYear() + "년 " + (d.getMonth() + 1) + "월 " + d.getDate() + "일 (" + DAYS_KO_UI[d.getDay()] + ")  " + pad2(d.getHours()) + ":" + pad2(d.getMinutes()); }
function getBaseParam() { var v = document.getElementById("inBaseTime").value; if (!v) return ""; var d = parseLocalInput(v); return d.getFullYear() + pad2(d.getMonth() + 1) + pad2(d.getDate()) + pad2(d.getHours()) + pad2(d.getMinutes()); }
function scheduleFetch() { if (fetchTimer) clearTimeout(fetchTimer); fetchTimer = setTimeout(loadOfficialData, 350); }
function initBaseTimeNow() { var n = new Date(); document.getElementById("inBaseTime").value = dateToLocalInput(n); document.getElementById("inReportTime").value = fmtReportDate(n); }
function onBaseTimeChange() { document.getElementById("inReportTime").value = fmtReportDate(parseLocalInput(document.getElementById("inBaseTime").value)); renderCanvas(); scheduleFetch(); }
function shiftBaseHours(dh) { var nx = new Date(parseLocalInput(document.getElementById("inBaseTime").value).getTime() + dh * 3600000); document.getElementById("inBaseTime").value = dateToLocalInput(nx); document.getElementById("inReportTime").value = fmtReportDate(nx); renderCanvas(); scheduleFetch(); }
function snapToHour() { var c = parseLocalInput(document.getElementById("inBaseTime").value); c.setMinutes(0, 0, 0); document.getElementById("inBaseTime").value = dateToLocalInput(c); document.getElementById("inReportTime").value = fmtReportDate(c); renderCanvas(); scheduleFetch(); }
function resetToNow() { initBaseTimeNow(); renderCanvas(); loadOfficialData(); }

function initMidDaySelector() {
  var sel = document.getElementById("midDaySel"), base = parseLocalInput(document.getElementById("inBaseTime").value), html = "";
  for (var i = 0; i < MID_DAYS_UI; i++) {
    var dt = new Date(base.getTime() + i * 86400000);
    var lbl = (i === 0 ? "오늘" : i === 1 ? "내일" : i === 2 ? "모레" : (i + 1) + "일차");
    html += '<option value="' + i + '">' + dt.getDate() + '일 (' + DAYS_KO_UI[dt.getDay()] + ') · ' + lbl + '</option>';
  }
  sel.innerHTML = html;
  loadDayOverrideToForm();
}
function syncShortInputsFromData() {
  var st = (apiData && apiData.shortTerm) || [];
  for (var i = 0; i < 3; i++) {
    var ov = shortOverrides[i];
    document.getElementById("stMin" + i).value = (ov && ov.min !== undefined) ? ov.min : (st[i] ? st[i].min : "");
    document.getElementById("stMax" + i).value = (ov && ov.max !== undefined) ? ov.max : (st[i] ? st[i].max : "");
  }
}
function onShortOverride() {
  for (var i = 0; i < 3; i++) {
    var mn = document.getElementById("stMin" + i).value.trim(), mx = document.getElementById("stMax" + i).value.trim();
    shortOverrides[i] = (mn !== "" || mx !== "") ? { min: mn, max: mx } : null;
  }
  renderCanvas();
}
function loadDayOverrideToForm() {
  var idx = Number(document.getElementById("midDaySel").value || 0);
  var mt = (apiData && apiData.midTerm && apiData.midTerm[idx]) || { amIcon:"sun", pmIcon:"sun", min:"", max:"", amPop:0, pmPop:0 };
  var ov = midOverrides[idx] || {};
  document.getElementById("midAmIcon").value = ov.amIcon || mt.amIcon || "sun";
  document.getElementById("midPmIcon").value = ov.pmIcon || mt.pmIcon || "sun";
  document.getElementById("midMin").value = ov.min !== undefined ? ov.min : (mt.min ?? "");
  document.getElementById("midMax").value = ov.max !== undefined ? ov.max : (mt.max ?? "");
  document.getElementById("midAmPop").value = ov.amPop !== undefined ? ov.amPop : formatPopText(mt.amPop);
  document.getElementById("midPmPop").value = ov.pmPop !== undefined ? ov.pmPop : formatPopText(mt.pmPop);
}
function saveDayOverrideFromForm() {
  var idx = Number(document.getElementById("midDaySel").value || 0);
  midOverrides[idx] = {
    amIcon: document.getElementById("midAmIcon").value, pmIcon: document.getElementById("midPmIcon").value,
    min: document.getElementById("midMin").value.trim(), max: document.getElementById("midMax").value.trim(),
    amPop: document.getElementById("midAmPop").value.trim(), pmPop: document.getElementById("midPmPop").value.trim(),
  };
  renderCanvas();
}
function clearManualOverrides() {
  shortOverrides = [null, null, null];
  midOverrides = Array.from({ length: MID_DAYS_UI }, function() { return null; });
  syncShortInputsFromData(); loadDayOverrideToForm(); renderCanvas();
}
function formatPopText(raw) {
  if (raw === undefined || raw === null || raw === "") return "0%";
  var s = String(raw).trim();
  if (s === "-") return "-";
  return /^\\d+(\\.\\d+)?$/.test(s) ? s + "%" : s;
}
function isHighPop(raw) {
  var s = String(raw || "").trim(), n = parseFloat(s.replace("%", ""));
  return (!isNaN(n) && n >= 60) || s.indexOf("보통") >= 0 || s.indexOf("높음") >= 0 || s.indexOf("비") >= 0;
}

function loadOfficialLogo() {
  var saved = localStorage.getItem(CUSTOM_LOGO_KEY), img = new Image();
  img.onload = function() { officialLogoImg = img; logoLoaded = true; renderCanvas(); };
  img.onerror = function() { logoLoaded = false; renderCanvas(); };
  document.getElementById("btnResetLogo").style.display = saved ? "inline-block" : "none";
  img.src = saved || (API_BASE + "?route=logo&v=v1");
}
function onPickCustomLogo(inp) { var f = inp.files && inp.files[0]; if (!f) return; var r = new FileReader(); r.onload = function(e) { try { localStorage.setItem(CUSTOM_LOGO_KEY, e.target.result); } catch {} loadOfficialLogo(); }; r.readAsDataURL(f); inp.value = ""; }
function resetCustomLogo() { localStorage.removeItem(CUSTOM_LOGO_KEY); logoLoaded = false; officialLogoImg = null; loadOfficialLogo(); }

function initCctvUI() {
  var h = "";
  for (var i = 0; i < 3; i++) h += '<div class="cctv-box"><div class="cctv-head"><span>' + SITES[i] + '</span><span id="pStat' + i + '" style="font-size:11px;color:#64748b;">미등록</span></div><div class="cctv-preview" id="pBox' + i + '">사진을 촬영하세요</div><div class="cctv-btns"><label class="file-btn cam">📷 카메라<input type="file" accept="image/*" capture="environment" onchange="onPickPhoto(' + i + ',this)"></label><label class="file-btn alb">🖼️ 앨범<input type="file" accept="image/*" onchange="onPickPhoto(' + i + ',this)"></label></div><div class="mini-tools"><button type="button" onclick="rotatePhoto(' + i + ')">↻ 90° 회전</button><button type="button" onclick="clearPhoto(' + i + ')">✕ 삭제</button></div></div>';
  document.getElementById("cctvGrid").innerHTML = h;
}
function onPickPhoto(i, inp) { var f = inp.files && inp.files[0]; if (!f) return; var r = new FileReader(); r.onload = function(e) { var img = new Image(); img.onload = function() { photos[i] = img; rotations[i] = 0; document.getElementById("pBox" + i).innerHTML = '<img src="' + e.target.result + '">'; document.getElementById("pStat" + i).textContent = "등록완료"; document.getElementById("pStat" + i).style.color = "#059669"; renderCanvas(); }; img.src = e.target.result; }; r.readAsDataURL(f); inp.value = ""; }
function rotatePhoto(i) { if (!photos[i]) return; rotations[i] = (rotations[i] + 90) % 360; var el = document.querySelector("#pBox" + i + " img"); if (el) el.style.transform = "rotate(" + rotations[i] + "deg)"; renderCanvas(); }
function clearPhoto(i) { photos[i] = null; rotations[i] = 0; document.getElementById("pBox" + i).innerHTML = "사진을 촬영하세요"; document.getElementById("pStat" + i).textContent = "미등록"; document.getElementById("pStat" + i).style.color = "#64748b"; renderCanvas(); }

function setBadge(id, lbl, st, mode) { var el = document.getElementById(id); el.className = "badge " + (mode || (String(st).indexOf("연동") === 0 ? "ok" : "err")); el.innerHTML = "<b>" + lbl + "</b><span>" + st + "</span>"; }
function updateErrNote() {
  var list = [], hasHrfcoErr = false;
  for (var k in weatherErrors) if (weatherErrors[k]) list.push(k + ": " + weatherErrors[k]);
  for (var k2 in hrfcoErrors) if (hrfcoErrors[k2]) { list.push(k2 + ": " + hrfcoErrors[k2]); hasHrfcoErr = true; }
  var eb = document.getElementById("errNote");
  if (!list.length) { eb.style.display = "none"; eb.innerHTML = ""; return; }
  eb.style.display = "flex";
  eb.innerHTML = '<span>일부 지연(수동입력 가능): ' + list.join(" / ") + '</span>' + (hasHrfcoErr ? '<button type="button" onclick="retryHrfcoOnly()">🔄 팔당·잠수교만 다시 받기</button>' : '');
}
function updateBaseHint() {
  if (!apiData || !apiData.generatedAt) return;
  var g = apiData.generatedAt;
  document.getElementById("baseHint").textContent = (g.isFuture ? "미래 기준 시점(" : g.isHistorical ? "선택 기준 시점(" : "현재 기준 시점(") + g.hhmm + ") · 실측 반영: " + ((hrfcoData && hrfcoData.paldangObsTime) ? "팔당댐 " + hrfcoData.paldangObsTime : "팔당댐 확인중") + " / " + ((hrfcoData && hrfcoData.jamsugyoObsTime) ? "잠수교 " + hrfcoData.jamsugyoObsTime : "잠수교 확인중");
}
function applyJamsugyoValue() {
  if (!hrfcoData) return;
  var wl = parseFloat(hrfcoData.jamsugyoWaterLevel), dRef = parseFloat(hrfcoData.jamsugyoDefaultRef) || 11.70, hlp = document.getElementById("jamsuHelper");
  var obs = hrfcoData.jamsugyoObsTime ? " (" + hrfcoData.jamsugyoObsTime + " 관측)" : "";
  if (hrfcoData.jamsugyoSource === "hangang" && hrfcoData.jamsugyo) {
    document.getElementById("inJamsu").value = hrfcoData.jamsugyo; setBadge("bdJamsu", "잠수교", hrfcoData.status.jamsu || "연동완료", "ok"); hlp.style.display = "none"; return;
  }
  if (!isNaN(wl)) {
    hlp.style.display = "flex";
    var sRef = parseFloat(localStorage.getItem(JAMSU_REF_KEY)), ref = !isNaN(sRef) ? sRef : dRef;
    document.getElementById("inJamsu").value = Math.max(0, ref - wl).toFixed(2);
    setBadge("bdJamsu", "잠수교", hrfcoData.status.jamsu || "연동완료", "ok");
    document.getElementById("jamsuWlText").textContent = "잠수교 수위 " + wl.toFixed(2) + "m" + obs + " → 기준고 " + ref.toFixed(2) + "m 자동변환";
  } else if (hrfcoData.jamsugyo) {
    document.getElementById("inJamsu").value = hrfcoData.jamsugyo; setBadge("bdJamsu", "잠수교", "연동완료", "ok"); hlp.style.display = "none";
  } else { setBadge("bdJamsu", "잠수교", hrfcoData.status.jamsu || "호출실패", "err"); hlp.style.display = "none"; }
}
function calibrateJamsu() {
  if (!hrfcoData || !hrfcoData.jamsugyoWaterLevel) return;
  var wl = parseFloat(hrfcoData.jamsugyoWaterLevel), cur = parseFloat(document.getElementById("inJamsu").value);
  if (isNaN(cur)) { alert("위 '잠수교 통과높이 (m)' 칸에 공식 통과높이를 입력한 뒤 눌러주세요."); return; }
  var ref = cur + wl; localStorage.setItem(JAMSU_REF_KEY, ref.toFixed(2)); applyJamsugyoValue(); renderCanvas();
  alert("잠수교 기준고(" + ref.toFixed(2) + "m)로 보정되었습니다.");
}

async function fetchWeatherPart(mySeq, p) {
  setBadge("bdKma", "기상청", "조회중...", "wait"); setBadge("bdKhoa", "인천조석", "조회중...", "wait");
  try {
    var res = await fetch(API_BASE + "?route=weather" + (p ? "&targetTime=" + encodeURIComponent(p) : ""));
    if (res.status === 401) { location.reload(); return; }
    var data = await res.json();
    if (mySeq !== fetchSeq) return;
    apiData = data; weatherErrors = data.errors || {};
    setBadge("bdKma", "기상청", data.status.kma); setBadge("bdKhoa", "인천조석", data.status.khoa);
    var g = data.generatedAt;
    document.getElementById("inReportTime").value = g.year + "년 " + g.month + "월 " + g.day + "일 (" + g.dow + ")  " + g.hhmm;
    document.getElementById("inWarning").value = (data.shortTerm[0] && data.shortTerm[0].warning) || "없음";
    document.getElementById("syncTime").textContent = "기준: " + g.month + "/" + g.day + " " + g.hhmm;
    initMidDaySelector(); syncShortInputsFromData(); updateBaseHint(); updateErrNote(); renderCanvas();
  } catch { if (mySeq === fetchSeq) { setBadge("bdKma", "기상청", "수신실패", "err"); setBadge("bdKhoa", "인천조석", "수신실패", "err"); } }
}
async function fetchHrfcoPart(mySeq, p, fresh) {
  setBadge("bdHrfco", "팔당댐", "조회중...", "wait"); setBadge("bdJamsu", "잠수교", "조회중...", "wait");
  try {
    var res = await fetch(API_BASE + "?route=hrfco" + (p ? "&targetTime=" + encodeURIComponent(p) : "") + (fresh ? "&fresh=1" : ""));
    if (res.status === 401) { location.reload(); return; }
    var data = await res.json();
    if (mySeq !== fetchSeq) return;
    hrfcoData = data; hrfcoErrors = data.errors || {};
    setBadge("bdHrfco", "팔당댐", data.status.hrfco);
    if (data.paldang) document.getElementById("inPaldang").value = data.paldang;
    applyJamsugyoValue(); updateBaseHint(); updateErrNote(); renderCanvas();
  } catch {
    if (mySeq !== fetchSeq) return;
    hrfcoErrors = { 홍수통제소: "네트워크 지연" };
    setBadge("bdHrfco", "팔당댐", "호출실패", "err"); setBadge("bdJamsu", "잠수교", "호출실패", "err"); updateErrNote();
  }
}
async function loadOfficialData() {
  if (fetchTimer) { clearTimeout(fetchTimer); fetchTimer = null; }
  var mySeq = ++fetchSeq, p = getBaseParam(), btn = document.getElementById("btnRefresh");
  btn.disabled = true; btn.textContent = "⏳ 조회 중...";
  document.getElementById("syncTime").textContent = "기준 시점 데이터 조회 중...";
  weatherErrors = {}; hrfcoErrors = {}; updateErrNote();
  await Promise.allSettled([fetchWeatherPart(mySeq, p), fetchHrfcoPart(mySeq, p, false)]);
  if (mySeq === fetchSeq) { btn.disabled = false; btn.textContent = "🔄 불러오기"; }
}
async function retryHrfcoOnly() { hrfcoErrors = {}; updateErrNote(); await fetchHrfcoPart(fetchSeq, getBaseParam(), true); }
function syncQuickFields() { if (apiData && apiData.shortTerm && apiData.shortTerm[0]) apiData.shortTerm[0].warning = document.getElementById("inWarning").value || "없음"; renderCanvas(); }

/* --- A4 고화질 보고서 Canvas 렌더링 (1240 x 1754) --- */
function drawCell(ctx, x, y, w, h, bg, stroke, lw) { if (bg) { ctx.fillStyle = bg; ctx.fillRect(x, y, w, h); } if (stroke !== "none") { ctx.strokeStyle = stroke || "#222"; ctx.lineWidth = lw || 1.5; ctx.strokeRect(x, y, w, h); } }
function drawTextCenter(ctx, txt, x, y, w, h, font, color) { ctx.font = font; ctx.fillStyle = color || "#111"; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText(String(txt), x + w / 2, y + h / 2); }
function drawMinMaxTemp(ctx, minV, maxV, x, y, w, h) {
  var s1 = (minV !== "" && minV != null) ? minV + "℃" : "-", s2 = " / ", s3 = (maxV !== "" && maxV != null) ? maxV + "℃" : "-";
  ctx.font = "bold 26px 'Malgun Gothic', sans-serif"; ctx.textBaseline = "middle"; ctx.textAlign = "left";
  var w1 = ctx.measureText(s1).width, w2 = ctx.measureText(s2).width, w3 = ctx.measureText(s3).width, sx = x + (w - w1 - w2 - w3) / 2, cy = y + h / 2;
  ctx.fillStyle = "#1d6fb8"; ctx.fillText(s1, sx, cy); ctx.fillStyle = "#475569"; ctx.fillText(s2, sx + w1, cy); ctx.fillStyle = "#dc2626"; ctx.fillText(s3, sx + w1 + w2, cy);
}
function drawHangangLogo(ctx, x, y, w, h) {
  if (logoLoaded && officialLogoImg) {
    var sc = Math.min((w - 12) / officialLogoImg.width, (h - 8) / officialLogoImg.height);
    var dw = officialLogoImg.width * sc, dh = officialLogoImg.height * sc;
    ctx.drawImage(officialLogoImg, x + (w - dw) / 2, y + (h - dh) / 2, dw, dh); return;
  }
  ctx.save();
  var bx = x + 14, by = y + 14, bw = w - 28, g = ctx.createLinearGradient(bx, by, bx + bw, by);
  g.addColorStop(0, "#008cc8"); g.addColorStop(0.35, "#1992ae"); g.addColorStop(0.68, "#4c8647"); g.addColorStop(1, "#4b6519");
  ctx.fillStyle = g;
  [[0,3.2,2.2,4.8],[6.2,11.2,7.6,12.2],[14,22,15,23.2],[25.2,35.8,25.8,36.8],[39,45.2,39.6,46],[50.2,60.5,50.8,61.2]].forEach(function(b) {
    ctx.beginPath(); ctx.moveTo(bx, by + b[0]); ctx.bezierCurveTo(bx + bw * 0.35, by + b[0] - 1, bx + bw * 0.65, by + b[2] + 1, bx + bw, by + b[2]);
    ctx.lineTo(bx + bw, by + b[3]); ctx.bezierCurveTo(bx + bw * 0.65, by + b[3] + 1, bx + bw * 0.35, by + b[1] - 1, bx, by + b[1]); ctx.closePath(); ctx.fill();
  });
  var ty = by + 90; ctx.textBaseline = "alphabetic"; ctx.textAlign = "left";
  ctx.font = "bold 11.5px Arial,sans-serif"; ctx.fillStyle = "#3f3f46"; ctx.fillText("HANGANG", bx, ty);
  var wh = ctx.measureText("HANGANG").width;
  ctx.font = "11.5px Arial,sans-serif"; ctx.fillStyle = "#71717a"; ctx.fillText("PARK", bx + wh + 1, ty);
  ctx.textAlign = "right"; ctx.font = "700 25px Batang,'Nanum Myeongjo',serif"; ctx.fillStyle = "#18181b"; ctx.fillText("한강공원", bx + bw, ty + 1);
  ctx.restore();
}

function drawSunCore(ctx, cx, cy, r) {
  ctx.fillStyle = "rgba(253,224,71,0.38)"; ctx.beginPath(); ctx.arc(cx, cy, r * 1.24, 0, Math.PI * 2); ctx.fill();
  ctx.fillStyle = "#f59e0b";
  for (var i = 0; i < 8; i++) { var a = (i * Math.PI) / 4; ctx.beginPath(); ctx.arc(cx + Math.cos(a) * r * 1.32, cy + Math.sin(a) * r * 1.32, Math.max(1.5, r * 0.16), 0, Math.PI * 2); ctx.fill(); }
  var sg = ctx.createRadialGradient(cx - r * 0.28, cy - r * 0.3, r * 0.1, cx, cy, r);
  sg.addColorStop(0, "#fde047"); sg.addColorStop(0.55, "#f59e0b"); sg.addColorStop(1, "#ea580c");
  ctx.fillStyle = sg; ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.fill();
}
function drawCloudShape(ctx, cx, cy, s, cTop, cBot) {
  var cg = ctx.createLinearGradient(cx, cy - s * 0.7, cx, cy + s * 0.55); cg.addColorStop(0, cTop); cg.addColorStop(1, cBot);
  ctx.fillStyle = cg; ctx.beginPath();
  ctx.arc(cx - s * 0.52, cy + s * 0.12, s * 0.40, 0, Math.PI * 2);
  ctx.arc(cx - s * 0.04, cy - s * 0.14, s * 0.52, 0, Math.PI * 2);
  ctx.arc(cx + s * 0.48, cy + s * 0.14, s * 0.36, 0, Math.PI * 2);
  ctx.fillRect(cx - s * 0.52, cy + s * 0.12, s * 1.0, s * 0.40); ctx.fill();
}
function drawUmbrella(ctx, cx, cy, s) {
  ctx.strokeStyle = "#64748b"; ctx.lineWidth = 2.2; ctx.lineCap = "round";
  ctx.beginPath(); ctx.moveTo(cx, cy - s * 0.82); ctx.lineTo(cx, cy + s * 0.62); ctx.stroke();
  ctx.strokeStyle = "#65a30d"; ctx.lineWidth = 2.8;
  ctx.beginPath(); ctx.arc(cx + s * 0.16, cy + s * 0.62, s * 0.16, Math.PI, 0, true); ctx.stroke();
  var ug = ctx.createLinearGradient(cx, cy - s * 0.72, cx, cy + s * 0.12); ug.addColorStop(0, "#84cc16"); ug.addColorStop(1, "#4d7c0f");
  ctx.fillStyle = ug; ctx.beginPath(); ctx.arc(cx, cy + s * 0.05, s * 0.76, Math.PI, 0, false);
  ctx.quadraticCurveTo(cx + s * 0.50, cy - s * 0.12, cx + s * 0.25, cy + s * 0.05);
  ctx.quadraticCurveTo(cx, cy - s * 0.12, cx - s * 0.25, cy + s * 0.05);
  ctx.quadraticCurveTo(cx - s * 0.50, cy - s * 0.12, cx - s * 0.76, cy + s * 0.05); ctx.closePath(); ctx.fill();
}
function drawClosedUmbrella(ctx, cx, cy, s) {
  ctx.strokeStyle = "#64748b"; ctx.lineWidth = 2.1; ctx.lineCap = "round";
  ctx.beginPath(); ctx.moveTo(cx, cy - s * 0.88); ctx.lineTo(cx, cy + s * 0.62); ctx.stroke();
  ctx.strokeStyle = "#65a30d"; ctx.lineWidth = 2.8;
  ctx.beginPath(); ctx.arc(cx + s * 0.16, cy + s * 0.62, s * 0.16, Math.PI, 0, true); ctx.stroke();
  var ug = ctx.createLinearGradient(cx - s * 0.35, cy - s * 0.72, cx + s * 0.35, cy + s * 0.42); ug.addColorStop(0, "#84cc16"); ug.addColorStop(1, "#4d7c0f");
  ctx.fillStyle = ug; ctx.beginPath(); ctx.moveTo(cx, cy - s * 0.72); ctx.lineTo(cx + s * 0.38, cy + s * 0.36);
  ctx.quadraticCurveTo(cx + s * 0.18, cy + s * 0.22, cx, cy + s * 0.38); ctx.quadraticCurveTo(cx - s * 0.18, cy + s * 0.22, cx - s * 0.38, cy + s * 0.36); ctx.closePath(); ctx.fill();
}
function drawSnowman(ctx, cx, cy, s) {
  ctx.fillStyle = "#e2e8f0"; ctx.beginPath(); ctx.arc(cx, cy + s * 0.35, s * 0.48, 0, Math.PI * 2); ctx.fill();
  ctx.fillStyle = "#f8fafc"; ctx.beginPath(); ctx.arc(cx, cy - s * 0.22, s * 0.34, 0, Math.PI * 2); ctx.fill();
  ctx.fillStyle = "#f97316"; ctx.fillRect(cx - s * 0.32, cy + s * 0.02, s * 0.64, s * 0.16);
  ctx.fillStyle = "#334155"; ctx.beginPath(); ctx.arc(cx - s * 0.11, cy - s * 0.26, 1.3, 0, Math.PI * 2); ctx.arc(cx + s * 0.11, cy - s * 0.26, 1.3, 0, Math.PI * 2); ctx.fill();
}
function drawSnowflake(ctx, cx, cy, r) {
  ctx.strokeStyle = "#38bdf8"; ctx.lineWidth = 2; ctx.lineCap = "round";
  for (var i = 0; i < 3; i++) { var a = (i * Math.PI) / 3; ctx.beginPath(); ctx.moveTo(cx - Math.cos(a) * r, cy - Math.sin(a) * r); ctx.lineTo(cx + Math.cos(a) * r, cy + Math.sin(a) * r); ctx.stroke(); }
}
function drawDrop(ctx, cx, cy, r, color) {
  ctx.fillStyle = color || "#38bdf8"; ctx.beginPath();
  ctx.moveTo(cx, cy - r * 1.2); ctx.quadraticCurveTo(cx + r, cy, cx, cy + r); ctx.quadraticCurveTo(cx - r, cy, cx, cy - r * 1.2); ctx.closePath(); ctx.fill();
}
function drawWeatherIcon(ctx, type, cx, cy, size) {
  if (type === "none") { ctx.save(); ctx.font = "bold 16px 'Malgun Gothic', sans-serif"; ctx.fillStyle = "#64748b"; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText("-", cx, cy); ctx.restore(); return; }
  ctx.save(); var s = size * 0.52;
  if (type === "sun") drawSunCore(ctx, cx, cy, s * 0.68);
  else if (type === "partly") { drawSunCore(ctx, cx - s * 0.28, cy - s * 0.26, s * 0.48); drawCloudShape(ctx, cx + s * 0.16, cy + s * 0.24, s * 0.78, "#f1f5f9", "#cbd5e1"); ctx.strokeStyle = "rgba(100,116,139,0.35)"; ctx.lineWidth = 0.8; ctx.stroke(); }
  else if (type === "rain") drawUmbrella(ctx, cx, cy + 1, s * 0.96);
  else if (type === "rain_sun") { drawSunCore(ctx, cx + s * 0.36, cy - s * 0.28, s * 0.46); drawClosedUmbrella(ctx, cx - s * 0.18, cy + 1, s * 0.96); }
  else if (type === "shower") { ctx.fillStyle = "#22c55e"; ctx.beginPath(); ctx.arc(cx, cy - s * 0.55, s * 0.26, 0, Math.PI * 2); ctx.fill(); ctx.beginPath(); ctx.moveTo(cx - s * 0.42, cy - s * 0.12); ctx.lineTo(cx + s * 0.42, cy - s * 0.12); ctx.lineTo(cx, cy + s * 0.58); ctx.closePath(); ctx.fill(); }
  else if (type === "snow") drawSnowman(ctx, cx, cy + 1, s * 0.92);
  else if (type === "snow_sun") { drawSunCore(ctx, cx + s * 0.36, cy - s * 0.32, s * 0.42); drawSnowman(ctx, cx - s * 0.16, cy + 2, s * 0.86); }
  else if (type === "rain_snow") { drawUmbrella(ctx, cx - s * 0.28, cy + 1, s * 0.78); drawSnowman(ctx, cx + s * 0.34, cy + 2, s * 0.74); }
  else if (type === "rain_snow_sun") { drawSunCore(ctx, cx + s * 0.12, cy - s * 0.36, s * 0.38); drawClosedUmbrella(ctx, cx - s * 0.34, cy + 2, s * 0.82); drawSnowman(ctx, cx + s * 0.32, cy + 3, s * 0.70); }
  else if (type === "drizzle") { drawCloudShape(ctx, cx, cy - s * 0.18, s * 0.74, "#cbd5e1", "#94a3b8"); drawDrop(ctx, cx, cy + s * 0.56, 3.6, "#38bdf8"); }
  else if (type === "flurry") { drawCloudShape(ctx, cx, cy - s * 0.18, s * 0.74, "#cbd5e1", "#94a3b8"); drawSnowflake(ctx, cx, cy + s * 0.58, 4.2); }
  else { drawCloudShape(ctx, cx - s * 0.22, cy - s * 0.14, s * 0.68, "#9ca3af", "#6b7280"); drawCloudShape(ctx, cx + s * 0.18, cy + s * 0.16, s * 0.72, "#cbd5e1", "#9ca3af"); }
  ctx.restore();
}

function drawMoonPhase(ctx, cx, cy, r, lunarDay) {
  var d = ((Number(lunarDay || 15) - 1) % 30 + 30) % 30, phase = d / 29.53;
  ctx.save(); ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.clip();
  ctx.fillStyle = "#374151"; ctx.fillRect(cx - r, cy - r, r * 2, r * 2);
  var waxing = phase <= 0.5, illum = waxing ? phase * 2 : (1 - phase) * 2;
  if (illum > 0.04) {
    ctx.fillStyle = "#fde68a"; ctx.beginPath(); ctx.arc(cx, cy, r, waxing ? -Math.PI / 2 : Math.PI / 2, waxing ? Math.PI / 2 : -Math.PI / 2, false); ctx.closePath(); ctx.fill();
    ctx.fillStyle = illum >= 0.5 ? "#fde68a" : "#374151"; ctx.beginPath(); ctx.ellipse(cx, cy, Math.abs(2 * illum - 1) * r, r, 0, 0, Math.PI * 2); ctx.fill();
  }
  ctx.restore(); ctx.save(); ctx.strokeStyle = "rgba(100,116,139,0.55)"; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.stroke(); ctx.restore();
}
function drawKhoaTideIcon(ctx, type, cx, cy) {
  ctx.save();
  if (type === "L") {
    var r = 13.5; ctx.fillStyle = "#5bb4e5"; ctx.beginPath(); ctx.arc(cx, cy - 2.5, r, Math.PI * 0.78, Math.PI * 0.22, false); ctx.lineTo(cx, cy + r + 3.5); ctx.closePath(); ctx.fill();
    ctx.font = "bold 12px 'Malgun Gothic', sans-serif"; ctx.fillStyle = "#fff"; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText("저", cx, cy - 3.5);
    ctx.strokeStyle = "rgba(255,255,255,0.85)"; ctx.lineWidth = 1.4; ctx.beginPath(); ctx.moveTo(cx - 5, cy + 5.5); ctx.lineTo(cx + 5, cy + 5.5); ctx.stroke();
  } else if (type === "H") {
    var r = 13.5; ctx.fillStyle = "#f27d84"; ctx.beginPath(); ctx.arc(cx, cy + 2.5, r, -Math.PI * 0.22, Math.PI * 1.22, false); ctx.lineTo(cx, cy - r - 3.5); ctx.closePath(); ctx.fill();
    ctx.fillStyle = "#fff"; ctx.beginPath(); ctx.arc(cx, cy + 2.5, r - 2.2, 0.05, Math.PI - 0.05, false); ctx.closePath(); ctx.fill();
    ctx.font = "bold 12px 'Malgun Gothic', sans-serif"; ctx.fillStyle = "#e11d48"; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText("고", cx, cy + 6.8);
    ctx.strokeStyle = "rgba(255,255,255,0.9)"; ctx.lineWidth = 1.4; ctx.beginPath(); ctx.moveTo(cx - 5, cy - 2.5); ctx.lineTo(cx + 5, cy - 2.5); ctx.stroke();
  } else { ctx.fillStyle = "#94a3b8"; ctx.fillRect(cx - 10, cy - 1.5, 20, 3); }
  ctx.restore();
}
function drawCoverImage(ctx, img, rot, x, y, w, h) {
  ctx.save(); ctx.beginPath(); ctx.rect(x, y, w, h); ctx.clip();
  ctx.translate(x + w / 2, y + h / 2); ctx.rotate((rot * Math.PI) / 180);
  var sw = rot === 90 || rot === 270, sc = Math.max((sw ? h : w) / img.width, (sw ? w : h) / img.height);
  ctx.drawImage(img, -img.width * sc / 2, -img.height * sc / 2, img.width * sc, img.height * sc); ctx.restore();
}

function renderCanvas() {
  var c = document.getElementById("reportCanvas"), ctx = c.getContext("2d"), W = 1240, H = 1754, mx = 56, cw = W - mx * 2;
  ctx.fillStyle = "#ffffff"; ctx.fillRect(0, 0, W, H);

  var y = 68, boxH = 130, logoW = 228;
  drawCell(ctx, mx, y, cw, boxH, "#ffffff", "#111", 2);
  ctx.strokeStyle = "#111"; ctx.lineWidth = 2; ctx.beginPath(); ctx.moveTo(mx + logoW, y); ctx.lineTo(mx + logoW, y + boxH); ctx.stroke();
  drawHangangLogo(ctx, mx, y, logoW, boxH);
  ctx.save(); ctx.shadowColor = "rgba(0,0,0,0.28)"; ctx.shadowOffsetX = 3; ctx.shadowOffsetY = 3; ctx.shadowBlur = 4;
  drawTextCenter(ctx, "기  상  상  황  보  고", mx + logoW, y + 10, cw - logoW, 66, "900 50px 'Malgun Gothic', sans-serif", "#111");
  ctx.restore();
  drawTextCenter(ctx, "<  " + (document.getElementById("inReportTime").value || "") + "  >", mx + logoW, y + 76, cw - logoW, 44, "bold 28px 'Malgun Gothic', sans-serif", "#111");

  y += boxH + 42;
  ctx.font = "bold 30px 'Malgun Gothic', sans-serif"; ctx.fillStyle = "#111"; ctx.textAlign = "left"; ctx.textBaseline = "alphabetic";
  ctx.fillText("□ 오늘과 내일 날씨", mx, y); y += 16;

  var rawSt = (apiData && apiData.shortTerm) || [{ label:"오늘", min:"", max:"", wind:"-", warning:"없음" }, { label:"내일", min:"", max:"", wind:"-", warning:"없음" }, { label:"모레", min:"", max:"", wind:"-", warning:"없음" }];
  var st = rawSt.map(function(item, idx) {
    var ov = shortOverrides[idx];
    return { label: item.label, min: (ov && ov.min !== undefined && ov.min !== "") ? ov.min : item.min, max: (ov && ov.max !== undefined && ov.max !== "") ? ov.max : item.max, wind: item.wind, warning: item.warning };
  });

  var c0 = 266, cDay = (cw - c0) / 3;
  drawCell(ctx, mx, y, c0, 80, "#767676", "#222", 1.5); drawTextCenter(ctx, "구    분", mx, y, c0, 80, "bold 25px 'Malgun Gothic', sans-serif", "#fff");
  drawCell(ctx, mx + c0, y, cw - c0, 36, "#767676", "#222", 1.5); drawTextCenter(ctx, "단 기 예 보", mx + c0, y, cw - c0, 36, "bold 23px 'Malgun Gothic', sans-serif", "#fff");
  for (var i = 0; i < 3; i++) { drawCell(ctx, mx + c0 + cDay * i, y + 36, cDay, 44, "#7f7f7f", "#222", 1.5); drawTextCenter(ctx, st[i].label, mx + c0 + cDay * i, y + 36, cDay, 44, "bold 23px 'Malgun Gothic', sans-serif", "#fff"); }
  y += 80;

  drawCell(ctx, mx, y, c0, 50, "#fff", "#222", 1.5); drawTextCenter(ctx, "기  온(최저/최고)", mx, y, c0, 50, "bold 23px 'Malgun Gothic', sans-serif", "#111");
  for (var i = 0; i < 3; i++) { drawCell(ctx, mx + c0 + cDay * i, y, cDay, 50, "#fff", "#222", 1.5); drawMinMaxTemp(ctx, st[i].min, st[i].max, mx + c0 + cDay * i, y, cDay, 50); }
  y += 50;

  drawCell(ctx, mx, y, c0, 50, "#fff", "#222", 1.5); drawTextCenter(ctx, "풍향/풍속", mx, y, c0, 50, "bold 23px 'Malgun Gothic', sans-serif", "#111");
  for (var i = 0; i < 3; i++) { drawCell(ctx, mx + c0 + cDay * i, y, cDay, 50, "#fff", "#222", 1.5); drawTextCenter(ctx, st[i].wind || "-", mx + c0 + cDay * i, y, cDay, 50, "bold 24px 'Malgun Gothic', sans-serif", "#2b4cc4"); }
  y += 50;

  drawCell(ctx, mx, y, c0, 50, "#fff", "#222", 1.5); drawTextCenter(ctx, "기상특보 현황", mx, y, c0, 50, "bold 23px 'Malgun Gothic', sans-serif", "#111");
  for (var i = 0; i < 3; i++) {
    var wVal = (i === 0 ? (document.getElementById("inWarning").value || "없음") : (st[i].warning || "없음")).trim();
    var isAl = wVal && wVal !== "없음" && wVal !== "-";
    var ws = (isAl && wVal.length > 12) ? 16 : (isAl && wVal.length > 8) ? 19 : (isAl && wVal.length > 5) ? 22 : 24;
    drawCell(ctx, mx + c0 + cDay * i, y, cDay, 50, "#fff", "#222", 1.5);
    drawTextCenter(ctx, wVal || "없음", mx + c0 + cDay * i, y, cDay, 50, "bold " + ws + "px 'Malgun Gothic', sans-serif", isAl ? "#dc2626" : "#2b4cc4");
  }
  y += 64;

  var midH = 216, mLblCol = 104, lblW = 58, midX = mx + mLblCol, midW = cw - mLblCol, colW = (midW - lblW) / MID_DAYS_UI, mRows = [48, 30, 54, 44, 40];
  ctx.fillStyle = "#ffffff"; ctx.fillRect(mx, y, cw, midH);
  drawTextCenter(ctx, "중기", mx, y + 66, mLblCol, 38, "bold 25px 'Malgun Gothic', sans-serif", "#111");
  drawTextCenter(ctx, "예보", mx, y + 108, mLblCol, 38, "bold 25px 'Malgun Gothic', sans-serif", "#111");

  var mLabels = ["날짜", "시각", "날씨", "기온", "강수확률"], ry = y;
  for (var mr = 0; mr < 5; mr++) { ctx.fillStyle = "#f8fafc"; ctx.fillRect(midX + 1, ry + 1, lblW - 1, mRows[mr] - 1); drawTextCenter(ctx, mLabels[mr], midX, ry, lblW, mRows[mr], "bold 13px 'Malgun Gothic', sans-serif", "#475569"); ry += mRows[mr]; }
  ctx.strokeStyle = "#e2e8f0"; ctx.lineWidth = 1; ctx.beginPath();
  ctx.moveTo(midX + lblW, y + mRows[0] + mRows[1]); ctx.lineTo(mx + cw - 2, y + mRows[0] + mRows[1]);
  ctx.moveTo(midX + lblW, y + mRows[0] + mRows[1] + mRows[2] + mRows[3]); ctx.lineTo(mx + cw - 2, y + mRows[0] + mRows[1] + mRows[2] + mRows[3]); ctx.stroke();

  var mt = (apiData && apiData.midTerm) || [];
  for (var d = 0; d < MID_DAYS_UI; d++) {
    var baseIt = mt[d] || { dateTitle:"-", subLabel:"", dow:"", amIcon:"sun", pmIcon:"sun", min:"", max:"", amPop:0, pmPop:0 }, ov = midOverrides[d] || {};
    var it = {
      dateTitle: baseIt.dateTitle, subLabel: baseIt.subLabel, dow: baseIt.dow,
      amIcon: ov.amIcon || baseIt.amIcon, pmIcon: ov.pmIcon || baseIt.pmIcon,
      min: (ov.min !== undefined && ov.min !== "") ? ov.min : baseIt.min, max: (ov.max !== undefined && ov.max !== "") ? ov.max : baseIt.max,
      amPop: (ov.amPop !== undefined && ov.amPop !== "") ? ov.amPop : baseIt.amPop, pmPop: (ov.pmPop !== undefined && ov.pmPop !== "") ? ov.pmPop : baseIt.pmPop,
    };
   var cx = midX + lblW + d * colW;
    var dayCol = d === 0 ? "#2563eb" : (it.dow === "일" ? "#dc2626" : it.dow === "토" ? "#2563eb" : "#111827");
    var subCol = d === 0 ? "#2563eb" : (it.dow === "일" ? "#dc2626" : it.dow === "토" ? "#2563eb" : "#64748b");
    if (d === 0) { ctx.fillStyle = "#e5e9f2"; ctx.fillRect(cx + 2, y + 4, colW - 4, mRows[0] - 6); ctx.strokeStyle = "#cbd5e1"; ctx.lineWidth = 1; ctx.strokeRect(cx + 2, y + 4, colW - 4, mRows[0] - 6); }
    else { ctx.fillStyle = "#f8fafc"; ctx.fillRect(cx + 1, y + 1, colW - 2, mRows[0] - 2); }
    drawTextCenter(ctx, it.dateTitle, cx, y + 6, colW, 20, "bold 13px 'Malgun Gothic', sans-serif", dayCol);
    drawTextCenter(ctx, it.subLabel, cx, y + 26, colW, 17, "bold 11.5px 'Malgun Gothic', sans-serif", subCol);

    var y1 = y + mRows[0], y2 = y1 + mRows[1], y3 = y2 + mRows[2], y4 = y3 + mRows[3];
    drawTextCenter(ctx, "오전", cx, y1, colW / 2, mRows[1], "11.5px 'Malgun Gothic', sans-serif", "#475569");
    drawTextCenter(ctx, "오후", cx + colW / 2, y1, colW / 2, mRows[1], "11.5px 'Malgun Gothic', sans-serif", "#475569");
    drawWeatherIcon(ctx, it.amIcon, cx + colW * 0.25, y2 + mRows[2] * 0.5, 27);
    drawWeatherIcon(ctx, it.pmIcon, cx + colW * 0.75, y2 + mRows[2] * 0.5, 27);

    var showMin = it.min !== "" ? it.min : ((mt[d - 1] && mt[d - 1].min !== "" ? mt[d - 1].min : "") || (mt[d + 1] && mt[d + 1].min !== "" ? mt[d + 1].min : ""));
    var showMax = it.max !== "" ? it.max : ((mt[d - 1] && mt[d - 1].max !== "" ? mt[d - 1].max : "") || (mt[d + 1] && mt[d + 1].max !== "" ? mt[d + 1].max : ""));
    drawTextCenter(ctx, (showMin !== "" && showMin != null) ? (String(showMin).indexOf("℃") >= 0 ? showMin : showMin + "℃") : "-", cx, y3, colW / 2, mRows[3], "bold 13px 'Malgun Gothic', sans-serif", "#0284c7");
    drawTextCenter(ctx, (showMax !== "" && showMax != null) ? (String(showMax).indexOf("℃") >= 0 ? showMax : showMax + "℃") : "-", cx + colW / 2, y3, colW / 2, mRows[3], "bold 13px 'Malgun Gothic', sans-serif", "#dc2626");

    var amPopTxt = formatPopText(it.amPop), pmPopTxt = formatPopText(it.pmPop);
    drawTextCenter(ctx, amPopTxt, cx, y4, colW / 2, mRows[4], amPopTxt.length >= 4 ? "9.5px 'Malgun Gothic', sans-serif" : "11px 'Malgun Gothic', sans-serif", "#111827");
    drawTextCenter(ctx, pmPopTxt, cx + colW / 2, y4, colW / 2, mRows[4], pmPopTxt.length >= 4 ? "9.5px 'Malgun Gothic', sans-serif" : "11px 'Malgun Gothic', sans-serif", "#111827");
    if (d > 0) { ctx.save(); ctx.setLineDash([3, 3]); ctx.strokeStyle = "#cbd5e1"; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(cx, y + 6); ctx.lineTo(cx, y + midH - 6); ctx.stroke(); ctx.restore(); }
  }
  ctx.strokeStyle = "#222"; ctx.lineWidth = 1.5; ctx.strokeRect(mx, y, cw, midH); ctx.beginPath(); ctx.moveTo(midX, y); ctx.lineTo(midX, y + midH); ctx.stroke();

  y += midH + 42;
  ctx.font = "bold 30px 'Malgun Gothic', sans-serif"; ctx.fillStyle = "#111"; ctx.textAlign = "left"; ctx.textBaseline = "alphabetic";
  ctx.fillText("□ 결빙 및 시정 현황", mx, y); y += 16;

  var pLblW = 246, pColW = (cw - pLblW) / 3, picH = 260;
  drawCell(ctx, mx, y, pLblW, 46, "#767676", "#222", 1.5);
  for (var i = 0; i < 3; i++) { drawCell(ctx, mx + pLblW + pColW * i, y, pColW, 46, "#767676", "#222", 1.5); drawTextCenter(ctx, SITES[i], mx + pLblW + pColW * i, y, pColW, 46, "bold 24px 'Malgun Gothic', sans-serif", "#fff"); }
  y += 46;
  drawCell(ctx, mx, y, pLblW, picH, "#fff", "#222", 1.5); drawTextCenter(ctx, "사진", mx, y, pLblW, picH, "bold 24px 'Malgun Gothic', sans-serif", "#111");
  for (var i = 0; i < 3; i++) {
    var px = mx + pLblW + pColW * i;
    drawCell(ctx, px, y, pColW, picH, "#f1f5f9", "#222", 1.5);
    if (photos[i]) drawCoverImage(ctx, photos[i], rotations[i], px + 4, y + 4, pColW - 8, picH - 8);
    else drawTextCenter(ctx, SITES[i] + " CCTV 미등록", px, y, pColW, picH, "20px 'Malgun Gothic', sans-serif", "#94a3b8");
  }
  y += picH;
  drawCell(ctx, mx, y, pLblW, 48, "#fff", "#222", 1.5); drawTextCenter(ctx, "결빙현황", mx, y, pLblW, 48, "bold 23px 'Malgun Gothic', sans-serif", "#111");
  for (var i = 0; i < 3; i++) { drawCell(ctx, mx + pLblW + pColW * i, y, pColW, 48, "#fff", "#222", 1.5); drawTextCenter(ctx, document.getElementById("ice" + i).value, mx + pLblW + pColW * i, y, pColW, 48, "bold 24px 'Malgun Gothic', sans-serif", "#2b4cc4"); }
  y += 48;
  drawCell(ctx, mx, y, pLblW, 62, "#fff", "#222", 1.5); drawTextCenter(ctx, "시정현황", mx, y + 7, pLblW, 26, "bold 22px 'Malgun Gothic', sans-serif", "#111"); drawTextCenter(ctx, "(1km 이상/ 미만)", mx, y + 33, pLblW, 24, "bold 19px 'Malgun Gothic', sans-serif", "#111");
  for (var i = 0; i < 3; i++) { drawCell(ctx, mx + pLblW + pColW * i, y, pColW, 62, "#fff", "#222", 1.5); drawTextCenter(ctx, document.getElementById("vis" + i).value, mx + pLblW + pColW * i, y, pColW, 62, "bold 24px 'Malgun Gothic', sans-serif", "#1d4ed8"); }
  y += 104;

  ctx.font = "bold 30px 'Malgun Gothic', sans-serif"; ctx.fillStyle = "#111"; ctx.textAlign = "left"; ctx.textBaseline = "alphabetic";
  ctx.fillText("□ 팔당댐 방류량 및 잠수교 통과높이", mx, y); y += 16;

  var wDam = 104, wFlow = 136, wJamsu = 160, wTide = cw - wDam - wFlow - wJamsu, botH = 378;
  drawCell(ctx, mx, y, wDam, 60, "#767676", "#222", 1.5); drawTextCenter(ctx, "댐 명", mx, y, wDam, 60, "bold 22px 'Malgun Gothic', sans-serif", "#fff");
  drawCell(ctx, mx + wDam, y, wFlow, 60, "#767676", "#222", 1.5); drawTextCenter(ctx, "방류량(㎥/s)", mx + wDam, y, wFlow, 60, "bold 19px 'Malgun Gothic', sans-serif", "#fff");
  drawCell(ctx, mx + wDam + wFlow, y, wJamsu, 60, "#767676", "#222", 1.5); drawTextCenter(ctx, "잠수교", mx + wDam + wFlow, y + 6, wJamsu, 26, "bold 21px 'Malgun Gothic', sans-serif", "#fff"); drawTextCenter(ctx, "통과높이(m)", mx + wDam + wFlow, y + 30, wJamsu, 26, "bold 21px 'Malgun Gothic', sans-serif", "#fff");
  drawCell(ctx, mx + wDam + wFlow + wJamsu, y, wTide, 60, "#767676", "#222", 1.5); drawTextCenter(ctx, "주간 조석예보(인천항)", mx + wDam + wFlow + wJamsu, y, wTide, 60, "bold 23px 'Malgun Gothic', sans-serif", "#fff");
  y += 60;

  drawCell(ctx, mx, y, wDam, botH, "#fff", "#222", 1.5); drawTextCenter(ctx, "팔당댐", mx, y, wDam, botH, "bold 24px 'Malgun Gothic', sans-serif", "#111");
  drawCell(ctx, mx + wDam, y, wFlow, botH, "#f4dfb4", "#222", 1.5); drawTextCenter(ctx, document.getElementById("inPaldang").value || "-", mx + wDam, y, wFlow, botH, "bold 33px 'Malgun Gothic', sans-serif", "#1e3a8a");
  drawCell(ctx, mx + wDam + wFlow, y, wJamsu, botH, "#f4dfb4", "#222", 1.5); drawTextCenter(ctx, document.getElementById("inJamsu").value || "-", mx + wDam + wFlow, y, wJamsu, botH, "bold 33px 'Malgun Gothic', sans-serif", "#1e3a8a");

  var tx0 = mx + wDam + wFlow + wJamsu, tides = (apiData && apiData.tides) || [], tw = wTide / 7;
  ctx.fillStyle = "#ffffff"; ctx.fillRect(tx0, y, wTide, botH);
  for (var t = 0; t < 7; t++) {
    var td = tides[t] || { date:"-", lunar:"-", lunarDay:15, multae:"-", sunrise:"--:--", sunset:"--:--", events:[] }, cx = tx0 + t * tw, isToday = t === 0;
    if (isToday) {
      var tg = ctx.createLinearGradient(cx, y, cx + tw, y + botH); tg.addColorStop(0, "#057696"); tg.addColorStop(0.55, "#0b5c78"); tg.addColorStop(1, "#124c68");
      ctx.fillStyle = tg; ctx.fillRect(cx, y, tw, botH);
    } else {
      ctx.fillStyle = t === 1 ? "#f8fafc" : "#ffffff"; ctx.fillRect(cx, y, tw, botH);
      if (["선조금", "앉은조금", "한조금", "한매"].indexOf(td.multae) >= 0) { ctx.fillStyle = "#c3f0a0"; ctx.fillRect(cx, y + 1, tw, 4); }
    }
    drawTextCenter(ctx, td.date, cx, y + 8, tw, 22, "bold 14.5px 'Malgun Gothic', sans-serif", isToday ? "#ffffff" : "#111827");
    var lnTxt = "(음) " + td.lunar; ctx.font = "bold 11.5px 'Malgun Gothic', sans-serif";
    var stX = cx + (tw - (18 + ctx.measureText(lnTxt).width)) / 2;
    drawMoonPhase(ctx, stX + 6.5, y + 40, 6.5, td.lunarDay);
    ctx.fillStyle = isToday ? "#e0f2fe" : "#374151"; ctx.textAlign = "left"; ctx.textBaseline = "middle"; ctx.fillText(lnTxt, stX + 16, y + 40.5);

    var barX = cx + 5, barY = y + 53, barW = tw - 10, barH = 18;
    ctx.fillStyle = isToday ? "#0c5670" : "#9ca3af"; ctx.fillRect(barX, barY, barW / 2, barH);
    ctx.fillStyle = isToday ? "#083e52" : "#6b7280"; ctx.fillRect(barX + barW / 2, barY, barW / 2, barH);
    drawTextCenter(ctx, td.sunrise || "--:--", barX, barY, barW / 2, barH, "bold 11px 'Malgun Gothic', sans-serif", "#ffffff");
    drawTextCenter(ctx, td.sunset || "--:--", barX + barW / 2, barY, barW / 2, barH, "bold 11px 'Malgun Gothic', sans-serif", "#ffffff");

    ctx.strokeStyle = isToday ? "rgba(255,255,255,0.22)" : "#e5e7eb"; ctx.lineWidth = 1; ctx.beginPath();
    ctx.moveTo(cx + 6, y + 77); ctx.lineTo(cx + tw - 6, y + 77); ctx.moveTo(cx + 6, y + 114); ctx.lineTo(cx + tw - 6, y + 114); ctx.stroke();
    drawTextCenter(ctx, td.multae, cx, y + 78, tw, 36, "bold 17px 'Malgun Gothic', sans-serif", isToday ? "#ffffff" : "#111827");

    for (var e = 0; e < 4; e++) {
      var ev = td.events[e] || { time:"--:--", level:"--cm", type:"N" }, ry2 = y + 119 + e * 58, rx = cx + tw - 8;
      drawKhoaTideIcon(ctx, ev.type, cx + 21, ry2 + 29);
      ctx.textAlign = "right"; ctx.textBaseline = "middle"; ctx.font = "bold 14.5px 'Malgun Gothic', sans-serif";
      ctx.fillStyle = isToday ? "#ffffff" : (ev.type === "N" ? "#374151" : "#1f2937"); ctx.fillText(ev.time, rx, ry2 + 19);
      ctx.font = "bold 14px 'Malgun Gothic', sans-serif";
      ctx.fillStyle = isToday ? (ev.type === "H" ? "#fca5a5" : ev.type === "L" ? "#7dd3fc" : "#cbd5e1") : (ev.type === "H" ? "#e13a2d" : ev.type === "L" ? "#0284c7" : "#111827");
      ctx.fillText(ev.level, rx, ry2 + 39);
    }
    ctx.strokeStyle = isToday ? "rgba(255,255,255,0.22)" : "#e5e7eb"; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(cx + 6, y + 354); ctx.lineTo(cx + tw - 6, y + 354); ctx.stroke();
    ctx.fillStyle = isToday ? "rgba(255,255,255,0.45)" : "#9ca3af"; ctx.fillRect(cx + tw / 2 - 11, y + 364, 22, 3.5);
    if (t > 0) { ctx.strokeStyle = "#e5e7eb"; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(cx, y + 1); ctx.lineTo(cx, y + botH - 1); ctx.stroke(); }
  }
  ctx.strokeStyle = "#222"; ctx.lineWidth = 1.5; ctx.strokeRect(tx0, y, wTide, botH);

  if (document.getElementById("chkCreditOnReport").checked) {
    ctx.font = "bold 16px 'Malgun Gothic', sans-serif"; ctx.fillStyle = "#64748b"; ctx.textAlign = "right"; ctx.textBaseline = "alphabetic";
    ctx.fillText("제작: 서울특별시 미래한강본부 수상안전과 위성일 주무관", W - mx, H - 24);
  }
}

function getFileName() { var d = parseLocalInput(document.getElementById("inBaseTime").value); return "한강공원_기상상황보고_" + d.getFullYear() + pad2(d.getMonth() + 1) + pad2(d.getDate()) + "_" + pad2(d.getHours()) + pad2(d.getMinutes()) + ".jpg"; }
function downloadJpg() { var a = document.createElement("a"); a.download = getFileName(); a.href = document.getElementById("reportCanvas").toDataURL("image/jpeg", 0.95); a.click(); }

initCctvUI(); initBaseTimeNow(); initMidDaySelector(); loadOfficialLogo(); renderCanvas(); loadOfficialData();
<\/script>
</body>
</html>`;
function degToDir16Ko(deg) {
  const dirs = ["북", "북북동", "북동", "동북동", "동", "동남동", "남동", "남남동", "남", "남남서", "남서", "서남서", "서", "서북서", "북서", "북북서"];
  const idx = Math.round(((Number(deg) % 360) / 22.5)) % 16;
  return dirs[idx >= 0 ? idx : idx + 16] || "서";
}

function skyPtyToShipWeather(sky, pty) {
  const p = Number(pty || 0);
  const s = Number(sky || 1);
  if (p === 2 || p === 6) return "비/눈";
  if (p === 3 || p === 7) return "눈";
  if (p === 1 || p === 4 || p === 5) return "비";
  if (s === 4) return "흐림";
  if (s === 3) return "구름많음";
  return "맑음";
}

function formatShipVis(vsRaw) {
  const v = Number(vsRaw);
  if (isNaN(v) || vsRaw === "" || vsRaw === null) return "20이상";
  const km = v >= 100 ? v / 100 : v;
  return km >= 20 ? "20이상" : (Math.round(km * 10) / 10) + "km";
}

async function handleShipApi(res, parsedUrl, keys) {
  try {
    const dateStr = String(parsedUrl.searchParams.get("date") || "").trim();
    const timesRaw = String(parsedUrl.searchParams.get("times") || "07:00,10:00").trim();
    const times = timesRaw.split(",").map((t) => t.trim()).filter(Boolean);

    if (!/^\d{4}-\d{2}-\d{2}$/.test(dateStr)) {
      return sendJson(res, 400, { ok: false, error: "날짜 형식(YYYY-MM-DD)이 올바르지 않습니다." });
    }

    const ymd = dateStr.replace(/-/g, "");
    const kstNow = getKstNow();
    const todayYmd = fmtYmd(kstNow);
    const yesterdayYmd = fmtYmd(addDaysUtc(kstNow, -1));
    const isRecent = ymd === todayYmd || ymd === yesterdayYmd;

    const kmaKey = safeEncodeKey(keys.KMA_API_KEY);
    const hrfcoKey = String(keys.HRFCO_API_KEY || "").trim();

   // 1. 팔당댐 방류량 조회 (당일 조회 지연/누락 대비 타임아웃 및 폴백 보강)
  const damRes = hrfcoKey
    ? await fetchHrfcoPath(hrfcoKey, `/dam/list/10M/${PALDANG_DAM_CODE}/${ymd}0000/${ymd}2350.json`, 9000)
    : { ok: false };
  let damList = damRes.ok && Array.isArray(damRes.json?.content) ? damRes.json.content : [];
  if (!damList.length && hrfcoKey) {
    const damLatest = await fetchHrfcoPath(hrfcoKey, `/dam/list/10M.json`, 9000);
    if (damLatest.ok && Array.isArray(damLatest.json?.content)) {
      damList = damLatest.json.content.filter(
        (d) => String(d.obscd || d.damcd || d.mngcd || "").trim() === String(PALDANG_DAM_CODE)
      );
    }
  }

  // 2. 기상청 데이터 조회
  let asosList = [];
  let ncstMap = {};
  let fcstMap = {};
  let cityObsMap = {};

  const fetchCityObsSeoul = async (yyyy, mm, dd, hhStr) => {
    const mm2 = String(mm).padStart(2, "0");
    const dd2 = String(dd).padStart(2, "0");
    const tmParam = `${yyyy}.${mm2}.${dd2}.${hhStr}%3A00`;
    const url = `https://www.weather.go.kr/w/weather/land/city-obs.do?auto_man=m&stn=0&type=t99&reg=109&tm=${tmParam}`;
    try {
      const res = await fetchWithTimeout(url, {
        headers: {
          "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
          "Accept-Language": "ko-KR,ko;q=0.9",
          "Cache-Control": "no-cache",
        },
      }, 6000);
      if (!res.ok) return null;
      const html = await res.text();
      const trMatches = html.match(/<tr[\s\S]*?<\/tr>/gi) || [];
      for (const tr of trMatches) {
        const cells = [...tr.matchAll(/<t[dh][^>]*>([\s\S]*?)<\/t[dh]>/gi)].map((m) =>
          m[1].replace(/<[^>]+>/g, " ").replace(/&nbsp;/gi, " ").replace(/\s+/g, " ").trim()
        );
        if (cells.length >= 3 && (cells[0] === "서울" || cells[0].startsWith("서울 "))) {
          const weatherText = cells[1] && cells[1] !== "-" ? cells[1] : "";
          const visRaw = cells[2] && cells[2] !== "-" ? cells[2] : "";
          if (weatherText || visRaw) {
            return {
              weather: weatherText || null,
              vis: visRaw ? formatShipVis(visRaw) : null,
            };
          }
        }
      }
    } catch {}
    return null;
  };

  const [yyyy, mm, dd] = dateStr.split("-");

  if (!isRecent) {
    const asosUrl = `https://apis.data.go.kr/1360000/AsosHourlyInfoService/getWthrDataList?serviceKey=${kmaKey}&numOfRows=50&pageNo=1&dataType=JSON&dataCd=ASOS&dateCd=HR&startDt=${ymd}&startHh=00&endDt=${ymd}&endHh=23&stnIds=108`;
    const asosRes = await fetchJsonSafe(asosUrl, 8000);
    asosList = extractItems(asosRes.json);
  } else {
    const asosUrl = `https://apis.data.go.kr/1360000/AsosHourlyInfoService/getWthrDataList?serviceKey=${kmaKey}&numOfRows=50&pageNo=1&dataType=JSON&dataCd=ASOS&dateCd=HR&startDt=${ymd}&startHh=00&endDt=${ymd}&endHh=23&stnIds=108`;
    const asosRes = await fetchJsonSafe(asosUrl, 5000);
    asosList = extractItems(asosRes.json);

    const cityPromises = times.map(async (t) => {
      const hhStr = String(Number(t.split(":")[0] || 0)).padStart(2, "0");
      const parsed = await fetchCityObsSeoul(yyyy, mm, dd, hhStr);
      return { hh: hhStr, parsed };
    });
    const cityResults = await Promise.all(cityPromises);
    for (const cr of cityResults) {
      if (cr.parsed) cityObsMap[cr.hh] = cr.parsed;
    }

    const baseDt = ymd === todayYmd ? `${ymd}0200` : `${yesterdayYmd}2300`;
    const vUrl = `https://apis.data.go.kr/1360000/VilageFcstInfoService_2.0/getVilageFcst?serviceKey=${kmaKey}&numOfRows=900&pageNo=1&dataType=JSON&base_date=${baseDt.slice(0, 8)}&base_time=${baseDt.slice(8)}&nx=60&ny=127`;
    const vRes = await fetchJsonSafe(vUrl, 8000);
    for (const it of extractItems(vRes.json)) {
      if (it.fcstDate !== ymd) continue;
      const hh = String(it.fcstTime).slice(0, 2);
      if (!fcstMap[hh]) fcstMap[hh] = {};
      fcstMap[hh][it.category] = it.fcstValue;
    }

    if (ymd === todayYmd) {
      const curH = kstNow.getUTCHours();
      const ncstPromises = [];
      for (const t of times) {
        const hhNum = Number(t.split(":")[0]);
        if (hhNum <= curH) {
          const hhStr = String(hhNum).padStart(2, "0");
          const nUrl = `https://apis.data.go.kr/1360000/VilageFcstInfoService_2.0/getUltraSrtNcst?serviceKey=${kmaKey}&numOfRows=10&pageNo=1&dataType=JSON&base_date=${ymd}&base_time=${hhStr}00&nx=60&ny=127`;
          ncstPromises.push(fetchJsonSafe(nUrl, 5000).then((r) => ({ hh: hhStr, items: extractItems(r.json) })));
        }
      }
      const nResults = await Promise.all(ncstPromises);
      for (const nr of nResults) {
        if (nr.items.length) {
          ncstMap[nr.hh] = {};
          for (const it of nr.items) ncstMap[nr.hh][it.category] = it.obsrValue;
        }
      }
    }
  }

  const rows = times.map((t) => {
    const [hhRaw, mmRaw] = t.split(":");
    const hh = String(Number(hhRaw || 0)).padStart(2, "0");
    const mm = String(Math.floor(Number(mmRaw || 0) / 10) * 10).padStart(2, "0");
    const targetDamKey = `${ymd}${hh}${mm}`;

    let damVal = "-";
    if (damList.length) {
      const picked = pickClosestByYmdhm(damList, targetDamKey, "tototf");
      if (picked && picked.tototf !== undefined && picked.tototf !== null && picked.tototf !== "") {
        damVal = `${Math.round(Number(picked.tototf))}톤/초`;
      }
    }

    let weather = "맑음", vis = "20이상", windDir = "-", windSpd = "-";

    const targetAsos = `${dateStr} ${hh}:00`;
    const row = asosList.find((a) => a.tm === targetAsos || String(a.tm || "").endsWith(` ${hh}:00`));
    if (row) {
      const rn = Number(row.rn || 0);
      const dsnw = Number(row.dsnw || 0);
      const dc10 = Number(row.dc10Tca || 0);
      const phenText = String(row.icsr || row.wc || row.phen || "").trim();
      if (phenText) weather = phenText;
      else if (rn > 0 && dsnw > 0) weather = "비/눈";
      else if (dsnw > 0) weather = "눈";
      else if (rn > 0) weather = "비";
      else if (dc10 >= 9) weather = "흐림";
      else if (dc10 >= 6) weather = "구름많음";
      else weather = "맑음";

      const rawVis = row.vs ?? row.vis;
      if (rawVis !== undefined && rawVis !== null && String(rawVis).trim() !== "") {
        const numVis = Number(rawVis);
        vis = !isNaN(numVis) && numVis > 100 ? (numVis / 1000).toFixed(1) : formatShipVis(rawVis);
      }
      if (row.wd !== "" && row.wd !== null && row.wd !== undefined) windDir = degToDir16Ko(row.wd);
      if (row.ws !== "" && row.ws !== null && row.ws !== undefined) windSpd = Number(row.ws).toFixed(1);
    } else {
      const n = ncstMap[hh];
      const f = fcstMap[hh] || fcstMap[String(Math.floor(Number(hh) / 3) * 3).padStart(2, "0")] || {};
      if (n) {
        weather = skyPtyToShipWeather(f.SKY, n.PTY);
        if (n.VEC !== undefined) windDir = degToDir16Ko(n.VEC);
        if (n.WSD !== undefined) windSpd = Number(n.WSD).toFixed(1);
      } else if (f) {
        weather = skyPtyToShipWeather(f.SKY, f.PTY);
        if (f.VEC !== undefined) windDir = degToDir16Ko(f.VEC);
        if (f.WSD !== undefined) windSpd = Number(f.WSD).toFixed(1);
      }
    }

    const cObs = cityObsMap[hh];
    if (cObs?.weather) weather = cObs.weather;
    if (cObs?.vis) vis = cObs.vis;

    return { time: `${hh}:${String(mmRaw || "00").padStart(2, "0")}`, weather, vis, windDir, windSpd, dam: damVal };
  });
    const dObj = new Date(`${dateStr}T00:00:00Z`);
    const dow = DAYS_KO[dObj.getUTCDay()];
    const [yy, mStr, dStr] = dateStr.split("-");
    const dateLabel = `${yy}년 ${Number(mStr)}월 ${Number(dStr)}일(${dow})`;

    return sendJson(res, 200, { ok: true, dateLabel, rows });
  } catch (err) {
    return sendJson(res, 500, { ok: false, error: err?.message || "조회 중 오류가 발생했습니다." });
  }
}

const HTML_SHIP = `<!doctype html>
<html lang="ko">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>입항신고서 기상상황 조회</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: 'Malgun Gothic', -apple-system, sans-serif; background: #f1f5f9; color: #0f172a; padding-bottom: 24px; }
  .top { background: #102a43; color: #fff; padding: 12px 16px; display: flex; justify-content: space-between; align-items: center; gap: 8px; position: sticky; top: 0; z-index: 20; }
  .top-left { min-width: 0; flex: 1; }
  .top h1 { margin: 0; font-size: 16px; font-weight: 800; letter-spacing: -0.3px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .top p { margin: 2px 0 0; font-size: 11px; color: #cbd5e1; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .nav-btn { background: #243b53; color: #fff; border: 1px solid #60a5fa; border-radius: 8px; padding: 7px 11px; font-size: 12px; font-weight: 800; cursor: pointer; text-decoration: none; white-space: nowrap; flex-shrink: 0; }
  .nav-btn:hover { background: #334e68; }
  .wrap { max-width: 920px; margin: 14px auto; padding: 0 12px; display: flex; flex-direction: column; gap: 12px; }
  .card { background: #fff; border-radius: 14px; padding: 16px; box-shadow: 0 2px 8px rgba(15,23,42,0.05); border: 1px solid #e2e8f0; }
  .card-hd { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; gap: 8px; flex-wrap: wrap; }
  .card-title { font-size: 15px; font-weight: 800; color: #102a43; margin: 0; }
  .controls { display: flex; flex-wrap: wrap; gap: 10px; align-items: flex-end; }
  .field { display: flex; flex-direction: column; gap: 5px; }
  .field label { font-size: 12px; color: #475569; font-weight: 700; }
  input[type="date"], input[type="time"] { border: 1px solid #cbd5e1; border-radius: 8px; padding: 8px 10px; font-size: 13.5px; font-family: inherit; background: #fff; }
  .time-box { display: flex; align-items: center; gap: 4px; }
  .del-btn { border: 1px solid #fecaca; background: #fef2f2; color: #dc2626; border-radius: 6px; padding: 6px 8px; font-size: 12px; cursor: pointer; }
  .btn { border: none; border-radius: 8px; padding: 9px 14px; font-size: 13.5px; font-weight: 800; cursor: pointer; font-family: inherit; }
  .btn-sub { background: #f8fafc; color: #0f172a; border: 1px solid #cbd5e1; }
  .btn-primary { background: #102a43; color: #fff; }
  .btn-copy { background: #2563eb; color: #fff; font-size: 12.5px; padding: 7px 12px; }
  .btn:disabled { opacity: 0.6; cursor: wait; }
  .doc-line { font-size: 14.5px; font-weight: 800; margin: 4px 0; }
  table.ship-tbl { width: 100%; border-collapse: collapse; margin-top: 8px; text-align: center; font-size: 13px; word-break: keep-all; }
  table.ship-tbl th, table.ship-tbl td { border: 1px solid #334155; padding: 9px 5px; line-height: 1.3; }
  table.ship-tbl th, table.ship-tbl td.side-hdr { background: #e2e8f0; font-weight: 800; }
  .hint { font-size: 11.5px; color: #64748b; margin-top: 10px; line-height: 1.45; }
  .credit-footer { text-align: center; font-size: 12px; color: #475569; padding: 10px 8px; background: #fff; border-radius: 12px; border: 1px solid #e2e8f0; font-weight: 700; }
  .credit-footer span { color: #102a43; }
</style>
</head>
<body>
  <div class="top">
    <div class="top-left">
      <h1>입항신고서 기상상황 조회</h1>
      <p>공식 공공데이터 자동 연동</p>
    </div>
    <a class="nav-btn" href="/">📋 기상상황보고</a>
  </div>

  <div class="wrap">
    <div class="card">
      <div class="card-hd"><h2 class="card-title">1. 조회 일시 및 출항 시각 입력</h2></div>
      <div class="controls" id="ctrlRow">
        <div class="field">
          <label>운항 일자</label>
          <input type="date" id="shipDate" />
        </div>
        <div id="timeSlots" style="display:flex;flex-wrap:wrap;gap:10px;"></div>
        <button type="button" class="btn btn-sub" onclick="addTimeSlot('14:00')">+ 항차 추가</button>
        <button type="button" class="btn btn-primary" id="btnFetch" onclick="fetchShipWeather()">🔍 조회하기</button>
      </div>
    </div>

    <div class="card">
      <div class="card-hd">
        <h2 class="card-title">2. 입항신고서 기상상황 출력 결과</h2>
        <button type="button" class="btn btn-copy" onclick="copyHwpTable()">📋 한글 표 복사</button>
      </div>
      <div class="doc-line" id="outDateLine">□ 일시 : -</div>
      <div class="doc-line">□ 기상상황</div>
      <table class="ship-tbl" id="shipTable">
        <thead>
          <tr>
            <th style="width:9%;">구분</th>
            <th style="width:13%;">시간</th>
            <th style="width:13%;">날씨</th>
            <th style="width:14%;">시정</th>
            <th style="width:15%;">풍향</th>
            <th style="width:17%;">풍속<br>(m/sec)</th>
            <th style="width:19%;">팔당댐<br>방류량</th>
          </tr>
        </thead>
        <tbody id="shipTbody">
          <tr>
            <td class="side-hdr" rowspan="2">기<br>상</td>
            <td>07:00</td><td>-</td><td>-</td><td>-</td><td>-</td><td>-</td>
          </tr>
          <tr>
            <td>10:00</td><td>-</td><td>-</td><td>-</td><td>-</td><td>-</td>
          </tr>
        </tbody>
      </table>
      <div class="hint" id="statusMsg">※ 날짜와 항차별 시각을 입력한 뒤 [조회하기]를 누르세요. [한글 표 복사] 후 한글(HWP) 표 첫 칸('07:00' 위치)에 붙여넣기(Ctrl+V) 하시면 됩니다.</div>
    </div>

    <div class="credit-footer">제작 · 운영 : <span>미래한강본부 수상안전과 위성일 주무관</span></div>
  </div>

<script>
  let lastRows = [];

  function initShip() {
    const now = new Date(Date.now() + 9 * 3600000);
    document.getElementById("shipDate").value = now.toISOString().slice(0, 10);
    addTimeSlot("07:00");
    addTimeSlot("10:00");
    fetchShipWeather();
  }

  function addTimeSlot(val) {
    const wrap = document.getElementById("timeSlots");
    const idx = wrap.children.length + 1;
    const div = document.createElement("div");
    div.className = "field";
    div.innerHTML = '<label>' + idx + '항차 출항 시각</label><div class="time-box"><input type="time" value="' + (val || "14:00") + '" />' + (idx > 1 ? '<button type="button" class="del-btn" onclick="removeSlot(this)">✕</button>' : '') + '</div>';
    wrap.appendChild(div);
  }

  function removeSlot(btn) {
    btn.closest(".field").remove();
    const labels = document.querySelectorAll("#timeSlots .field label");
    labels.forEach((lb, i) => { lb.textContent = (i + 1) + "항차 출항 시각"; });
  }

  async function fetchShipWeather() {
    const dateVal = document.getElementById("shipDate").value;
    const times = Array.from(document.querySelectorAll("#timeSlots input[type='time']")).map(el => el.value).filter(Boolean);
    if (!dateVal || !times.length) return alert("날짜와 출항 시각을 입력해 주세요.");

    const btn = document.getElementById("btnFetch");
    const msg = document.getElementById("statusMsg");
    btn.disabled = true;
    msg.textContent = "기상청 및 한강홍수통제소 데이터를 조회하고 있습니다...";

    try {
      const res = await fetch("/api/index?route=ship_api&date=" + encodeURIComponent(dateVal) + "&times=" + encodeURIComponent(times.join(",")));
      const data = await res.json();
      if (!data.ok) throw new Error(data.error || "조회 실패");

      document.getElementById("outDateLine").textContent = "□ 일시 : " + data.dateLabel;
      lastRows = data.rows || [];
      const tbody = document.getElementById("shipTbody");
      tbody.innerHTML = lastRows.map((r, i) => {
        const firstCol = i === 0 ? '<td class="side-hdr" rowspan="' + lastRows.length + '">기<br>상</td>' : '';
        return '<tr>' + firstCol + '<td>' + r.time + '</td><td>' + r.weather + '</td><td>' + r.vis + '</td><td>' + r.windDir + '</td><td>' + r.windSpd + '</td><td>' + r.dam + '</td></tr>';
      }).join("");
      msg.textContent = "조회 완료! [한글 표 복사]를 누른 뒤 한글(HWP) 입항신고서 기상상황 첫 데이터 칸('07:00' 칸)을 선택하고 Ctrl+V 하세요.";
    } catch (e) {
      msg.textContent = "오류: " + e.message;
    } finally {
      btn.disabled = false;
    }
  }

 async function copyHwpTable() {
    if (!lastRows.length) return alert("먼저 [조회하기]를 눌러 데이터를 불러와 주세요.");
    const tsv = lastRows.map(r => [r.time, r.weather, r.vis, r.windDir, r.windSpd, r.dam].join("\\t")).join("\\n");
    const htmlRows = lastRows.map(r =>
      "<tr>" +
      "<td>" + r.time + "</td>" +
      "<td>" + r.weather + "</td>" +
      "<td>" + r.vis + "</td>" +
      "<td>" + r.windDir + "</td>" +
      "<td>" + r.windSpd + "</td>" +
      "<td>" + r.dam + "</td>" +
      "</tr>"
    ).join("");
    const htmlTable = "<table><tbody>" + htmlRows + "</tbody></table>";

    try {
      if (navigator.clipboard && window.ClipboardItem) {
        const item = new ClipboardItem({
          "text/html": new Blob([htmlTable], { type: "text/html" }),
          "text/plain": new Blob([tsv], { type: "text/plain" })
        });
        await navigator.clipboard.write([item]);
      } else {
        await navigator.clipboard.writeText(tsv);
      }
      alert("복사되었습니다!\\n한글(HWP) 입항신고서 기상상황 표의 첫 시간 칸(예: 07:00 칸)을 클릭한 뒤 Ctrl+V를 누르세요.");
    } catch (e) {
      try {
        await navigator.clipboard.writeText(tsv);
        alert("텍스트 형식으로 복사되었습니다.\\n한글(HWP)에서 안 나뉘면 표를 직접 드래그해 Ctrl+C 후 붙여넣어 주세요.");
      } catch {
        alert("클립보드 복사 권한이 차단되어 있습니다. 표를 직접 드래그해 복사해 주세요.");
      }
    }
  }

  initShip();
<\/script>
</body>
</html>`;
