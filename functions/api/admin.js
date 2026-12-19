// Cloudflare Pages Function: POST /api/admin
// Tokenless Admin backend for anwer-portfolio.pages.dev.
// The owner logs in with username/password only; the GitHub token lives
// here as the Pages secret GITHUB_TOKEN and never reaches the browser.
//
// One-time setup (Cloudflare dashboard):
//   Pages project "anwer-portfolio" -> Settings -> Variables and Secrets
//   -> add secret GITHUB_TOKEN = fine-grained token, repo
//   aanwerahmed2007-max/portfolio only, Contents: Read and write.
//   Then redeploy (any push, or "Retry deployment").
//
// Request JSON: { user, password, proof, action, ... }
//   action "ping":    verify credentials + server configured -> { ok, configured }
//   action "fetch":   -> { ok, content, sha }  (latest content.json from GitHub)
//   action "publish": { content, changeAuth?, themeChanged?,
//                        galleryChanged?, videosChanged?, deletedIds? }
//                     -> commits content.json; the stored site palette
//                        (content.theme) survives unless themeChanged,
//                        each campaign's gallery[] (plus a custom cover
//                        flag) survives unless galleryChanged, and each
//                        video album's videos[] survives unless
//                        videosChanged
//   action "upload":  { path, base64, message } -> commits one image file
//   action "stats":   -> last-30-days analytics aggregates from the
//                        ANALYTICS_KV binding (see functions/api/track.js);
//                        { ok, configured:false } when KV is not bound yet
// Errors are Arabic JSON: { error, code? }.
//
// Credential check matches the client exactly: content.json adminAuth
// { user, salt(hex), hash(hex), sessionHash(hex), iterations } where
//   hash        = PBKDF2-HMAC-SHA-256("password:" + password, salt, iterations)
//   sessionMark = PBKDF2-HMAC-SHA-256("session:"  + password, salt, iterations)
//   sessionHash = SHA-256(sessionMark)
// The client sends the session mark as `proof` (derived at login, kept in
// sessionStorage only). Workers caps PBKDF2 at 100,000 iterations while
// the stored hash uses 310,000, so the proof is checked first (one SHA-256
// against sessionHash); the password PBKDF2 path is the fallback and works
// whenever the stored iteration count is within the runtime limit.

const REPO = "aanwerahmed2007-max/portfolio";
const BRANCH = "main";
const API = "https://api.github.com/repos/" + REPO;
const MAX_BODY = 10 * 1024 * 1024; // compressed images are far below this
const NOT_CONFIGURED =
  "خادم النشر لسه مش مهيأ على Cloudflare: متغير GITHUB_TOKEN مش موجود في إعدادات Pages. " +
  "ضيفه مرة واحدة وبعدها النشر هيشتغل باسم المستخدم وكلمة السر بس.";

function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}
function fail(status, error, code) {
  const body = { error };
  if (code) body.code = code;
  return json(body, status);
}
const delay = (ms) => new Promise((r) => setTimeout(r, ms));

function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}
function bytesToHex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
}
function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}
async function sha256Hex(text) {
  return bytesToHex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}
async function pbkdf2Hex(label, saltHex, password, iterations) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(label + ":" + password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: hexToBytes(saltHex), iterations, hash: "SHA-256" }, key, 256);
  return bytesToHex(bits);
}

function b64EncodeUtf8(str) {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 0x8000)
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(bin);
}
function b64DecodeUtf8(b64) {
  const bin = atob(String(b64).replace(/\s/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

async function gh(env, path, opts) {
  opts = opts || {};
  const res = await fetch(API + path, {
    method: opts.method || "GET",
    headers: {
      Authorization: "Bearer " + env.GITHUB_TOKEN,
      Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "anwer-portfolio-admin",
      ...(opts.body ? { "Content-Type": "application/json" } : {}),
    },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  let data = {};
  try { data = await res.json(); } catch (e) { /* empty body */ }
  return { status: res.status, ok: res.ok, data };
}

// Latest content.json from GitHub: { raw, sha } or { raw: null, sha: null }.
async function getContent(env) {
  const r = await gh(env, "/contents/content.json?ref=" + BRANCH + "&_=" + Date.now());
  if (r.status === 404) return { raw: null, sha: null };
  if (!r.ok) throw new Error("github-get-" + r.status);
  return { raw: JSON.parse(b64DecodeUtf8(r.data.content || "")), sha: r.data.sha || null };
}

function cleanAuth(a) {
  if (!a || typeof a !== "object") return null;
  const user = String(a.user || "").trim();
  const salt = String(a.salt || "");
  const hash = String(a.hash || "");
  if (!user || !/^[0-9a-f]+$/i.test(salt) || !/^[0-9a-f]{64}$/i.test(hash)) return null;
  const out = {
    user, salt, hash: hash.toLowerCase(),
    iterations: Math.max(100000, parseInt(a.iterations, 10) || 310000),
  };
  if (/^[0-9a-f]{64}$/i.test(String(a.sessionHash || "")))
    out.sessionHash = String(a.sessionHash).toLowerCase();
  return out;
}


const THEME_DEFAULT = {
  bg: "#262626", surface: "#303030", surface2: "#3a3a3a",
  accent: "#c9a45c", accent2: "#ecd28f",
  text: "#f6f3ec", muted: "#bcb6aa", border: "#f4f1ea",
};
function cleanTheme(t) {
  if (!t || typeof t !== "object") return null;
  const out = {};
  for (const k of Object.keys(THEME_DEFAULT)) {
    const m = String(t[k] || "").trim().match(/^#?([0-9a-f]{3}|[0-9a-f]{6})$/i);
    if (!m) { out[k] = THEME_DEFAULT[k]; continue; }
    let h = m[1].toLowerCase();
    if (h.length === 3) h = h[0] + h[0] + h[1] + h[1] + h[2] + h[2];
    out[k] = "#" + h;
  }
  return out;
}

// Campaign gallery: extra images inside one work item, in flip order,
// in addition to the cover img. Paths under assets/uploads/ or URLs only;
// data URIs never belong in content.json.
function cleanGallery(g) {
  if (!Array.isArray(g)) return [];
  const out = [];
  for (const raw of g) {
    const src = String(raw || "").trim();
    if (!src || src.length > 2048 || /^(data:|javascript:|blob:)/i.test(src)) continue;
    if (out.length < 40) out.push(src);
  }
  return out;
}

// Video album: grouped videos inside one work item,
// videos:[{url, ar, en, thumb?}, ...] with videoUrl as the first/cover
// video. Mirrors the client's cleanVideos exactly; data URIs and script
// URLs never belong in content.json.
function cleanVideos(v) {
  if (!Array.isArray(v)) return [];
  const out = [];
  for (const raw of v) {
    if (out.length >= 40) break;
    const e = typeof raw === "string" ? { url: raw } : raw;
    if (!e || typeof e !== "object") continue;
    const url = String(e.url || "").trim();
    if (!url || url.length > 2048 || /^(data:|javascript:|blob:)/i.test(url)) continue;
    if (!/^https?:\/\//i.test(url) && !/^[\w-]{20,}$/.test(url)) continue;
    const entry = {
      url,
      ar: String(e.ar || "").trim().slice(0, 200),
      en: String(e.en || "").trim().slice(0, 200),
    };
    const thumb = String(e.thumb || "").trim();
    if (thumb && thumb.length <= 2048 && !/^(data:|javascript:|blob:)/i.test(thumb) &&
        (/^https?:\/\//i.test(thumb) || /^assets\//.test(thumb)))
      entry.thumb = thumb;
    out.push(entry);
  }
  return out;
}

// Reconcile videos[] with videoUrl (the cover), mirroring the client:
// cover already in the list moves to the front; a list holding only the
// extra videos gets the cover prepended. Either shape publishes as one
// album whose first video is videoUrl.
function normalizeVideos(w) {
  const list = cleanVideos(w && w.videos);
  const videoUrl = String((w && w.videoUrl) || "").trim();
  if (!list.length || !videoUrl) return list;
  const idx = list.findIndex((e) => e.url === videoUrl);
  if (idx > 0) list.unshift(list.splice(idx, 1)[0]);
  else if (idx < 0)
    list.unshift({ url: videoUrl, ar: String((w && w.ar) || ""), en: String((w && w.en) || "") });
  return list.slice(0, 40);
}

async function verifyCredentials(auth, user, password, proof) {
  if (!auth) return false;
  if (String(user || "").trim().toLowerCase() !== auth.user.toLowerCase()) return false;
  // Proof first: SHA-256(sessionMark) === sessionHash. The mark is a
  // 256-bit value derived from the password at login; the published
  // sessionHash cannot be reversed into it.
  if (auth.sessionHash && /^[0-9a-f]{64}$/i.test(String(proof || ""))) {
    if (timingSafeEqual(await sha256Hex(String(proof).toLowerCase()), auth.sessionHash))
      return true;
  }
  if (!password) return false;
  try {
    const hash = await pbkdf2Hex("password", auth.salt, String(password), auth.iterations);
    return timingSafeEqual(hash, auth.hash);
  } catch (e) {
    // Workers rejects PBKDF2 above 100,000 iterations; without a valid
    // proof there is nothing else to check against here.
    return false;
  }
}

const isConflict = (r) =>
  r.status === 409 ||
  (r.status === 422 && /does not match|sha|already exists/i.test(String(r.data.message || "")));

async function publish(env, body) {
  const content = body.content;
  if (!content || typeof content !== "object" || !Array.isArray(content.work))
    return fail(400, "بيانات المحتوى مش مكتملة، النشر وقف ومفيش حاجة اتغيرت.");
  const deleted = new Set(Array.isArray(body.deletedIds) ? body.deletedIds.map(String) : []);
  for (let attempt = 1; attempt <= 3; attempt++) {
    const remote = await getContent(env);
    const out = JSON.parse(JSON.stringify(content));
    // The stored admin account survives every publish unless this publish
    // IS the password change (changeAuth), with a well-formed new auth.
    if (body.changeAuth === true) {
      const next = cleanAuth(out.adminAuth);
      if (!next) return fail(400, "بيانات حساب الأدمن الجديدة مش مكتملة، مفيش حاجة اتغيرت.");
      out.adminAuth = next;
    } else if (remote.raw && cleanAuth(remote.raw.adminAuth)) {
      out.adminAuth = cleanAuth(remote.raw.adminAuth);
    }
    // The published palette survives every publish that did not itself
    // change colors (themeChanged) — a stale panel can never silently
    // revert the site's colors. A first publish seeds the default theme.
    if (body.themeChanged === true) {
      out.theme = cleanTheme(out.theme) || { ...THEME_DEFAULT };
    } else if (remote.raw && cleanTheme(remote.raw.theme)) {
      out.theme = cleanTheme(remote.raw.theme);
    } else {
      out.theme = cleanTheme(out.theme) || { ...THEME_DEFAULT };
    }
    // Campaign galleries survive every publish that did not itself edit
    // them (galleryChanged) — a stale panel, a theme-only publish, or
    // old cached code that strips gallery[] can never wipe a campaign's
    // images. Deleting/reordering/cover-swap publishes send
    // galleryChanged:true and are applied exactly as sent.
    // Video albums get the same protection: they survive every publish
    // that did not itself edit them (videosChanged), so a stale panel or
    // old cached code that strips videos[] can never wipe an album.
    // A custom cover flag is likewise preserved when the incoming item
    // omits it and the cover did not deliberately change back to a
    // built-in path.
    if (remote.raw && Array.isArray(remote.raw.work)) {
      const remoteById = new Map(remote.raw.work.filter((w) => w && w.id).map((w) => [w.id, w]));
      for (const w of out.work) {
        if (!w || typeof w !== "object") continue;
        const r = remoteById.get(w.id);
        if (r && body.galleryChanged !== true && cleanGallery(r.gallery).length)
          w.gallery = cleanGallery(r.gallery);
        else
          w.gallery = cleanGallery(w.gallery);
        if (!w.gallery.length) delete w.gallery;
        if (r && body.videosChanged !== true && cleanVideos(r.videos).length > 1)
          w.videos = normalizeVideos(r);
        else
          w.videos = normalizeVideos(w);
        if (w.videos.length > 1) w.videoUrl = w.videos[0].url;
        else delete w.videos;
        if (r && w.customImage === undefined && r.customImage &&
            (w.img === r.img || (w.img && !/^assets\/(work|thumbs)\//.test(String(w.img)))))
          w.customImage = true;
        if (!w.customImage) delete w.customImage;
      }
    } else {
      for (const w of out.work) {
        if (!w || typeof w !== "object") continue;
        w.gallery = cleanGallery(w.gallery);
        if (!w.gallery.length) delete w.gallery;
        w.videos = normalizeVideos(w);
        if (w.videos.length > 1) w.videoUrl = w.videos[0].url;
        else delete w.videos;
        if (!w.customImage) delete w.customImage;
      }
    }
    // Keep work items published from elsewhere that this panel has not
    // seen (and did not deliberately delete).
    if (remote.raw && Array.isArray(remote.raw.work)) {
      const have = new Set(out.work.map((w) => w && w.id));
      for (const w of remote.raw.work)
        if (w && !have.has(w.id) && !deleted.has(String(w.id))) {
          w.videos = normalizeVideos(w);
          if (w.videos.length > 1) w.videoUrl = w.videos[0].url;
          else delete w.videos;
          out.work.push(w);
        }
    }
    const text = JSON.stringify(out, null, 2) + "\n";
    if (text.length > 2 * 1024 * 1024)
      return fail(413, "ملف المحتوى كبير زيادة عن اللازم، النشر وقف.");
    const put = { message: "تحديث محتوى الموقع من لوحة التحكم", content: b64EncodeUtf8(text), branch: BRANCH };
    if (remote.sha) put.sha = remote.sha;
    const r = await gh(env, "/contents/content.json", { method: "PUT", body: put });
    if (r.ok) {
      const galleries = {};
      const videos = {};
      for (const w of out.work)
        if (w && w.id) {
          galleries[w.id] = cleanGallery(w.gallery);
          videos[w.id] = normalizeVideos(w);
        }
      return json({ ok: true, sha: (r.data.content && r.data.content.sha) || null,
        adminAuth: out.adminAuth || null, theme: out.theme, galleries, videos });
    }
    if (isConflict(r) && attempt < 3) { await delay(700 * attempt); continue; }
    return fail(502, "GitHub رفض النشر دلوقتي (خطأ " + r.status + "). حاول تاني بعد شوية، تعديلاتك لسه موجودة في اللوحة.");
  }
  return fail(409, "النسخة المنشورة اتغيرت أثناء النشر. دوس «جلب أحدث نسخة منشورة» وبعدين «نشر التعديلات» تاني.");
}

async function upload(env, body) {
  const path = String(body.path || "");
  const base64 = String(body.base64 || "");
  // Images only, one flat folder, no traversal, no other repo paths.
  if (!/^assets\/uploads\/[A-Za-z0-9][A-Za-z0-9._-]*\.(jpg|jpeg|png|webp|gif)$/i.test(path) ||
      path.includes(".."))
    return fail(400, "مسار الصورة مش مسموح بيه، الرفع وقف.");
  if (!base64 || base64.length > 7 * 1024 * 1024 || !/^[A-Za-z0-9+/=\s]+$/.test(base64))
    return fail(400, "بيانات الصورة مش صالحة أو كبيرة زيادة. صغّر الصورة وحاول تاني.");
  const message = String(body.message || "رفع صورة من لوحة التحكم: " + path).slice(0, 200);
  for (let attempt = 1; attempt <= 3; attempt++) {
    const cur = await gh(env, "/contents/" + path + "?ref=" + BRANCH + "&_=" + Date.now());
    if (!cur.ok && cur.status !== 404)
      return fail(502, "مش قادر أوصل لـ GitHub دلوقتي (خطأ " + cur.status + "). حاول تاني.");
    const put = { message, content: base64.replace(/\s/g, ""), branch: BRANCH };
    if (cur.ok && cur.data.sha) put.sha = cur.data.sha;
    const r = await gh(env, "/contents/" + path, { method: "PUT", body: put });
    if (r.ok) return json({ ok: true, path, sha: (r.data.content && r.data.content.sha) || null });
    if (isConflict(r) && attempt < 3) { await delay(700 * attempt); continue; }
    return fail(502, "GitHub رفض رفع الصورة دلوقتي (خطأ " + r.status + "). حاول تاني بعد شوية.");
  }
  return fail(409, "الملف اتغير أثناء الرفع. اختار الصورة تاني.");
}


// ---- Analytics stats (read side of functions/api/track.js) -------------
// Daily aggregates live in KV under "day:YYYY-MM-DD" (Asia/Riyadh dates).
// Returns per-day rows plus today / 7-day / 30-day periods, section views,
// top opened works, language/device split and top referrer hosts.
function riyadhTodayParts() {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Riyadh", year: "numeric", month: "2-digit", day: "2-digit",
  }).formatToParts(new Date());
  const get = (t) => parseInt(parts.find((x) => x.type === t).value, 10);
  return { y: get("year"), m: get("month"), d: get("day") };
}
function dateKeyOffset(base, offsetDays) {
  const t = new Date(Date.UTC(base.y, base.m - 1, base.d - offsetDays));
  return t.toISOString().slice(0, 10);
}
async function stats(env) {
  if (!env.ANALYTICS_KV)
    return json({ ok: true, configured: false, code: "kv_not_configured" });
  const base = riyadhTodayParts();
  const keys = [];
  for (let i = 29; i >= 0; i--) keys.push(dateKeyOffset(base, i)); // oldest -> today
  const raws = await Promise.all(keys.map((k) =>
    env.ANALYTICS_KV.get("day:" + k).catch(() => null)));
  const days = keys.map((date, i) => {
    let day = null;
    try { day = raws[i] ? JSON.parse(raws[i]) : null; } catch (e) { day = null; }
    if (!day || typeof day !== "object") day = {};
    const sessions = (day.sessions && typeof day.sessions === "object") ? day.sessions : {};
    let durTotal = 0, durCount = 0;
    for (const sid of Object.keys(sessions)) {
      const dur = parseInt(sessions[sid] && sessions[sid].dur, 10) || 0;
      if (dur > 0) { durTotal += dur; durCount += 1; }
    }
    return {
      date,
      pageviews: parseInt(day.pageviews, 10) || 0,
      unique: Object.keys(sessions).length,
      sessionIds: Object.keys(sessions),
      durTotal, durCount,
      avgSeconds: durCount ? Math.round(durTotal / durCount) : 0,
      sections: day.sections || {}, items: day.items || {},
      langs: day.langs || {}, devices: day.devices || {},
      referrers: day.referrers || {},
    };
  });
  function period(n) {
    const slice = days.slice(-n);
    const ids = new Set();
    let pageviews = 0, durTotal = 0, durCount = 0;
    for (const d of slice) {
      pageviews += d.pageviews; durTotal += d.durTotal; durCount += d.durCount;
      for (const id of d.sessionIds) ids.add(id);
    }
    return {
      pageviews, unique: ids.size,
      avgSeconds: durCount ? Math.round(durTotal / durCount) : 0,
      durationSessions: durCount,
    };
  }
  const sections = {}, langs = {}, devices = {}, referrers = {}, itemMap = {};
  for (const d of days) {
    for (const [k, v] of Object.entries(d.sections)) sections[k] = (sections[k] || 0) + (parseInt(v, 10) || 0);
    for (const [k, v] of Object.entries(d.langs)) langs[k] = (langs[k] || 0) + (parseInt(v, 10) || 0);
    for (const [k, v] of Object.entries(d.devices)) devices[k] = (devices[k] || 0) + (parseInt(v, 10) || 0);
    for (const [k, v] of Object.entries(d.referrers)) referrers[k] = (referrers[k] || 0) + (parseInt(v, 10) || 0);
    for (const [id, v] of Object.entries(d.items)) {
      if (!itemMap[id]) itemMap[id] = { id, cat: (v && v.cat) || "", count: 0 };
      itemMap[id].count += (v && parseInt(v.count, 10)) || 0;
      if (v && v.cat) itemMap[id].cat = v.cat;
    }
  }
  const items = Object.values(itemMap).sort((a, b) => b.count - a.count).slice(0, 10);
  const topReferrers = Object.entries(referrers)
    .map(([host, count]) => ({ host, count }))
    .sort((a, b) => b.count - a.count).slice(0, 8);
  return json({
    ok: true, configured: true,
    periods: { today: period(1), last7: period(7), last30: period(30) },
    days: days.map((d) => ({
      date: d.date, pageviews: d.pageviews, unique: d.unique, avgSeconds: d.avgSeconds,
    })),
    sections, items, langs, devices, referrers: topReferrers,
  });
}

export async function onRequestPost(context) {
  const { request, env } = context;
  // Same-origin only: a browser Origin, when present, must be this site.
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin)
    return fail(403, "الطلب ده مش جاي من الموقع نفسه، فاترفض.");
  if (!env.GITHUB_TOKEN) return fail(501, NOT_CONFIGURED, "not_configured");

  const declared = parseInt(request.headers.get("Content-Length") || "0", 10);
  if (declared > MAX_BODY) return fail(413, "الطلب كبير زيادة عن اللازم.");
  const text = await request.text();
  if (text.length > MAX_BODY) return fail(413, "الطلب كبير زيادة عن اللازم.");
  let body;
  try { body = JSON.parse(text); } catch (e) { return fail(400, "بيانات الطلب مش مفهومة."); }
  const action = String(body.action || "");
  if (!["ping", "fetch", "publish", "upload", "stats"].includes(action))
    return fail(400, "إجراء مش معروف.");

  let remote;
  try {
    remote = await getContent(env);
  } catch (e) {
    return fail(502, "مش قادر أوصل لـ GitHub دلوقتي. حاول تاني بعد شوية، تعديلاتك لسه موجودة في اللوحة.");
  }
  const auth = remote.raw ? cleanAuth(remote.raw.adminAuth) : null;
  if (!auth)
    return fail(409, "لسه ما اتعملش حساب أدمن على الموقع، فالنشر من الخادم مش هيشتغل لحد ما يتعمل.", "no_admin");
  const ok = await verifyCredentials(auth, body.user, body.password, body.proof);
  if (!ok) return fail(401, "اسم المستخدم أو كلمة السر غلط. سجّل خروج ودخول تاني.");

  try {
    if (action === "ping") return json({ ok: true, configured: true, user: auth.user });
    if (action === "fetch") return json({ ok: true, content: remote.raw, sha: remote.sha });
    if (action === "publish") return await publish(env, body);
    if (action === "stats") return await stats(env);
    return await upload(env, body);
  } catch (e) {
    return fail(502, "حصل خطأ أثناء الكلام مع GitHub. حاول تاني بعد شوية، تعديلاتك لسه موجودة في اللوحة.");
  }
}

export async function onRequestGet() {
  return fail(405, "الطريقة دي مش مسموحة هنا.");
}
