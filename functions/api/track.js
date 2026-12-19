// Cloudflare Pages Function: POST /api/track
// Privacy-light, first-party analytics for anwer-portfolio.pages.dev.
// No cookies, no IP addresses, no personal data: the browser sends a
// random per-tab session id (hashed here before storage), the page
// language, mobile/desktop, the referrer HOST only, which sections were
// viewed, which works were opened, and cumulative visible seconds.
//
// Storage: Cloudflare KV namespace bound as ANALYTICS_KV (Pages project
// -> Settings -> Bindings -> KV namespace -> variable name ANALYTICS_KV).
// One aggregated JSON record per day (Asia/Riyadh date), key "day:YYYY-MM-DD",
// kept for 400 days. Read-modify-write per event: fine at portfolio scale;
// under heavy concurrency a count could occasionally be lost, which is
// acceptable for these stats. If the binding is missing this returns 501
// and the site silently ignores it — analytics never breaks the page.
//
// Events (JSON): { type, sessionId, ... }
//   pageview { lang: "ar"|"en", device: "mobile"|"desktop", referrer: host }
//   section  { section: hero|images|videos|motion|ai|services|experience|contact }
//   item     { id, cat: images|videos|motion|ai }
//   duration { seconds }  cumulative visible seconds for the session

const SECTIONS = new Set([
  "hero", "images", "videos", "motion", "ai", "services", "experience", "contact",
]);
const CATS = new Set(["images", "videos", "motion", "ai"]);
const MAX_BODY = 4096;
const TTL = 400 * 24 * 3600; // keep ~13 months of daily aggregates

function json(obj, status) {
  return new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" },
  });
}

// Owner is in Riyadh: bucket days by Asia/Riyadh so "today" matches his day.
function dayKey(date) {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Asia/Riyadh", year: "numeric", month: "2-digit", day: "2-digit",
  }).format(date || new Date());
}

async function hashSession(id) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("session:" + id));
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0"))
    .join("").slice(0, 16);
}

function emptyDay(date) {
  return {
    date, pageviews: 0, sessions: {}, sections: {}, items: {},
    langs: {}, devices: {}, referrers: {},
  };
}
function bump(map, key, cap) {
  if (map[key] == null && Object.keys(map).length >= cap) return;
  map[key] = (parseInt(map[key], 10) || 0) + 1;
}

export async function onRequestPost(context) {
  const { request, env } = context;
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(request.url).origin)
    return json({ error: "forbidden" }, 403);
  if (!env.ANALYTICS_KV)
    return json({ error: "analytics storage not configured", code: "kv_not_configured" }, 501);

  const text = await request.text();
  if (text.length > MAX_BODY) return json({ error: "too large" }, 413);
  let body;
  try { body = JSON.parse(text); } catch (e) { return json({ error: "bad json" }, 400); }

  const type = String(body.type || "");
  if (!["pageview", "section", "item", "duration"].includes(type))
    return json({ error: "unknown event" }, 400);
  const sessionId = String(body.sessionId || "");
  if (!/^[A-Za-z0-9-]{8,64}$/.test(sessionId))
    return json({ error: "bad session" }, 400);

  const key = "day:" + dayKey();
  let day = emptyDay(key.slice(4));
  try {
    const raw = await env.ANALYTICS_KV.get(key);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && typeof parsed === "object") day = Object.assign(day, parsed);
    }
  } catch (e) { /* corrupt record: start the day fresh rather than fail */ }
  for (const field of ["sessions", "sections", "items", "langs", "devices", "referrers"])
    if (!day[field] || typeof day[field] !== "object") day[field] = {};
  day.pageviews = parseInt(day.pageviews, 10) || 0;

  const sid = await hashSession(sessionId);
  if (!day.sessions[sid] || typeof day.sessions[sid] !== "object")
    day.sessions[sid] = { dur: 0 };

  if (type === "pageview") {
    day.pageviews += 1;
    bump(day.langs, body.lang === "ar" ? "ar" : "en", 4);
    bump(day.devices, body.device === "mobile" ? "mobile" : "desktop", 4);
    const ref = String(body.referrer || "").toLowerCase();
    if (/^[a-z0-9.-]{3,100}$/.test(ref) && ref.includes("."))
      bump(day.referrers, ref, 50);
  } else if (type === "section") {
    const section = String(body.section || "");
    if (!SECTIONS.has(section)) return json({ error: "bad section" }, 400);
    bump(day.sections, section, 16);
  } else if (type === "item") {
    const id = String(body.id || "");
    if (!/^[A-Za-z0-9._-]{1,80}$/.test(id)) return json({ error: "bad item" }, 400);
    const cat = CATS.has(String(body.cat || "")) ? String(body.cat) : "";
    const prev = day.items[id];
    if (!prev && Object.keys(day.items).length >= 300)
      return json({ ok: true, skipped: true });
    day.items[id] = {
      count: ((prev && parseInt(prev.count, 10)) || 0) + 1,
      cat: cat || (prev && prev.cat) || "",
    };
  } else if (type === "duration") {
    // Cumulative visible seconds; keep the max so heartbeats and the
    // final pagehide beacon never double-count.
    const seconds = Math.max(0, Math.min(86400, parseInt(body.seconds, 10) || 0));
    if (seconds > (parseInt(day.sessions[sid].dur, 10) || 0))
      day.sessions[sid].dur = seconds;
  }

  await env.ANALYTICS_KV.put(key, JSON.stringify(day), { expirationTtl: TTL });
  return json({ ok: true });
}

export async function onRequestGet() {
  return json({ error: "method not allowed" }, 405);
}
