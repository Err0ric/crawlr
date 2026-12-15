// Shared primitives. Everything that touches the DOM with remote data goes
// through esc() or h(). Nothing else may call innerHTML with raw strings.

import { safeThumb, iconDomain } from "./present.js";

export const esc = (s) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// Only http(s) URLs are allowed to become links.
export const safeUrl = (u) => {
  try {
    const url = new URL(String(u), location.origin);
    return url.protocol === "http:" || url.protocol === "https:" ? url.href : "";
  } catch { return ""; }
};

// Every external link opens in a new tab, says so to a screen reader, and carries a small icon.
// kind (see links.js): "templated_unverified" gets a dashed underline and the words "unverified
// URL" beside it; "none" is plain text, never an anchor. title names where an evidence link goes.
const EXT_ICON = '<svg class="ext" viewBox="0 0 12 12" width="12" height="12" aria-hidden="true" focusable="false"><path d="M5 2.5H2.5v7h7V7M7 2h3v3M10 2 5.5 6.5" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round" stroke-linejoin="round"/></svg>';
export const link = (url, text, cls = "", { kind = "", title = "" } = {}) => {
  // safeUrl("") resolves to the site root, so blank stays blank.
  const u = url && kind !== "none" ? safeUrl(url) : "";
  const t = esc(text ?? url);
  if (!u) return t;
  const unv = kind === "templated_unverified";
  const c = ["lk", unv ? "lk-unverified" : "", cls].filter(Boolean).join(" ");
  return `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer nofollow" class="${esc(c)}"${kind ? ` data-link-kind="${esc(kind)}"` : ""}${unv ? ' title="unverified URL"' : title ? ` title="${esc(title)}"` : ""}>${t}${EXT_ICON}<span class="sr-only"> (${unv ? "unverified URL, " : ""}opens in a new tab)</span></a>${unv ? '<span class="lk-flag" aria-hidden="true">unverified URL</span>' : ""}`;
};
// The link of a ledger row, fact, lead or finding ({ url, link_kind }), around `text`.
export const linkOf = (it, text = it?.what, cls = "") => link(it?.url, text, cls, { kind: it?.link_kind || "" });

// Tagged template: interpolations are escaped unless wrapped in raw().
class Raw { constructor(s) { this.s = s; } toString() { return this.s; } }
export const raw = (s) => new Raw(s);
export const h = (strings, ...vals) =>
  strings.reduce((out, str, i) => {
    const v = vals[i - 1];
    const piece = v instanceof Raw ? v.s : Array.isArray(v) ? v.map((x) => (x instanceof Raw ? x.s : esc(x))).join("") : esc(v);
    return out + piece + str;
  });

export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

export const fmtNum = (n) => Number(n ?? 0).toLocaleString();
export const fmtSecs = (s) => `${Number(s).toFixed(1)}s`;
export const plural = (n, one, many = one + "s") => `${fmtNum(n)} ${n === 1 ? one : many}`;

// ---- storage (namespaced, JSON, tolerant) ----------------------------------
export const store = {
  get(key, fallback = null) {
    try { const v = localStorage.getItem(key); return v === null ? fallback : JSON.parse(v); }
    catch { return fallback; }
  },
  set(key, value) {
    try { localStorage.setItem(key, JSON.stringify(value)); return true; } catch { return false; }
  },
  del(key) { try { localStorage.removeItem(key); } catch {} },
  str(key, fallback = "") { try { return localStorage.getItem(key) ?? fallback; } catch { return fallback; } },
  setStr(key, value) { try { value ? localStorage.setItem(key, value) : localStorage.removeItem(key); } catch {} },
};

// ---- toast ------------------------------------------------------------------
let toastTimer;
export function toast(msg, ms = 2800) {
  const el = $("#toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), ms);
}

// ---- keys + AI availability ---------------------------------------------------
export const KEYS = [
  { id: "claude",    label: "Claude",     store: "crawlr_anthropic_key", placeholder: "sk-ant-api03-…", help: "console.anthropic.com", url: "https://console.anthropic.com/settings/keys" },
  { id: "gemini",    label: "Gemini",     store: "crawlr_gemini_key",    placeholder: "AQ.… or AIza…",  help: "aistudio.google.com",    url: "https://aistudio.google.com/apikey" },
  { id: "shodan",    label: "Shodan",     store: "cs_shodan_key",        placeholder: "Shodan API key", help: "account.shodan.io",      url: "https://account.shodan.io/" },
  { id: "brave",     label: "Brave Search", store: "cs_brave_key",       placeholder: "Brave Search API key", help: "api-dashboard.search.brave.com", url: "https://api-dashboard.search.brave.com/" },
  { id: "hunter",    label: "Hunter.io",  store: "cs_hunter_key",        placeholder: "Hunter API key", help: "hunter.io/api-keys",     url: "https://hunter.io/api-keys" },
  { id: "numlookup", label: "NumLookup",  store: "cs_numlookup_key",     placeholder: "NumLookup key",  help: "numlookupapi.com",       url: "https://www.numlookupapi.com/" },
];
export const getKey = (id) => store.str(KEYS.find((k) => k.id === id)?.store || "");
export const setKey = (id, v) => store.setStr(KEYS.find((k) => k.id === id)?.store || "", v.trim());
export const getProvider = () => store.str("crawlr_ai_provider", "anthropic");
export const setProvider = (p) => store.setStr("crawlr_ai_provider", p);
export const providerName = () => (getProvider() === "gemini" ? "Gemini" : "Claude");
export const userAiKey = () => (getProvider() === "gemini" ? getKey("gemini") : getKey("claude") || store.str("crawlr_api_key"));

export const quota = { state: { house_ai: false }, listeners: new Set() };
export async function refreshQuota() {
  try {
    const r = await fetch("/api/quota");
    if (r.ok) quota.state = await r.json();
  } catch { /* offline: keep last state */ }
  quota.listeners.forEach((fn) => fn(quota.state));
  return quota.state;
}
export const aiAvailable = () => !!userAiKey() || !!quota.state.house_ai;
export const freeLeft = (bucket = "analysis") => quota.state.remaining?.[bucket] ?? 0;
// short: what fits in the top bar at any width. long: the accessible name and tooltip.
export const aiLabel = () => {
  if (userAiKey()) return { text: providerName(), long: `AI analysis uses your ${providerName()} key. Open settings.`, cls: "ok" };
  if (quota.state.house_ai) {
    const left = freeLeft();
    return { text: `Free AI · ${left}`, long: `Free AI: ${left} of ${quota.state.limits?.analysis ?? left} analyses left today. Open settings.`, cls: left > 0 ? "violet" : "warn" };
  }
  return { text: "AI off", long: "AI off. Add a key in settings to turn on AI analysis.", cls: "" };
};
// What one AI call will cost the user, said before they spend it.
export const aiCost = (bucket = "analysis") => {
  if (userAiKey()) return `Uses your ${providerName()} key.`;
  if (!quota.state.house_ai) return "";
  const left = freeLeft(bucket), what = bucket === "deepdive" ? "Deep Dive" : "analysis";
  return left > 0 ? `Uses 1 of your ${left} free ${what} ${left === 1 ? "credit" : "credits"} left today.` : `No free ${what} credits left today. Add your own key in Settings.`;
};

// ---- API ---------------------------------------------------------------------
// detail: a short message that is safe to show. raw: technical text for a "details" toggle.
export class ApiError extends Error {
  constructor(status, detail, { code = "", raw = "", retryAfter = 0 } = {}) { super(detail || `HTTP ${status}`); this.status = status; this.detail = detail; this.code = code; this.raw = raw; this.retryAfter = retryAfter; }
}

export async function post(url, body, headers = {}, signal) {
  let r;
  try {
    r = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
      signal,
    });
  } catch (e) {
    if (e.name === "AbortError") throw new ApiError(0, "Cancelled", { code: "cancelled" });
    throw new ApiError(0, "Could not reach CrawlR. Check your connection and try again.", { code: "network", raw: String(e.message || e) });
  }
  if (!r.ok) {
    let j = null;
    try { j = await r.json(); } catch {}
    const d = j?.detail;
    // FastAPI validation errors arrive as a list; never show that to a person.
    if (r.status === 422 || Array.isArray(d)) throw new ApiError(r.status, "That input isn't valid for this source.", { code: "bad_input", raw: JSON.stringify(d ?? "").slice(0, 400) });
    // A 429 says how long to wait. Callers that pace themselves (the link check) read it.
    const retryAfter = r.status === 429 ? Math.max(0, Number(r.headers?.get?.("Retry-After")) || 0) : 0;
    // The server's minor guard refused the adult and dating site part of a request. The reason is one
    // of the server's own short phrases; callers show it and run the rest without that part.
    const guard = [j, d].find((x) => x && typeof x === "object" && !Array.isArray(x) && (x.error_code === "minor_guard" || x.code === "minor_guard"));
    if (guard) {
      const e = new ApiError(r.status, "Adult and dating sites are not checked for this handle.", { code: "minor_guard" });
      e.reason = String(guard.reason || (typeof d === "string" ? d : "") || "").slice(0, 160);
      // When a profile's text was the reason, the server says which site and quotes the text.
      // Remote text: it is bounded here and again by readBlock, and only ever shown escaped.
      if (typeof guard.kind === "string") e.block = { kind: guard.kind.slice(0, 20), source: String(guard.source ?? "").slice(0, 80), snippet: String(guard.snippet ?? "").slice(0, 240), url: String(guard.url ?? "").slice(0, 600) };
      throw e;
    }
    if (r.status === 429) throw new ApiError(429, typeof d === "string" ? d : "Too many requests. Try again in a minute.", { code: j?.code || "rate_limited", retryAfter });
    if (typeof d === "string" && r.status < 500) throw new ApiError(r.status, d, { code: j.code || "" });
    if (typeof d === "string" && j.code) throw new ApiError(r.status, d, { code: j.code });
    throw new ApiError(r.status, "CrawlR hit an error running this. Try again in a moment.", { code: "server", raw: `HTTP ${r.status} ${typeof d === "string" ? d : r.statusText}`.trim() });
  }
  return r.json();
}

// Outcome of one source, used by the run log, the source cards and the AI prompt.
// "error" and "not found" are different things and must never be merged.
export function sourceOutcome(d) {
  if (!d) return { state: "error", text: "No response" };
  if (d.error || d.error_code) return { state: "error", text: String(d.message || d.error || "Failed"), detail: String(d.error_detail || ""), code: d.error_code || "" };
  if (d.skipped) return { state: "skipped", text: String(d.message || "Skipped") };
  if (d.found === false) return { state: "none", text: "Not found" };
  return { state: "ok", text: "" };
}

// ---- one count of what ran ---------------------------------------------------------------
// Did a source that answered actually return something? Used for the run log row and the tally,
// so "nothing found" means the same thing everywhere.
export function sourceHasResults(d) {
  if (!d || typeof d !== "object" || d.error || d.error_code || d.skipped || d.found === false) return false;
  // GitHub activity: an account with no public events answered, and has nothing to show.
  if (Array.isArray(d.hours_utc) && typeof d.events === "number") return d.events > 0;
  // The accounts and keys behind an address: an account, a key, or commits that carry the address.
  if (Array.isArray(d.accounts) && Array.isArray(d.keys)) return d.accounts.length > 0 || d.keys.length > 0 || (d.unattributed?.commits_seen || 0) > 0;
  if (d.found === true) return true;
  // A source that answers per site (platform check, adult site check): only a page that was read
  // is a result. Its own "total" may count the sites asked, not the pages found.
  // A sign-up check that says "taken" read nothing, so it is not a result: it counts nowhere but the Unverified tile.
  if (!d.link_check && Array.isArray(d.results) && d.results.some((r) => r && typeof r.state === "string")) return d.results.some((r) => r && r.state === "found");
  if (typeof d.total === "number") return d.total > 0;
  for (const k of ["results", "breaches", "emails", "hosts", "profiles", "subdomains", "candidates", "ports", "findings", "hops"]) {
    if (Array.isArray(d[k]) && d[k].some((r) => !r || typeof r !== "object" || (r.found !== false && r.open !== false && r.found !== null && !r.error))) return true;
  }
  if (d.records && typeof d.records === "object" && Object.values(d.records).some((v) => [].concat(v ?? []).length)) return true;
  if (d.verdict) return String(d.verdict).toUpperCase() !== "UNKNOWN";
  return !!(d.carrier || d.line_type || d.lookup_links || d.asn || d.grade || (d.number && typeof d.number === "object"));
}
// Some sources are several lookups in one answer: platform check asks each site, the avatar
// comparison fetches each image, the hash lookup asks four services, GitHub details has sections,
// the name search asks five directories, a phone lookup reads up to three sources.
// When none of them answered, the source failed even though the request succeeded. When only
// some did, it is partial. Returns null for a source that has no parts.
//   { answered, total, unit, failedText }
export function sourceCoverage(d) {
  if (!d || typeof d !== "object" || d.error || d.error_code || d.skipped) return null;
  const rows = Array.isArray(d.results) ? d.results.filter((r) => r && typeof r === "object") : [];
  // The link check: a page that was verified or found missing is an answer; blocked is not.
  if (d.link_check === true) return { answered: rows.filter((r) => ["verified", "not_found", "no_public_url"].includes(r.state)).length, total: rows.length, unit: "links", failedText: "no link could be checked" };
  if (rows.some((r) => typeof r.state === "string")) {
    // A site with no public page was never asked, like one left for a check by hand.
    const asked = rows.filter((r) => r.state !== "manual" && r.state !== "no_public_url");
    const answered = asked.filter((r) => r.state === "found" || r.state === "not_found" || r.state === "taken").length;
    // `checked` is the number of sites a request went to. A site that is never requested (it
    // cannot be told apart automatically) is not a site that failed to answer.
    const total = Number.isInteger(d.checked) && d.checked >= answered && d.checked <= asked.length ? d.checked : asked.length;
    return { answered, total, unit: "sites", failedText: "blocked by every site checked" };
  }
  if (rows.length && rows.every((r) => typeof r.id === "string" && ("hash" in r || "error" in r || "error_code" in r))) {
    return { answered: rows.filter((r) => r.hash && !r.error && !r.error_code).length, total: rows.length, unit: "images", failedText: "no image could be read" };
  }
  if (Array.isArray(d.failed_sources) && d.failed_sources.length) {
    const answered = ["malware_bazaar", "circl", "alienvault", "threatfox"].filter((k) => d[k] && typeof d[k] === "object" && (d[k].found === true || d[k].found === false) && !d[k].error && !d[k].error_code).length;
    return { answered, total: answered + d.failed_sources.length, unit: "sources", failedText: `no source could be asked (${d.failed_sources.join(", ")})` };
  }
  // A phone lookup is up to three sources in one answer: the numbering plan (offline), the
  // North American block lookup, and NumLookup with the investigator's key. One that failed or
  // was rate limited did not answer, so the lookup is partial and a flag count is a lower bound.
  if (d.number && typeof d.number === "object" && d.sources && typeof d.sources === "object" && !Array.isArray(d.candidates)) {
    const v = Object.values(d.sources).filter((s) => s && typeof s.state === "string");
    if (v.length) return { answered: v.filter((s) => s.state === "ok" || s.state === "none").length, total: v.length, unit: "sources", failedText: "no source could be asked" };
  }
  // The name search asks several directories in one request. One that failed or was rate limited
  // did not answer: it is unknown, never "nobody by this name".
  if (Array.isArray(d.candidates) && d.sources && typeof d.sources === "object" && Object.values(d.sources).some((s) => s && typeof s.state === "string")) {
    const v = Object.values(d.sources).filter((s) => s && typeof s.state === "string");
    return { answered: v.filter((s) => s.state === "ok" || s.state === "none").length, total: v.length, unit: "directories", failedText: "no directory could be asked" };
  }
  // The profile sources ask up to 25 sites in one request. Only "found" and "not found" say
  // whether the account is there (npm's "cannot tell" with its note is the site's own answer).
  // Blocked, rate limited, failed and unknown did not answer, and a site that was not asked (the
  // handle cannot exist there) is not part of the count. Unlike the platform check, a site that
  // did not answer has no row in the ledger, so a partial answer can hide a profile.
  if (Array.isArray(d.profiles) && d.sources && typeof d.sources === "object" && !Array.isArray(d.sources) && Object.values(d.sources).some((x) => x && typeof x.state === "string")) {
    const v = Object.values(d.sources).filter((x) => x && typeof x.state === "string" && x.state !== "not_asked");
    // No site was asked at all (the handle cannot exist on any of them): nothing answered, and
    // nothing failed. The lookup was not made, which is never "not found".
    if (!v.length) return { answered: 0, total: 0, unit: "profile sites", failedText: "no profile site answered", notAsked: "not asked: this handle cannot exist on any of the profile sites" };
    return { answered: v.filter((x) => x.state === "found" || x.state === "not_found" || (x.state === "unknown" && !!x.note && !x.error_code)).length, total: v.length, unit: "profile sites", failedText: "no profile site answered" };
  }
  // The accounts and keys behind an address: GitHub commit search, GitHub user search and the key
  // server. One that failed or was rate limited is unknown, never "no account" or "no key".
  if (Array.isArray(d.accounts) && Array.isArray(d.keys) && d.sources && typeof d.sources === "object") {
    const v = Object.values(d.sources).filter((x) => x && typeof x.state === "string");
    // only_skipped: GitHub returned commits for the address and none could be counted. The
    // lookup did not say "no commits", so it is not an answer: the source is partial.
    if (v.length) return { answered: v.filter((x) => (x.state === "ok" && x.only_skipped !== true) || x.state === "none").length, total: v.length, unit: "lookups", failedText: "no lookup gave a usable answer" };
  }
  // GitHub activity reads up to three pages of events. A later page that failed leaves a gap.
  if (Array.isArray(d.hours_utc) && d.complete === false && Number.isInteger(d.pages) && d.pages > 0) return { answered: d.pages, total: d.pages + 1, unit: "pages", failedText: "no page could be read" };
  if (d.sections && typeof d.sections === "object" && Object.keys(d.sections).length) {
    const v = Object.values(d.sections);
    return { answered: v.filter((x) => x === "ok").length, total: v.length, unit: "sections", failedText: "no section could be read" };
  }
  return null;
}
export const coverageText = (cv) => `partial: ${cv.answered} of ${cv.total} ${cv.unit} ${cv.unit === "images" || cv.unit === "sections" || cv.unit === "pages" ? "read" : cv.unit === "links" ? "checked" : "answered"}`;

// The one place that counts sources, for the case header, the run log summary and the
// "By source" tab in both modes. `names` maps a key in `collected` to the source's name.
//   ran          sources that were asked and came back, with an answer or a failure
//   answered     ran and did not fail            withResults  answered and returned something
//   partial      answered, but some of its parts did not (counted inside answered)
//   failed       ran and failed, or none of its parts answered (unknown, never "not found")
//   skipped      deliberately not run (not part of ran)
// Row states: "results", "none" (answered in full, nothing found), "partial" (answered in part,
// with or without results; never read as "nothing found"), "failed", "skipped". A source whose
// every part was left unasked (sourceCoverage `notAsked`) is "skipped" with `notAsked: true`: it
// is not part of ran, and the AI is told "not asked", never "not found".
// Follow-up lookups (GitHub details, Avatar comparison, Profile enrichment) are sources like any
// other: each is a request that can fail, has its own run log row and its own card. Values the
// browser makes itself (search links, the IP to ASN map for the graph) are not sources.
// A registry answering "no such record" (error_code not_found) is an answer, not a failure.
export function sourceTally(collected, names) {
  const rows = [];
  for (const [key, name] of Object.entries(names || {})) {
    const d = collected?.[key];
    if (!d || typeof d !== "object") continue;
    const o = sourceOutcome(d);
    const cv = sourceCoverage(d);
    const has = sourceHasResults(d);
    let state = d.skipped ? "skipped" : o.state === "error" && d.error_code !== "not_found" ? "failed" : has ? "results" : "none";
    let text = o.text;
    let notAsked = false;
    if (cv && state !== "skipped" && state !== "failed") {
      if (cv.notAsked && cv.total === 0) { state = "skipped"; text = cv.notAsked; notAsked = true; }
      else if (cv.total > 0 && cv.answered === 0) { state = "failed"; text = cv.failedText; }
      else if (cv.answered < cv.total) { state = "partial"; text = coverageText(cv); }
    }
    // listed: the parts that did not answer are sites (or, for the link check, links), and each is a row of its own in the
    // ledger ("Blocked by site", "Could not tell"). Nothing is missing from any count.
    rows.push({ key, name, state, hasResults: state !== "failed" && state !== "skipped" && has, text, detail: o.detail || "", code: o.code || "", ...(notAsked ? { notAsked: true } : {}), ...(state === "partial" && (cv.unit === "sites" || cv.unit === "links") ? { listed: true } : {}) });
  }
  const n = (s) => rows.filter((r) => r.state === s).length;
  const failed = n("failed"), skipped = n("skipped"), partial = n("partial");
  const ran = rows.length - skipped;
  return { ran, answered: ran - failed, withResults: rows.filter((r) => r.hasResults).length, partial, failed, skipped, rows };
}
// The partial sources that make a count a lower bound: the ones whose missing parts could hide
// rows (an image that was not read, a GitHub section, a link that was not checked). A per-site
// check (Platform check, Adult site check: sourceCoverage unit "sites") that some sites blocked
// is not one of them, because every site it asked is listed as a row whatever it answered. It
// stays "partial" in the run log and By source. When every site blocked it, sourceTally calls
// it failed, and a failed source always counts. The tiles and the brief's count line read this.
export const partialGaps = (rows) => (rows || []).filter((r) => r.state === "partial" && !r.listed);
export const tallyText = (t) => [`${plural(t.ran, "source")} ran`, t.ran ? `${fmtNum(t.withResults)} with results` : "", t.partial ? `${fmtNum(t.partial)} partial` : "", t.failed ? `${fmtNum(t.failed)} failed` : "", t.skipped ? `${fmtNum(t.skipped)} skipped` : ""].filter(Boolean).join(" · ");
// What the AI is told about one source: never "not found" for a source that did not answer.
// A source that was not asked is told as that: it says nothing either way.
export const statusForAi = (r) => (r.notAsked ? r.text : r.state === "failed" ? (/^blocked/.test(r.text) ? `blocked: ${r.text}` : `failed: ${r.text}`) : r.state === "partial" ? r.text : r.state === "none" ? "not found" : "ok");

export function aiHeaders() {
  const hdr = { "X-Ai-Provider": getProvider() };
  const k = userAiKey();
  if (k) hdr["X-Api-Key"] = k;
  return hdr;
}
export async function postAi(url, body, signal) {
  try {
    return await post(url, body, aiHeaders(), signal);
  } finally {
    if (!userAiKey()) refreshQuota();
  }
}

// ---- target detection (single source of truth) --------------------------------
const RE = {
  email: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
  domain: /^[a-z0-9]([a-z0-9-]*\.)+[a-z]{2,}$/i,
  hash: /^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$/i,
  name: /^[A-Za-z]{2,}\s+[A-Za-z]{2,}/,
};
export const looksLikeHeaders = (t) =>
  [/^Received:/mi, /^From:/mi, /^To:/mi, /^Subject:/mi, /^Message-ID:/mi, /^MIME-Version:/mi, /^Authentication-Results:/mi, /^Return-Path:/mi, /^DKIM-Signature:/mi]
    .filter((re) => re.test(t)).length >= 3;

// A dotted string is only a domain if it ends in a real TLD; "word.word" is a username.
// Ported from the classic UI's list, plus common newer/ccTLDs.
const TLDS = new Set(("com org net edu gov mil int io co dev app ai me us uk ca au de fr it es nl br ru cn jp kr in za mx ar cl se no fi dk pl cz at ch be pt ie nz sg hk tw ph th id my vn ae sa il tr gr ro hu bg hr sk si lt lv ee is lu mt cy eu ua by kz pk bd ng ke eg ma " +
  "info biz name pro museum coop aero cat jobs mobi tel travel asia post xxx xyz online site store tech space fun icu top wang club vip shop work ltd group live cloud digital world center network systems " +
  "solutions agency media design studio email zone guru ninja rocks lol wtf gg tv cc ly fm to sh so gl ws la page blog news tools security link run host website tk ml ga cf gq su").split(" "));

// A person's name of two or more words, as the server's person_name accepts it: letters from any
// script with hyphens, apostrophes, periods or a middle dot. A word with a dot between two longer
// parts ("john.smith", "example.com") is a handle or a host, never a name, and a single word stays
// a username unless the investigator picks Name.
const NAME_WORD = /^[\p{L}\p{M}'\u2019\u02bc.\u00b7-]+$/u, DOTTED_WORD = /[\p{L}\p{M}\p{N}_]{2,}\.[\p{L}\p{M}\p{N}_]{2,}/u;
export function looksLikeName(t) {
  const words = String(t ?? "").trim().split(/\s+/);
  return words.length > 1 && String(t).trim().length <= 80 && words.every((w) => NAME_WORD.test(w) && /\p{L}/u.test(w) && !w.startsWith("-") && !DOTTED_WORD.test(w));
}

// A phone number as people write it: with or without a +, with spaces, dashes, dots, slashes or
// parentheses, with a leading 00, with an extension, or as a vanity number after a toll-free or
// premium prefix (1-800-FLOWERS). It must not take a date, a year range, a decimal or an
// all-digit handle: bare digits are a phone number only at the lengths national numbers have.
const PHONE_EXT = /\s*(?:;ext=|ext\.?|extension|x|#)\s*\d{1,6}$/i;
// A pasted number as plain text: invisible format characters (the direction marks phones and
// contact apps wrap a number in) are dropped, every Unicode dash becomes "-", every Unicode space
// becomes " ", and runs of whitespace collapse. core.validate.phone_text on the server does the
// same; tests/fixtures/phone_text.json holds the pairs both suites assert.
export const normalizePhoneText = (input) => String(input ?? "").normalize("NFKC").replace(/\p{Cf}/gu, "").replace(/[\p{Pd}\u2212]/gu, "-").replace(/\p{Zs}/gu, " ").split(/\s+/).filter(Boolean).join(" ");
const VANITY = /^\+?(?:1[\s.-]*)?\(?(?:800|833|844|855|866|877|888|900)\)?[\s.-]+(?=[A-Za-z0-9\s.-]*[A-Za-z])[A-Za-z0-9](?:[\s.-]?[A-Za-z0-9]){6,10}$/;
const DATE_LIKE = /^(?:\d{4}[-./]\d{1,2}[-./]\d{1,2}|\d{1,2}[-./]\d{1,2}[-./]\d{2,4}|(?:19|20)\d\d\s*[-/]\s*(?:19|20)\d\d)$/;
export function looksLikePhone(input) {
  const t = normalizePhoneText(input);
  if (!t || t.length > 40) return false;
  if (VANITY.test(t)) return true;
  const body = t.replace(PHONE_EXT, "");
  if (!/^\+?[\d(][\d\s\-./()]*\d$/.test(body) || /[-./]{2}|\(\)/.test(body)) return false;
  const digits = body.replace(/\D/g, "").length;
  if (body.startsWith("+")) return digits >= 7 && digits <= 15;
  if (/^\(?00[\s\-.)]*[1-9]/.test(body)) return digits >= 9 && digits <= 17;
  if (DATE_LIKE.test(body) || /^\d+\.\d+$/.test(body)) return false;
  // Bare digits: ten (North America), eleven starting with 1, or a national number with its leading 0.
  if (/^\d+$/.test(body)) return (digits === 10 && /^[2-9]/.test(body)) || (digits === 11 && body[0] === "1") || (body[0] === "0" && digits >= 10 && digits <= 11);
  // Written in groups: at least seven digits, and no group longer than a subscriber number.
  return digits >= 7 && digits <= 15 && body.split(/[\s\-./()]+/).filter(Boolean).every((g) => g.length <= 8);
}

// ---- one reading of a typed target ---------------------------------------------------------------
// People paste a target as they found it: a URL with a scheme, a path and a port, an address in
// angle brackets or after "mailto:", a domain with a trailing dot or in its Unicode spelling, an
// IPv6 address in brackets. normalizeTarget reads that text once and says what it is and what its
// plain form is. core/normalize.py is the same function on the server, and
// tests/fixtures/target_text.json holds the pairs both suites assert: change the two together.
//   kind      "email", "ip", "asn", "host" or "" (anything else: a handle, a name, a phone number, a hash)
//   value     the plain form (ASCII and lower case for a host; the local part of an address as typed)
//   display   the Unicode spelling of an internationalized name, when it differs from value
//   explicit  the text had a scheme ("https://" or "//"), so the host is a host whatever its last label is
const SCHEME = /^[a-z][a-z0-9+.\-]*:\/\//i, MAILTO = /^mailto:/i, BRACKETED = /^(?:[\s\S]*\s)?<([^<>\s]+)>$/;
const EMAIL_TEXT = /^([^\s@<>:/,]+)@([^\s@<>:/?#,]+)$/, ASN_TEXT = /^as\s*(\d{1,10})$/i, PORT = /^\d{1,5}$/;
const IPV4 = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const V6_BRACKET = /^\[([^\[\]]+)\](?::(\d{1,5}))?$/;
// ASCII that never appears in a host name. Non-ASCII is left for the IDNA step to judge.
const BAD_ASCII = /[\x00-\x2c\x2f\x3a-\x40\x5b-\x5e\x60\x7b-\x7f]/;
const HOSTNAME = /^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$/;
const other = (value) => ({ kind: "", value, display: "", explicit: false });
// The canonical spelling of an IPv6 address, or "" when the text is not one. The URL parser does
// the reading; a zone ("%eth0") is refused, as on the server.
function ipv6(text) {
  if (text.includes("%") || !text.includes(":") || /[^0-9a-f:.]/i.test(text)) return "";
  try { return new URL(`http://[${text}]/`).hostname.slice(1, -1); } catch { return ""; }
}
// One label in its ASCII form, or "" when it cannot be a label. The URL parser does the IDNA step.
function asciiLabel(label) {
  if (/^[\x00-\x7f]*$/.test(label)) return label;
  let out = "";
  try { out = new URL(`http://${label}.a/`).hostname.slice(0, -2); } catch { return ""; }
  return out.includes(".") || !/^[a-z0-9-]+$/.test(out) ? "" : out;
}
function hostText(text) {
  const host = text.toLowerCase();
  if (!host.includes(".") || BAD_ASCII.test(host) || /\s/u.test(host)) return ["", ""];
  const labels = host.split(".").map(asciiLabel);
  if (!labels.every(Boolean)) return ["", ""];
  const ascii = labels.join(".");
  return HOSTNAME.test(ascii) ? [ascii, host] : ["", ""];
}
function emailText(text) {
  let candidate = text;
  if (MAILTO.test(candidate)) candidate = candidate.replace(MAILTO, "").split("?")[0];
  else { const m = BRACKETED.exec(candidate); if (m && m[1].includes("@")) candidate = m[1]; }
  const m = EMAIL_TEXT.exec(candidate);
  if (!m) return null;
  let [, local, domain] = m;
  if (domain.endsWith(".") && !domain.endsWith("..")) domain = domain.slice(0, -1);
  const [ascii, unicode] = hostText(domain);
  // Not a domain this function can spell. It is still an address, so it is refused as one.
  if (!ascii) return { kind: "email", value: `${local}@${domain.toLowerCase()}`, display: "", explicit: false };
  return { kind: "email", value: `${local}@${ascii}`, display: unicode !== ascii ? `${local}@${unicode}` : "", explicit: false };
}
export function normalizeTarget(input) {
  const raw = String(input ?? "").trim();
  // Invisible format characters (direction marks around a pasted address) are not part of it.
  const text = raw.replace(/\p{Cf}/gu, "").trim();
  if (!text || text.includes(",")) return other(raw);
  const explicit = SCHEME.test(text) || text.startsWith("//");
  if (!explicit || MAILTO.test(text)) { const found = emailText(text); if (found) return found; }
  const asn = ASN_TEXT.exec(text);
  if (asn) return { kind: "asn", value: "AS" + (asn[1].replace(/^0+/, "") || "0"), display: "", explicit: false };
  if (/\s/u.test(text)) return other(raw);
  // A host, with whatever a URL puts around it: scheme, credentials, port, path, query, fragment.
  const rest = SCHEME.test(text) ? text.replace(SCHEME, "") : explicit ? text.slice(2) : text;
  let authority = rest.split(/[/?#]/)[0];
  if (authority.includes("@")) { if (!explicit) return other(raw); authority = authority.slice(authority.lastIndexOf("@") + 1); }
  const colons = authority.split(":").length - 1;
  const bracketed = V6_BRACKET.exec(authority);
  if (bracketed || colons >= 2) { const addr = ipv6(bracketed ? bracketed[1] : authority); return addr ? { kind: "ip", value: addr, display: "", explicit } : other(raw); }
  let host = authority;
  if (colons === 1) { const [h0, port] = authority.split(":"); if (!PORT.test(port)) return other(raw); host = h0; }
  if (host.endsWith(".") && !host.endsWith("..")) host = host.slice(0, -1);
  if (IPV4.test(host)) return { kind: "ip", value: host, display: "", explicit };
  const [ascii, unicode] = hostText(host);
  if (!ascii) return other(raw);
  return { kind: "host", value: ascii, display: unicode !== ascii ? unicode : "", explicit };
}

// What a typed target is and the text a run should use for it. Every box asks this, so a pasted
// URL, an address in angle brackets or an IPv6 address is read the same way wherever it is typed.
//   text     the target to run: the plain form for an address, a host, an IP or an ASN; else the text as typed
//   type     what detect() answers
//   known    "domain" when the text had a scheme, so the host is a domain even if the list of
//            top-level domains above does not have its last label (pass it to reconType)
//   display  the Unicode spelling of an internationalized name, for the "read as" line
// ---- an address the email sources take ---------------------------------------------------------
// The server's rule (core/validate.py email), so the page sends exactly what the server accepts:
// 1 to 64 of a to z, digits and . _ % + - before the @, a hostname with a dot after it, at most
// 254 characters, no leading hyphen and no two dots in a row. tests/fixtures/email_text.json is
// asserted by both suites. emailProblem says which rule an address-shaped text breaks, or "".
const EMAIL_STRICT = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,63}$/;
export const emailUsable = (text) => { const v = String(text ?? ""); return v.length <= 254 && EMAIL_STRICT.test(v) && !v.startsWith("-") && !v.includes(".."); };
export function emailProblem(text) {
  const n = normalizeTarget(text), v = n.kind === "email" ? n.value : String(text ?? "").trim();
  const m = /^([^\s@]+)@([^\s@]+)$/.exec(v);
  if (!m || emailUsable(v)) return "";
  const [, local, domain] = m;
  if (v.includes("..")) return "It has two dots in a row.";
  if (v.startsWith("-")) return "It starts with a hyphen.";
  if (local.length > 64) return `The part before the @ is at most 64 characters. This has ${local.length}.`;
  const odd = [...new Set([...local].filter((ch) => !/[A-Za-z0-9._%+-]/.test(ch)))];
  if (odd.length) return `The part before the @ has characters the email sources do not take (${odd.slice(0, 5).join(" ")}).`;
  if (v.length > 254) return `An address is at most 254 characters. This has ${v.length}.`;
  if (!domain.includes(".")) return "The part after the @ is not a domain with a dot.";
  return "The part after the @ is not a valid domain.";
}

export function readTarget(input) {
  const raw = String(input ?? "").trim();
  if (!raw) return { text: "", type: "", known: "", display: "" };
  if (looksLikeHeaders(raw)) return { text: raw, type: "headers", known: "", display: "" };
  const n = normalizeTarget(raw);
  if (n.kind === "email" && emailUsable(n.value)) return { text: n.value, type: "email", known: "", display: n.display };
  if (n.kind === "asn" || n.kind === "ip") return { text: n.value, type: n.kind, known: "", display: "" };
  // A dotted name is a domain when it came with a scheme or ends in a listed top-level domain.
  // "word.word" with neither stays what it was: a handle, with the other reading offered (choices).
  // A name spelled with letters outside ASCII cannot be a handle, so with a plain ASCII ending it
  // is a domain. ("josé.garcía" ends in no such thing and stays text.)
  const idn = n.kind === "host" && !!n.display && n.display !== n.value && /^[a-z]{2,63}$/.test(n.value.split(".").pop());
  if (n.kind === "host" && (n.explicit || idn || TLDS.has(n.value.split(".").pop()))) return { text: n.value, type: "domain", known: n.explicit || idn ? "domain" : "", display: n.display };
  return { text: raw, type: detectText(raw), known: "", display: "" };
}
function detectText(t) {
  if (t.includes(",")) return "multi";
  if (emailUsable(t)) return "email";
  if (RE.hash.test(t)) return "hash";
  if (looksLikePhone(t)) return "phone";
  if (RE.name.test(t) || looksLikeName(t)) return "name";
  return "username";
}
export const detect = (input) => readTarget(input).type;

// ---- text no username source can search ----------------------------------------------------------
// "Username" is what the detector calls anything it cannot place, so this is where a handle with
// a space, a non-Latin handle or half an email address ends up. The server takes 1 to 64 letters,
// digits, dots, hyphens and underscores (core/validate.py username). Anything else used to be
// dropped with one grey line in the run log. notSearchable says why in a sentence, and offers
// what the text could have been meant as. An offer is only ever a button: nothing runs without a click.
const HANDLE_TEXT = /^[A-Za-z0-9._-]{1,64}$/;
const NAME_WORDS = /^[\p{L}\p{M}'.·-]+(?: [\p{L}\p{M}'.·-]+)*$/u;
export const handleOf = (text) => String(text ?? "").trim().replace(/^@+/, "");
export const handleUsable = (handle) => HANDLE_TEXT.test(handle) && !handle.startsWith("-");
const asHandle = (value, one) => (handleUsable(value) ? [{ to: "investigate", type: "username", value, label: `Search ${value} as ${one ? "one username" : "a username"}` }] : []);
// A name search takes letters from any script, 2 to 80 characters (core/validate.py person_name).
const asName = (value) => (value.length >= 2 && value.length <= 80 && NAME_WORDS.test(value) && /\p{L}/u.test(value) ? [{ to: "investigate", type: "name", value, label: "Search it as a name" }] : []);
export function notSearchable(target) {
  const handle = handleOf(target);
  if (!handle || handleUsable(handle)) return null;
  const done = (message, offers) => { const seen = new Set(); return { message, offers: offers.filter((o) => !seen.has(o.type + o.value) && seen.add(o.type + o.value)).slice(0, 3) }; };
  const words = handle.split(/\s+/).filter(Boolean);
  if (handle.includes("@")) {
    // Half an address. The part before the @ may be a handle and the part after it a domain.
    const local = handle.slice(0, handle.indexOf("@")).trim(), host = normalizeTarget(handle.slice(handle.lastIndexOf("@") + 1));
    const domain = host.kind === "host" && TLDS.has(host.value.split(".").pop()) ? [{ to: "recon", type: "domain", value: host.value, label: `Open ${host.value} in Recon` }] : [];
    // One @ and something either side: it is shaped like an address and breaks one of the rules.
    const why = emailProblem(handle);
    if (why) return done(`That looks like an email address, but no email source takes it. ${why}`, [...asHandle(local), ...domain]);
    return done("That looks like an email address, but not a complete one. An address has one @ and a domain with a dot, as in name@example.com.", [...asHandle(local), ...domain]);
  }
  if (words.length > 1) {
    const spaced = words.join(" ");
    return done("A username has no spaces, so no username source can search this.", [...asHandle(words.join(""), true), ...asName(spaced)]);
  }
  if (handle.length > 64 && HANDLE_TEXT.test(handle.slice(0, 64))) return done(`A username is at most 64 characters. This has ${handle.length}.`, []);
  if (handle.startsWith("-") && HANDLE_TEXT.test(handle)) return done("A username cannot start with a hyphen.", asHandle(handle.replace(/^-+/, "")));
  // One word with characters the sources do not take: name them, and offer the text without them.
  const odd = [...new Set([...handle].filter((ch) => !/[A-Za-z0-9._-]/.test(ch)))];
  const shown = odd.slice(0, 5).join(" ") + (odd.length > 5 ? " and more" : "");
  // "name#1234" is how one chat service used to write its handles: the part before the # is the handle.
  const tagged = /^([^#]+)#\d{1,6}$/.exec(handle);
  const kept = [...handle].filter((ch) => /[A-Za-z0-9._-]/.test(ch)).join("").replace(/^-+/, "");
  return done(`Username sources take only the letters a to z, digits, dots, hyphens and underscores. This has other characters (${shown}).`, [...(tagged ? asHandle(tagged[1]) : []), ...asHandle(kept), ...asName(handle)]);
}
// ---- text that reads two ways ------------------------------------------------------------------
// A profile address names a site and a person. "john.smith" may be a handle or, on a top-level
// domain the detector does not list, a domain. The page does not guess: choices() gives both
// readings, the Investigate one first. The box the text was typed into decides which one runs
// (Investigate: the first, Recon: the second), and the landing box, which is neither, asks.
// blocking: false marks an offer beside a reading that is not in doubt (www.example.com).
const PROFILE_SITES = [
  { site: "GitHub", hosts: ["github.com"], path: /^\/([^/]+)\/?$/, not: ["orgs", "settings", "login", "join", "about", "features", "pricing", "explore", "topics", "marketplace", "sponsors", "notifications", "search", "apps", "collections", "trending", "enterprise", "security", "contact", "site", "new"] },
  { site: "X", hosts: ["x.com", "twitter.com"], path: /^\/([^/]+)\/?$/, not: ["home", "explore", "search", "i", "settings", "login", "signup", "notifications", "messages", "compose", "tos", "privacy", "hashtag", "intent", "share"] },
  { site: "Instagram", hosts: ["instagram.com"], path: /^\/([^/]+)\/?$/, not: ["p", "reel", "reels", "explore", "accounts", "stories", "direct", "about", "developer", "legal", "tv"] },
  { site: "Reddit", hosts: ["reddit.com"], path: /^\/(?:user|u)\/([^/]+)\/?$/, not: [] },
  { site: "LinkedIn", hosts: ["linkedin.com"], path: /^\/in\/([^/]+)\/?$/, not: [] },
  { site: "TikTok", hosts: ["tiktok.com"], path: /^\/@([^/]+)\/?$/, not: [] },
  { site: "YouTube", hosts: ["youtube.com"], path: /^\/@([^/]+)(?:\/(?:videos|shorts|streams|about|featured|playlists|community)?)?\/?$/, not: [] },
  { site: "Twitch", hosts: ["twitch.tv"], path: /^\/([^/]+)\/?$/, not: ["directory", "videos", "settings", "subscriptions", "downloads", "jobs", "p", "search", "turbo", "store", "login", "signup", "wallet", "drops", "inventory", "privacy"] },
];
// The site and the handle in a profile address, typed with or without its scheme: { site, host,
// handle } or null. Only the address of a profile itself: a post, a repository or a settings
// page is not one. An address on any other host of the shape /@name or /users/name is read as a
// Mastodon-style profile. Nothing is fetched: this reads the text.
export function profileAddress(input) {
  const raw = String(input ?? "").trim();
  if (!raw || /\s/.test(raw) || raw.length > 300 || /^[^/]*@[^/]*$/.test(raw.replace(SCHEME, ""))) return null;
  let u;
  try { u = new URL(SCHEME.test(raw) ? raw.replace(/^\/\//, "https://") : `https://${raw}`); } catch { return null; }
  if (!/^https?:$/.test(u.protocol) || u.username || u.password || u.port) return null;
  const n = normalizeTarget(u.hostname);
  if (n.kind !== "host") return null;
  const host = n.value.replace(/^(?:www|m|mobile|old|new)\./, "");
  let path; try { path = decodeURIComponent(u.pathname); } catch { return null; }
  const found = (site, handle) => (handleUsable(handle) ? { site, host, handle } : null);
  for (const s of PROFILE_SITES) if (s.hosts.includes(host)) { const m = s.path.exec(path); return m && !s.not.includes(m[1].toLowerCase()) ? found(s.site, m[1]) : null; }
  const m = /^\/(?:@|users\/)([^/@]+)\/?$/.exec(path);
  return m && (n.explicit || SCHEME.test(raw) || TLDS.has(host.split(".").pop())) ? found("a Mastodon-style site", m[1]) : null;
}
export function choices(input) {
  const raw = String(input ?? "").trim();
  if (!raw) return null;
  const p = profileAddress(raw);
  if (p) return { blocking: true, kind: "profile", question: `This is the address of a profile on ${p.site}.`, options: [
    { to: "investigate", type: "username", value: p.handle, label: `Search ${p.handle} as a username` },
    { to: "recon", type: "domain", value: p.host, label: `Open ${p.host} in Recon` }] };
  const n = normalizeTarget(raw), r = readTarget(raw);
  // A dotted name on a top-level domain the detector does not list, typed with no scheme.
  if (r.type === "username" && n.kind === "host" && !n.explicit && handleUsable(handleOf(raw))) return { blocking: true, kind: "tld", question: "Domain or username?", options: [
    { to: "investigate", type: "username", value: handleOf(raw), label: `Search ${handleOf(raw)} as a username` },
    { to: "recon", type: "domain", value: n.value, label: `Open ${n.value} in Recon` }] };
  // "www." is one host of a domain. The domain itself is usually what was meant.
  if (r.type === "domain" && /^www\./.test(r.text) && normalizeTarget(r.text.slice(4)).kind === "host") return { blocking: false, kind: "www", question: "www is one host of this domain.", options: [
    { to: "recon", type: "domain", value: r.text.slice(4), label: `Open ${r.text.slice(4)} instead` }] };
  return null;
}
// The line under a box for text that reads two ways: the question and one button per reading.
// A button starts that case on a click (data-search-as, handled in app.js). `skip`: the reading
// the box already runs, which needs no button there.
export function choiceHtml(ch, skip = "") {
  if (!ch) return "";
  const opts = ch.options.filter((o) => o.to !== skip);
  return opts.length ? h`<span class="choice"><span class="choice-q">${ch.question}</span> ${raw(opts.map((o) => h`<button type="button" class="btn btn-sm" data-search-as="${o.to}" data-value="${o.value}" data-search-type="${o.type}">${o.label}</button>`).join(" "))}</span>` : "";
}
// ---- an address that is not on the public internet ---------------------------------------------
// What kind of address a private or reserved one is, or "" for a public one. The server refuses
// these in one place (core/validate.py ip_scope, which holds the same table), so the page says so
// before a run starts and sends nothing. tests/fixtures/ip_scope.json is asserted by both suites.
const SCOPES = [
  ["a private network address", ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"]],
  ["a loopback address", ["127.0.0.0/8", "::1/128"]],
  ["a link-local address", ["169.254.0.0/16", "fe80::/10"]],
  ["a carrier NAT address", ["100.64.0.0/10"]],
  ["a documentation address", ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"]],
  ["a multicast address", ["224.0.0.0/4", "ff00::/8"]],
  ["a reserved address", ["0.0.0.0/8", "192.0.0.0/29", "198.18.0.0/15", "240.0.0.0/4", "::/128", "64:ff9b:1::/48", "100::/64", "2001::/23"]],
];
// An address as { bits, n }: 32 or 128, and its value. null when the text is not an address.
function ipNumber(text) {
  const t = String(text ?? "");
  if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(t)) { const p = t.split(".").map(Number); return p.every((x) => x <= 255) ? { bits: 32, n: p.reduce((a, x) => a * 256n + BigInt(x), 0n) } : null; }
  const v6 = ipv6(t);
  if (!v6) return null;
  const [head, tail] = v6.split("::"), a = head ? head.split(":") : [], b = tail ? tail.split(":") : [];
  const groups = v6.includes("::") ? [...a, ...Array(8 - a.length - b.length).fill("0"), ...b] : a;
  return groups.length === 8 ? { bits: 128, n: groups.reduce((acc, g) => acc * 65536n + BigInt(parseInt(g, 16)), 0n) } : null;
}
const inNet = (ip, net) => { const [base, len] = net.split("/"), b = ipNumber(base); return !!b && b.bits === ip.bits && (ip.n >> BigInt(ip.bits - Number(len))) === (b.n >> BigInt(ip.bits - Number(len))); };
export function ipScope(text) {
  let ip = ipNumber(text);
  if (!ip) return "";
  if (ip.bits === 128) {
    // An IPv4 address carried inside an IPv6 one is judged, and named, as the IPv4 address:
    // mapped (::ffff:a.b.c.d), 6to4 (2002:AABB:CCDD::) and Teredo (the client, stored inverted).
    const low = ip.n & 0xffffffffn;
    if (ip.n >> 32n === 0xffffn) ip = { bits: 32, n: low };
    else if (ip.n >> 112n === 0x2002n) ip = { bits: 32, n: (ip.n >> 80n) & 0xffffffffn };
    else if (ip.n >> 96n === 0x20010000n) ip = { bits: 32, n: low ^ 0xffffffffn };
  }
  for (const [label, nets] of SCOPES) if (nets.some((net) => inNet(ip, net))) return label;
  return "";
}
export const notPublic = (scope) => `This is ${scope}. CrawlR only looks up public addresses, so nothing was asked.`;
// The sentence for a target that is such an address, or "".
export function ipProblem(input) { const r = readTarget(input); const scope = r.type === "ip" ? ipScope(r.text) : ""; return scope ? notPublic(scope) : ""; }

// Text made of numbers and dots that is not an IP address is searched as a username. Say so.
export function numberHint(input) {
  const raw = String(input ?? "").trim();
  const closed = ipProblem(raw);
  if (closed) return closed.replace(", so nothing was asked.", ", so it will not be searched.");
  // Text shaped like an address that no email source takes: the same reason the case will give.
  const why = raw.replace(/^@+/, "").includes("@") && readTarget(raw).type === "username" ? emailProblem(raw) : "";
  if (why) return `Not a usable email address. ${why}`;
  if (!/^\d+(?:\.\d+)+$/.test(raw) || readTarget(raw).type !== "username") return "";
  return "Not an IP address: an IPv4 address is four numbers from 0 to 255. It will be searched as a username.";
}

// "name+tag@example.com" is delivered to name@example.com. Sources index an address as it was
// given to them, so the tagged form is a search of its own and often finds nothing: "" or the base address.
export function baseAddress(email) {
  const m = /^([^@+]+)\+[^@]*@([^@]+)$/.exec(String(email ?? "").trim());
  return m ? `${m[1]}@${m[2]}` : "";
}
// The line under a box when the target that will run is not the text as typed: a URL cut down to
// its host, an address taken out of angle brackets, an internationalized name in its ASCII form.
// "" when the two are the same.
export function readAs(input) {
  const raw = String(input ?? "").trim(), r = readTarget(raw);
  if (!r.text || r.text === raw) return "";
  return r.display && r.display !== r.text ? `Read as ${r.text} (${r.display})` : `Read as ${r.text}`;
}
export const TYPE_LABEL = { email: "Email", username: "Username", domain: "Domain", ip: "IP address", asn: "ASN", hash: "Hash", phone: "Phone", name: "Name", headers: "Email headers", multi: "Multiple targets" };
export const INVESTIGATE_TYPES = ["username", "email", "hash", "phone", "name"];
export const RECON_TYPES = ["domain", "ip", "asn"];
// The type of a Recon target whose kind is already KNOWN. detect() calls a dotted name a domain
// only when its last label is on the list of top-level domains above, so that typed text such as
// "maria.co" or "word.word" is not opened as a domain by accident. A lead is different: it came
// from a website field or from the part of an address after the @, so it IS a domain whatever its
// last label is (a newer TLD, a private one). For a value known to be a domain that has the shape
// of one, the known type stands. Typed input never passes `known`, so detection is not loosened.
export const reconType = (target, known = "") => {
  const t = String(target ?? "").trim(), d = detect(t);
  return RECON_TYPES.includes(d) ? d : known === "domain" && RE.domain.test(t) && t.length <= 253 ? "domain" : d;
};

// ---- keyboard helpers -------------------------------------------------------------
// Roving tabindex for a group of tabs or radios: one tab stop, arrows move, Home/End jump.
// `select(el)` is called when the user lands on an item.
export function roving(container, itemSel, select) {
  const items = () => $$(itemSel, container).filter((el) => !el.disabled);
  const sync = () => { const all = items(); const cur = all.find((el) => el.getAttribute("aria-selected") === "true" || el.getAttribute("aria-checked") === "true") || all[0]; all.forEach((el) => (el.tabIndex = el === cur ? 0 : -1)); };
  container.addEventListener("keydown", (e) => {
    const all = items(); const i = all.indexOf(e.target.closest(itemSel)); if (i < 0) return;
    const next = { ArrowRight: i + 1, ArrowDown: i + 1, ArrowLeft: i - 1, ArrowUp: i - 1, Home: 0, End: all.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const el = all[(next + all.length) % all.length];
    select(el); sync(); (container.contains(el) ? el : items().find((x) => x.tabIndex === 0))?.focus();
  });
  sync();
  return sync;
}
export const fmtAgo = (ts) => { const s = Math.max(0, (Date.now() - ts) / 1000); return s < 90 ? "just now" : s < 3600 ? `${Math.round(s / 60)} min ago` : s < 86400 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`; };
export function download(name, content, type) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([content], { type })); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}
export const slug = (s) => String(s).replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "").slice(0, 60) || "case";

// ---- how a source knows ---------------------------------------------------------------
// Three plain words, shown beside every source, so a hit can be weighed by where it came from.
export const HOW = {
  record: { word: "direct", means: "asks the system that holds the answer" },
  index: { word: "index", means: "a third party's copy, which can be out of date" },
  guess: { word: "heuristic", means: "inferred from how a site responds, so a hit is a lead to check" },
};
export const howTag = (k) => (HOW[k] ? `<span class="src-how ${k}">${esc(HOW[k].word)}</span>` : "");
export const HOW_LEGEND = Object.values(HOW).map((v) => `<b>${esc(v.word)}</b> ${esc(v.means)}`).join(". ") + ".";

// ---- site and person marks ----------------------------------------------------------------
// One square mark for a site or a person. A thumbnail is only ever the small data URI the server's
// avatar comparison made (checked again here); a favicon comes from the icon service by host name
// alone, never with a handle; and the initials sit underneath both, so a missing or failed image
// leaves the badge. Callers pass favicon: false for rows that must stay text (adult and dating
// sites, name candidates). The image element is removed on error by the listener below: no inline handler.
export const initialsOf = (s) => (String(s ?? "").replace(/[^A-Za-z0-9 ]/g, " ").trim().split(/\s+/).map((w) => w[0]).join("").slice(0, 2) || "?").toUpperCase();
// favicon is off unless the caller says the row may have one (see mayFavicon in present.js); the
// icon is asked for by registrable domain only, and never for a domain that carries the handle.
export function mark(name, { url = "", thumb = "", favicon = false, handle = "", cls = "" } = {}) {
  const img = safeThumb(thumb);
  const host = favicon && !img && url ? iconDomain(url, handle) : "";
  return `<span class="mark${cls ? ` ${esc(cls)}` : ""}" aria-hidden="true"><span class="mark-l">${esc(initialsOf(name))}</span>${img ? `<img class="mark-thumb" src="${esc(img)}" alt="" width="48" height="48" decoding="async">` : host ? `<img class="mark-fav" src="https://icons.duckduckgo.com/ip3/${esc(host)}.ico" alt="" width="18" height="18" loading="lazy" decoding="async" referrerpolicy="no-referrer">` : ""}</span>`;
}
globalThis.document?.addEventListener?.("error", (e) => { if (e.target?.matches?.(".mark img, .dossier .avatar img")) e.target.remove(); }, true);
globalThis.document?.addEventListener?.("load", (e) => { if (e.target?.matches?.(".mark img")) e.target.classList.add("on"); }, true);
