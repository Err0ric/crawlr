// Profile pages on the large social sites for a name, through Brave Search with the
// investigator's own key (POST /api/recon/social-search). Pure: this file reads the answer and
// writes the panel. investigate.js holds the click and the request.
//
// The rules of this panel:
//   - it runs on a click only, and each click is six requests on the investigator's own key
//   - a row is the address of a public profile page, its handle and the page title. Nothing else
//     of a search result is read: no snippet, no picture, no date
//   - a row is a candidate. Sharing a name is not being the person, so no row is a finding, and
//     none goes into "What we know", the brief, the report or the AI input
//   - the rows are not part of the case: they are not saved with it and not exported, as Brave's
//     terms allow transient use only. They are gone when the case is closed or the page reloads
//   - a site that could not be asked is said to be unknown, never "nobody there"
import { h, raw, link, plural, profileAddress } from "./core.js";
import { classifyLink } from "./links.js";

export const SOCIAL_SITES = ["Instagram", "X", "TikTok", "YouTube", "Reddit", "LinkedIn"];
export const SOCIAL_REQUESTS = SOCIAL_SITES.length;
// Searches from this page until it is reloaded. The server has its own limit per minute.
export const SOCIAL_CAP = 10;
export const SOCIAL_MAX_ROWS = 40;
export const SOCIAL_NOT_THEIRS = "These pages carry the name. That does not make any of them the person you mean.";
export const SOCIAL_NOT_KEPT = "These rows are not saved with the case and are not in the export or the report.";

const text = (v, max) => (typeof v === "string" ? v.replace(/\s+/g, " ").trim().slice(0, max) : "");
const STATES = new Set(["ok", "none", "failed"]);

// The answer as the page will use it, or null when it is not an answer at all. Every address is
// read again here: a row is kept only when its address is a profile page on the site it names,
// with the handle it names. So an answer cannot put any other link on the page.
export function readSocial(answer) {
  if (!answer || typeof answer !== "object" || Array.isArray(answer)) return null;
  const error = text(answer.error, 300);
  const profiles = [], seen = new Set();
  for (const p of Array.isArray(answer.profiles) ? answer.profiles : []) {
    if (!p || typeof p !== "object" || !SOCIAL_SITES.includes(p.site) || typeof p.url !== "string" || typeof p.handle !== "string") continue;
    const at = profileAddress(p.url);
    if (!at || at.site !== p.site || at.handle !== p.handle || !/^https:\/\//.test(p.url) || /[?#]/.test(p.url)) continue;
    const key = `${p.site}:${p.handle.toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    profiles.push({ site: p.site, handle: p.handle, url: p.url, title: text(p.title, 120) });
    if (profiles.length >= SOCIAL_MAX_ROWS) break;
  }
  const given = answer.sites && typeof answer.sites === "object" && !Array.isArray(answer.sites) ? answer.sites : {};
  const sites = {};
  for (const name of SOCIAL_SITES) {
    const s = Object.hasOwn(given, name) && given[name] && typeof given[name] === "object" ? given[name] : null;
    // A site the answer does not speak of was not asked: unknown.
    sites[name] = s && STATES.has(s.state) ? { state: s.state, ...(s.state === "failed" ? { error: text(s.error, 200) || "It could not be asked." } : {}) } : { state: "unasked" };
  }
  // A row for a site that did not answer "ok" would contradict that site's own state.
  const kept = profiles.filter((p) => sites[p.site].state === "ok");
  for (const name of SOCIAL_SITES) if (sites[name].state === "ok" && !kept.some((p) => p.site === name)) sites[name] = { state: "none" };
  if (error) return { failed: true, error, auth: answer.error_code === "auth", profiles: [], sites };
  if (!SOCIAL_SITES.some((n) => sites[n].state !== "unasked")) return null;
  return { failed: false, profiles: kept, sites };
}

const list = (a) => (a.length < 2 ? a.join("") : `${a.slice(0, -1).join(", ")} and ${a[a.length - 1]}`);

// What the search said, in words, with the three states apart.
export function socialSummary(r) {
  if (!r || r.failed) return "";
  const of = (st) => SOCIAL_SITES.filter((n) => r.sites[n].state === st);
  const down = [...of("failed"), ...of("unasked")];
  const parts = [];
  if (r.profiles.length) parts.push(`${plural(r.profiles.length, "profile page")} on ${list(of("ok"))}.`);
  if (of("none").length) parts.push(`${list(of("none"))} answered and had no profile page with this name.`);
  if (down.length) parts.push(`${list(down)} could not be asked, so ${down.length === 1 ? "that one is" : "those are"} unknown, not "nobody there".`);
  return parts.join(" ");
}

// The panel for a name case. phase: "idle" | "busy" | "done". used: searches made from this page.
export function socialPanel({ name = "", hasKey = false, phase = "idle", result = null, used = 0 } = {}) {
  if (!name) return "";
  const left = Math.max(0, SOCIAL_CAP - used);
  const head = h`<strong>Social sites</strong>`;
  const what = `Searches ${list(SOCIAL_SITES)} for public profile pages with this exact name, through Brave Search.`;
  if (!hasKey) return h`<div class="notice" role="note" id="socialPanel">${raw(head)}<span>${what} It needs your own Brave Search API key, and CrawlR has none of its own. <button type="button" class="btn btn-sm" data-open-settings>Add a key in Settings</button></span></div>`;
  const cost = `One search is ${SOCIAL_REQUESTS} requests on your key, and the name goes to Brave.`;
  const button = phase === "busy" ? h`<button type="button" class="btn btn-sm" disabled>Searching…</button>`
    : left ? h`<button type="button" class="btn btn-sm" data-social-search>${phase === "done" ? "Search again" : "Search social sites"}</button>`
    : h`<span class="dim small">${plural(SOCIAL_CAP, "search", "searches")} made from this page. Reload it to make more.</span>`;
  if (phase !== "done" || !result) return h`<div class="notice" role="note" id="socialPanel">${raw(head)}<span>${what} ${cost} ${raw(button)}</span></div>`;
  if (result.failed) return h`<div class="notice err" role="note" id="socialPanel">${raw(head)}<span>Not searched: ${result.error} That says nothing about this name. ${raw(result.auth ? h`<button type="button" class="btn btn-sm" data-open-settings>Open Settings</button>` : button)}</span></div>`;
  const rows = result.profiles.map((p) => {
    const l = classifyLink({ url: p.url, want: "templated_unverified", site: p.site, subjects: [p.handle] });
    if (l.link_kind !== "templated_unverified") return "";
    return h`<li data-social-row><span class="tag">${p.site}</span> ${raw(link(l.url, p.handle, "", { kind: l.link_kind }))}${p.title ? raw(h` <span class="muted small">${p.title}</span>`) : ""} <button type="button" class="btn btn-sm ev-act" data-pivot="investigate" data-value="${p.handle}" data-pivot-type="username" data-via="${p.handle}" data-via-source="Social site search" data-confirm-run="1" aria-label="Investigate this: ${p.handle}">Investigate this</button></li>`;
  }).filter(Boolean);
  const gap = SOCIAL_SITES.some((n) => result.sites[n].state === "failed" || result.sites[n].state === "unasked");
  return h`<div class="notice${gap ? " err" : ""}" role="note" id="socialPanel">${raw(head)}<span>${socialSummary(result)}</span>${raw(rows.length ? `<ul class="social-rows">${rows.join("")}</ul>` : "")}<p class="muted small">${rows.length ? `${SOCIAL_NOT_THEIRS} The search engine listed these pages; CrawlR has not opened them. ` : ""}${SOCIAL_NOT_KEPT} ${raw(button)}</p></div>`;
}
