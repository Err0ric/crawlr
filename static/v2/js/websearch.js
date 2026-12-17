// Pages the web holds for a name, through Brave Search with the investigator's own key
// (POST /api/recon/web-search). Pure: this file reads the answer and writes the panel.
// investigate.js holds the click and the request.
//
// The rules of this panel:
//   - it runs on a click only, and each click is one request on the investigator's own key
//   - the name goes to Brave as an exact phrase, with the details typed under the target (a
//     location, an employer or school, a keyword) as phrases beside it. The panel says which went
//   - a row is a page's address, its host, its title and the search engine's snippet, as text.
//     No picture and no date. A people-search site keeps its address and loses its snippet
//   - a row is a page the search engine listed. CrawlR has not opened it, and a page that carries
//     a name can be about someone else. So no row is a finding, and none goes into "What we know",
//     the brief, the report or the AI input
//   - the rows are not part of the case: they are not saved with it and not exported, as Brave's
//     terms allow transient use only. They are gone when the case is closed or the page reloads
//   - a search that could not be made is said to be unknown, never "nothing on the web"
import { h, raw, link, plural, profileAddress } from "./core.js";
import { webResultLink } from "./links.js";
import { QUALIFIERS, QUALIFIER_LABEL } from "./names.js";

// Searches from this page until it is reloaded. The server has its own limit per minute.
export const WEB_CAP = 20;
export const WEB_MAX_ROWS = 20;
export const WEB_NOT_THEIRS = "A search engine listed these pages for the name. CrawlR has not opened them, and a page that carries the name can be about someone else.";
export const WEB_NOT_KEPT = "These rows are not saved with the case and are not in the export or the report.";
export const WEB_BROKER = "people-search site, snippet not shown";
export const WEB_ALSO = "also a candidate below";
export const WEB_NARROW = "Many people share a name. Fill in a location, an employer or a keyword under the target and search again to narrow this.";

const text = (v, max) => (typeof v === "string" ? v.replace(/\s+/g, " ").trim().slice(0, max).trim() : "");
const list = (a) => (a.length < 2 ? a.join("") : `${a.slice(0, -1).join(", ")} and ${a[a.length - 1]}`);
const labels = (keys) => list(keys.map((k) => QUALIFIER_LABEL[k].toLowerCase()));

// The answer as the page will use it, or null when it is not an answer at all. Every address is
// read again here (links.js): https only, a named host, no sign-in part, no port, and never the
// name in a query string. So an answer cannot put any other kind of link on the page.
export function readWeb(answer, name = "") {
  if (!answer || typeof answer !== "object" || Array.isArray(answer)) return null;
  const sent = QUALIFIERS.filter((k) => Array.isArray(answer.sent) && answer.sent.includes(k));
  const error = text(answer.error, 300);
  if (error || answer.state === "failed") return { failed: true, error: error || "The search could not be made.", auth: answer.error_code === "auth", sent, results: [] };
  if (answer.state !== "ok" && answer.state !== "none") return null;
  const results = [], seen = new Set();
  for (const r of Array.isArray(answer.results) ? answer.results : []) {
    if (!r || typeof r !== "object") continue;
    const l = webResultLink(r.url, { secrets: [name] });
    if (!l || seen.has(l.url)) continue;
    seen.add(l.url);
    const broker = r.broker === true;
    results.push({ url: l.url, link_kind: l.link_kind, host: l.host, title: text(r.title, 160), snippet: broker ? "" : text(r.snippet, 320), broker });
    if (results.length >= WEB_MAX_ROWS) break;
  }
  return { failed: false, sent, results };
}

// A result that is itself a profile page on a site CrawlR knows: the handle can be investigated.
function handleOf(url) {
  const at = profileAddress(url);
  return at && at.site !== "a Mastodon-style site" ? at : null;
}

// The panel for a name case. phase: "idle" | "busy" | "done". used: searches made from this page.
// known: the accounts the directories returned for this name, as "site:handle" in lower case. A
// result that is the page of one of them says so: two sources then point at the same account.
export function webPanel({ name = "", hasKey = false, phase = "idle", result = null, used = 0, known = [] } = {}) {
  if (!name) return "";
  const left = Math.max(0, WEB_CAP - used);
  const head = h`<strong>Web search</strong>`;
  const what = "Searches the web for this exact name, with any location, employer or keyword you typed under the target, through Brave Search.";
  if (!hasKey) return h`<div class="notice" role="note" id="webPanel">${raw(head)}<span>${what} It needs your own Brave Search API key, and CrawlR has none of its own. <button type="button" class="btn btn-sm" data-open-settings>Add a key in Settings</button></span></div>`;
  const cost = "One search is 1 request on your key. The name and those details go to Brave.";
  const button = phase === "busy" ? h`<button type="button" class="btn btn-sm" disabled>Searching…</button>`
    : left ? h`<button type="button" class="btn btn-sm" data-web-search>${phase === "done" ? "Search again" : "Search the web"}</button>`
    : h`<span class="dim small">${plural(WEB_CAP, "search", "searches")} made from this page. Reload it to make more.</span>`;
  if (phase !== "done" || !result) return h`<div class="notice" role="note" id="webPanel">${raw(head)}<span>${what} ${cost} ${raw(button)}</span></div>`;
  if (result.failed) return h`<div class="notice err" role="note" id="webPanel">${raw(head)}<span>Not searched: ${result.error} That says nothing about this name. ${raw(result.auth ? h`<button type="button" class="btn btn-sm" data-open-settings>Open Settings</button>` : button)}</span></div>`;
  const asked = `the exact name${result.sent.length ? ` with your ${labels(result.sent)}` : ""}`;
  if (!result.results.length) return h`<div class="notice" role="note" id="webPanel">${raw(head)}<span>Brave Search answered and listed no page for ${asked}. That is one search engine, not the whole web.${result.sent.length ? " Clear a detail under the target and search again." : ""} ${raw(button)}</span></div>`;
  const rows = result.results.map((r) => {
    const at = handleOf(r.url);
    const also = at && known.includes(`${at.site}:${at.handle}`.toLowerCase()) ? h` <span class="tag">${WEB_ALSO}</span>` : "";
    const pivot = at ? h` <button type="button" class="btn btn-sm ev-act" data-pivot="investigate" data-value="${at.handle}" data-pivot-type="username" data-via="${at.handle}" data-via-source="Web search" data-confirm-run="1" aria-label="Investigate this: ${at.handle}">Investigate this</button>` : "";
    return h`<li data-web-row><span class="web-top">${raw(link(r.url, r.title || r.host, "", { kind: r.link_kind }))} <span class="tag">${r.host}</span>${raw(also)}${raw(pivot)}</span>${raw(r.snippet ? h`<span class="web-snip muted small">${r.snippet}</span>` : r.broker ? h`<span class="web-snip dim small">${WEB_BROKER}</span>` : "")}</li>`;
  });
  return h`<div class="notice" role="note" id="webPanel">${raw(head)}<span>${plural(rows.length, "page")} for ${asked}, in the order Brave Search gave them.</span><ol class="web-rows">${raw(rows.join(""))}</ol><p class="muted small">${WEB_NOT_THEIRS} ${result.sent.length ? "" : `${WEB_NARROW} `}${WEB_NOT_KEPT} ${raw(button)}</p></div>`;
}
