// Recon mode: infrastructure for a domain, IP or ASN.
import { howTag, $, $$, h, raw, esc, link, store, toast, post, postAi, getKey, aiAvailable, aiCost, freeLeft, userAiKey, providerName, detect, readTarget, readAs, choices, choiceHtml, ipProblem, reconType, TYPE_LABEL, RECON_TYPES, fmtNum, plural, sourceOutcome, sourceHasResults, sourceTally, partialGaps, tallyText, roving, download, slug } from "./core.js";
import { normalizeAi, markdown, summaryBlock, aiStartHtml, copyPrompt, parseReply } from "./ai.js";
import { reconBrief, resolvedHosts, mailState, nullRecords, noMailOpen } from "./brief.js";
import { reconTimeline } from "./timeline.js";
import { openModal, closeModal } from "./ui.js";
import { makeLog, renderTiers, bindLedger, renderFacts, failedNotice, absentDomain, absentNotice, diffRuns, diffNotice, standaloneHtml, makeTabs, setTabCount, renderBrief, casePrint, renderVerdict, bindVerdict, skeletonCards, trailHtml } from "./workbench.js";
import { reconTiles, writeHistory, wildcardOf, wildcardText } from "./present.js";
import { buildCaseFile } from "./casefile.js";
import { readTrail, trailView } from "./casework.js";
import { harvestCard, errorCard } from "./renderers.js";
import { buildFindings, takeoverForAi, takeoverInput, TIERS, RISKY, flat, day, lc } from "./reconfindings.js";
import { findingsWithEvidence, evidenceUrl, exposureEvidence, isDomain, mdLink, mdNote } from "./links.js";
import { session, MODE, portscanCase, portscanFor, adultCase, activeCase, cleanPrefs, mayStore, sheetRowHtml } from "./modes.js";
import { paintBar, paintStatus } from "./modeui.js";
import { TRACKER_KEY, DOC_KEY, OWNERSHIP_KEYS, TRACKER_SOURCE, DOC_SOURCE, OWNERSHIP_READERS, readOwnership, withoutOwnership, readDocMeta, sharedTrackers, sharedNotice, trackerCard, docBody, docBadge, docLookup, ownershipMarkdown, countsText } from "./recondomain.js";

// ---- sources -----------------------------------------------------------------
export const SOURCES = [
  { id: "dns", how: "record",        name: "DNS records",      desc: "A, MX, NS, TXT, CNAME, SOA",                     types: ["domain"],        on: true },
  { id: "whois", how: "record",      name: "WHOIS",            desc: "registrar, dates, privacy",                      types: ["domain"],        on: true },
  { id: "ssl", how: "record",        name: "TLS certificate",  desc: "issuer, names covered, expiry",                  types: ["domain", "ip"],  on: true },
  { id: "headers", how: "record",    name: "HTTP headers",     desc: "server and security header grade",               types: ["domain", "ip"],  on: true },
  { id: "subdomains", how: "index", name: "Subdomains",       desc: "DNS checks and certificate transparency logs",   types: ["domain"],        on: true },
  { id: "harvest", how: "index",    name: "Passive discovery", desc: "hosts and addresses from 8 public sources (CT, passive DNS, URLScan, Wayback)", types: ["domain"], on: true },
  { id: "emailsec", how: "record",   name: "Email security",   desc: "SPF, DMARC, DKIM, MTA-STS: can this domain be spoofed?", types: ["domain"],     on: true },
  { id: "dnsdepth", how: "record",   name: "DNS hardening",    desc: "CAA, DNSSEC, wildcard DNS, reverse DNS",         types: ["domain"],        on: true },
  { id: "takeover", how: "guess",   name: "Takeover candidates", desc: "subdomains pointing at claimable cloud services (DNS only)", types: ["domain"], on: true },
  { id: "lookalikes", how: "record", name: "Lookalike domains", desc: "registered typo and lookalike variants (DNS only)", types: ["domain"],     on: true },
  { id: "wellknown", how: "record",  name: "Published files",  desc: "security.txt, robots.txt, favicon hash",         types: ["domain"],        on: true },
  { id: "asn", how: "index",        name: "Network owner",    desc: "ASN, organization, announced prefixes",          types: ["domain", "ip"],  on: true },
  { id: "exposure", how: "index",   name: "Exposure",         desc: "open ports and CVEs (InternetDB, or Shodan with your key)", types: ["domain", "ip"], on: true },
  { id: "portscan", how: "record",   name: "Port scan",        desc: "connects to 20 common ports on the target. Only scan hosts you own or are authorized to test.", types: ["domain", "ip"], on: false, warn: "caution", mode: "portscan" },
  { id: "redirects", how: "record",  name: "Redirect chain",   desc: "every hop to the final URL",                     types: ["domain", "ip"],  on: true },
  { id: "techfp", how: "guess",     name: "Tech fingerprint", desc: "CMS, server, frameworks, CDN",                   types: ["domain"],        on: true },
  { id: "trackers", how: "record",   name: "Tracker and ad IDs", desc: "analytics, tag and ad account IDs in the home page's markup, compared with your saved cases (one request to the site)", types: ["domain"], on: true },
  { id: "wayback", how: "index",    name: "Wayback Machine",  desc: "archived snapshots",                             types: ["domain"],        on: true },
  { id: "asndetail", how: "index",  name: "ASN detail",       desc: "organization, prefixes, peers",                  types: ["asn"],           on: true },
];
// Stored switches for the passive sources only. The port scan is an active technique: it is its
// own session mode (modes.js, "portscan"), off on every page load and never stored. It is separate
// from Investigate's "Active techniques": neither switches the other on.
// A "portscan" preference saved by an older version is ignored and removed at once.
const { prefs: srcState, dirty: srcDirty } = cleanPrefs(store.get("crawlr_v2_recon_sources", {}));
const saveSrc = () => store.set("crawlr_v2_recon_sources", srcState);
if (srcDirty) saveSrc();
const modeOf = (id) => SOURCES.find((s) => s.id === id)?.mode || "";
export const srcOn = (id) => (modeOf(id) ? session.on(modeOf(id)) : id in srcState ? !!srcState[id] : SOURCES.find((s) => s.id === id)?.on ?? false);
let sourcesType = "";   // the target type the panel was last drawn for
const scanView = () => portscanCase(session.on("portscan"), sourcesType);
function paintModes() {
  const v = scanView();
  paintBar($("#rModes"), [{ id: "portscan", view: v, desc: MODE.portscan.desc, prefix: "r" }]);
  // Investigate's modes are named here too while they are on: they are on for the session.
  // When this case was opened by a pivot the scan did not run: the line that says the mode is on says that too.
  const line = v.on && state.scanNote ? { ...v, state: "suspended", reason: state.scanNote } : v;
  paintStatus([$("#rModeStatus"), $("#rModeEcho")], [{ id: "portscan", view: line }, { id: "adult", view: adultCase(session.on("adult"), "", ""), foreign: "Investigate" }, { id: "active", view: activeCase(session.on("active"), ""), foreign: "Investigate" }], { running: state.running });
  $('#rSources [data-mode-row="portscan"]')?.classList.toggle("off", !v.on);
}
session.subscribe(() => { paintModes(); paintCount(); });

export function renderSources(type) {
  sourcesType = type || "";
  const rows = SOURCES.filter((s) => !type || s.types.includes(type));
  // The port scan's row is the "Port scan" switch of the case bar, mirrored: one state, two places.
  $("#rSources").innerHTML = rows.length ? rows.map((s) => (s.mode ? sheetRowHtml(s.mode, scanView(), { prefix: "r" }) : h`
    <div class="source ${srcOn(s.id) ? "" : "off"}">
      <div>
        <div class="name" id="rsrc-${s.id}">${s.name}${s.warn ? raw(h` <span class="tag warn">${s.warn}</span>`) : ""}${s.id === "exposure" && getKey("shodan") ? raw(' <span class="tag violet">Shodan</span>') : ""}</div>
        <div class="desc" id="rsrcd-${s.id}">${raw(howTag(s.how))}${s.desc}</div>
      </div>
      <label class="switch"><input type="checkbox" role="switch" data-toggle="${s.id}" ${srcOn(s.id) ? "checked" : ""} aria-label="${s.name}" aria-labelledby="rsrc-${s.id}" aria-describedby="rsrcd-${s.id}"><span></span></label>
    </div>`)).join("") : `<p class="empty flat">Type a domain, IP or ASN to see which sources apply.</p>`;
  paintModes();
  paintCount();
}
function paintCount() {
  const sw = $$("#rSources [data-toggle], #rSources [data-session-mode]"), on = sw.filter((el) => el.checked).length, all = sw.length;
  $("#rSourcesCount").textContent = all ? `${on} of ${all}` : "";
}
$("#rSources").addEventListener("change", (e) => {
  const t = e.target.dataset.toggle; if (!t || !mayStore(t)) return;
  srcState[t] = e.target.checked; saveSrc();
  e.target.closest(".source").classList.toggle("off", !e.target.checked);
  paintCount();
});

// ---- state ---------------------------------------------------------------------
export const state = { target: "", type: "", collected: {}, ai: null, deep: null, historyId: null, running: false, cancelled: false, controller: null, prev: null, aiBusy: false, tab: "findings", ran: 0, scanNote: "", trail: [] };
const SRC_NAME = { email_posture: "Email security", dns_depth: "DNS hardening", takeover: "Takeover candidates", lookalikes: "Lookalike domains", wellknown: "Published files", dns: "DNS records", whois: "WHOIS", ssl: "TLS certificate", headers: "HTTP headers", subdomains: "Subdomains", harvest: "Passive discovery", asn: "Network owner", shodan: "Exposure", portscan: "Port scan", redirects: "Redirect chain", techfp: "Tech fingerprint", wayback: "Wayback Machine", asn_detail: "ASN detail", [TRACKER_KEY]: TRACKER_SOURCE, [DOC_KEY]: DOC_SOURCE };
// A source that failed is unknown. "No certificate" or "not indexed" are answers; a timeout is not.
const isFailed = (d) => !!(d && typeof d === "object" && (d.error_code || d.error) && d.error_code !== "not_found");
// Every count of sources on this page comes from this one tally (see sourceTally in core.js).
const tally = () => sourceTally(state.collected, SRC_NAME);
const failedSources = () => tally().rows.filter((r) => r.state === "failed");
// Neither ownership source can return a flag, so a home page that could not be read never makes
// a flag count uncertain: the tiles and the brief are built without them.
const flagSources = (rows) => rows.filter((r) => !OWNERSHIP_KEYS.includes(r.key));
// Which of this case's tracker IDs another saved Recon case also carries. Worked out in this
// browser from History when the answer arrives and when a case is opened; nothing is sent.
let shared = { byKey: {}, compared: 0 };
const refreshShared = () => { shared = sharedTrackers(state.collected[TRACKER_KEY], store.get(HISTORY_KEY, []), state.target); };
const checkKey = () => `crawlr_checked_${state.target}`;
const log = makeLog($("#rRunlog"));
bindLedger($("#rLedger"), checkKey);
// Sources of the run in flight that have not answered yet, for the placeholders.
const pending = new Map();
const asked = new Set();

// ---- findings: see reconfindings.js -----------------------------------------------

// ---- cards -------------------------------------------------------------------------
const card = (title, badge, body) => `<article class="card"><div class="card-head"><h3 class="card-title">${esc(title)}</h3>${badge}</div><div class="card-body">${body}</div></article>`;
const tag = (t, cls = "") => h`<span class="tag ${cls}">${t}</span>`;
const kv = (pairs) => `<dl class="kv">${pairs.filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => h`<dt>${k}</dt><dd>${raw(v)}</dd>`).join("")}</dl>`;
const mono = (s) => h`<span class="mono">${s}</span>`;
const muted = (s) => h`<p style="color:var(--ink-3);font-size:var(--fs-1)">${s}</p>`;
const errCard = (title, d) => errorCard(title, d);

const LEVEL = { flag: "warn", ok: "ok", info: "" };
// Each finding carries the public lookup for the record it is about, when there is one.
const ev = (url, text) => link(url, text, "", { kind: "evidence" });
// A "Check" row is left out when there is no page to check on.
const chk = (url, text) => (url ? ev(url, text) : "");
const evLink = (e) => (e?.url ? link(e.url, e.label, "ev-link", { kind: "evidence" }) : "");
const domainOf = () => (state.type === "domain" && isDomain(state.target) ? state.target.toLowerCase() : "");
const findingList = (rows) => `<ul class="finds">${rows.map((f) => h`<li class="find ${f.level}"><span class="tag ${LEVEL[f.level] || ""}">${f.level === "flag" ? "issue" : f.level === "ok" ? "good" : "note"}</span><div><b>${f.title}</b><span>${f.detail}${f.url && f.link_kind === "evidence" ? raw(` ${link(f.url, f.link_label || "DNS lookup", "ev-link", { kind: "evidence" })}`) : ""}</span></div></li>`).join("")}</ul>`;
// DNS records the owner could publish, shown as data: type, name, value in mono.
const recordList = (recs) => `<div class="rows mono">${recs.map((r) => (typeof r === "string" ? h`<div>${r}</div>` : h`<div>${r.type || ""} ${r.name || ""} "${r.value || ""}"</div>`)).join("")}</div>`;
const details = (summary, inner) => `<details class="more"><summary>${esc(summary)}</summary>${inner}</details>`;
const bars = (rows) => { const max = Math.max(1, ...rows.map((r) => r.count)); return `<div class="bars" role="img" aria-label="${esc(rows.map((r) => `${r.year}: ${r.count}`).join(", "))}">${rows.map((r) => h`<div class="bar-col"><span class="bar-n">${r.count}</span><i style="height:${Math.max(4, Math.round((r.count / max) * 56))}px"></i><span class="bar-l">${r.year}</span></div>`).join("")}</div>`; };

// Names from a "does not resolve" list, minus any this same run saw resolving.
const notLive = (names) => { const live = resolvedHosts(state.collected, state.target); return (names || []).filter((x) => !live.has(lc(x))); };
const CARDS = {
  email_posture: (d) => {
    if (d.error) return errCard("Email security", d);
    const g = String(d.grade || "?");
    const mail = mailState(d);
    const rec = [["SPF", d.spf?.record], ["DMARC", d.dmarc?.record], ["MX", flat(d.mx).join(", ")], ["DKIM selectors", (d.dkim || []).map((x) => x.selector).join(", ")], ["MTA-STS", d.mta_sts], ["TLS-RPT", d.tls_rpt], ["BIMI", d.bimi]];
    // A domain with no MX takes no mail: no grade, no warning colour, and the null records it could publish.
    const badge = mail === "none" && !noMailOpen(d) ? tag("no mail") + " " + tag("spoofing rejected", "ok") : mail === "none" ? tag("no mail") + " " + tag("not graded")
      : tag(`grade ${g}`, g <= "B" ? "ok" : g === "C" ? "" : "warn") + " " + tag(d.spoofable === "yes" ? "can be spoofed" : d.spoofable === "no" ? "spoofing rejected" : "mostly protected", d.spoofable === "yes" ? "warn" : "ok") + (mail === "unknown" ? " " + tag("MX lookup failed") : "");
    // Old saved runs flagged missing SPF and DMARC on a no-mail domain; show them as notes.
    const finds = findingsWithEvidence(d, domainOf()).map((f) => (mail === "none" && f.level === "flag" && /^No (SPF|DMARC) record/.test(f.title || "") ? { ...f, level: "info", title: `Note: ${f.title}` } : f));
    const open = noMailOpen(d);
    const lead = mail === "none" && !open ? "This domain has no MX records, so it does not receive mail, and its SPF and DMARC records tell receivers to reject mail that claims to come from it."
      : mail === "none" && g !== "N/A" ? "This domain has no MX records, so it does not receive mail and is not graded. Its name can still be used in a forged From line until null records are published." : d.summary;
    return card("Email security", badge,
      h`<p class="card-lead">${lead}</p>` + findingList(finds)
      + (mail === "none" && open ? `<p class="muted small">Records that say "this domain sends no mail":</p>${recordList(d.suggested_records?.length ? d.suggested_records : nullRecords(d).concat("MX 0 ."))}` : "")
      + details("Records", kv(rec.map(([k, v]) => [k, v ? mono(v) : ""]))) + muted(`DKIM selectors cannot be listed from DNS. ${d.dkim_selectors_checked ?? 0} common ones were tried.`).replace("<p ", '<p class="muted small" '));
  },
  dns_depth: (d) => {
    if (d.error) return errCard("DNS hardening", d);
    return card("DNS hardening", tag(d.dnssec?.signed && d.dnssec?.ds ? "DNSSEC on" : "DNSSEC off", d.dnssec?.signed && d.dnssec?.ds ? "ok" : "") + (d.wildcard?.present ? " " + tag("wildcard DNS", "warn") : ""),
      findingList(findingsWithEvidence(d, domainOf())) + kv([["CAA issuers", esc(flat(d.caa?.issue).join(", "))], ["Name servers", flat(d.nameservers).map(mono).join("<br>")], ["Reverse DNS", (d.reverse_dns || []).map((r) => h`<span class="mono">${r.ip}</span> ${r.ptr || "no PTR"}`).join("<br>")]]));
  },
  takeover: (d) => {
    if (d.error) return errCard("Takeover candidates", d);
    const rows = d.candidates || [];
    const live = resolvedHosts(state.collected, state.target);
    const status = (x) => (x.status === "dangling" && live.has(lc(x.host)) ? "resolved in this run" : x.status === "unknown" ? "could not be checked" : x.status);
    const dangling = rows.filter((x) => status(x) === "dangling").length;
    const unchecked = Array.isArray(d.unchecked) ? d.unchecked : [];
    const unknown = Number(d.unknown || 0) + unchecked.length;
    return card("Takeover candidates", tag(`${dangling} dangling`, dangling ? "warn" : "ok") + " " + tag(`${fmtNum(d.checked || 0)} checked`) + (unknown ? " " + tag(`${fmtNum(unknown)} could not be checked`) : ""),
      (rows.length ? `<div class="rows">${rows.slice(0, 30).map((x) => h`<div><span class="tag ${status(x) === "dangling" ? "warn" : ""}">${status(x)}</span> <span class="mono">${x.host}</span> <span class="dim">to ${x.cname} (${x.service})</span></div>`).join("")}</div>` : muted("No subdomain points at a claimable cloud service."))
      + (unchecked.length ? details(`Hosts whose CNAME lookup failed (${unchecked.length})`, `<p class="muted small">Unknown, not safe. Run again to retry.</p><div class="mono rows">${unchecked.slice(0, 60).map((x) => h`<div>${x}</div>`).join("")}</div>`) : "")
      + muted("From DNS only. A dangling record is a candidate, not a confirmed takeover: check the service's own error page by hand, and only on hosts you are authorized to test.").replace("<p ", '<p class="muted small" '));
  },
  lookalikes: (d) => {
    if (d.error) return errCard("Lookalike domains", d);
    const rows = d.results || [];
    return card("Lookalike domains", tag(`${fmtNum(d.registered || 0)} registered`, d.registered ? "warn" : "ok") + (d.with_mail ? " " + tag(`${d.with_mail} with mail`, "warn") : ""),
      (rows.length ? `<div class="rows">${rows.slice(0, 12).map((r) => h`<div><span class="mono">${r.domain}</span> <span class="dim">${r.technique}${r.mail ? " · can receive mail" : ""}</span></div>`).join("")}${rows.length > 12 ? h`<div class="dim">+${rows.length - 12} more in the ledger</div>` : ""}</div>` : muted("None of the generated variants are registered."))
      + muted(`${fmtNum(d.checked || 0)} variants checked in DNS. The sites were not contacted. Registered does not mean malicious.`).replace("<p ", '<p class="muted small" '));
  },
  wellknown: (d) => {
    if (d.error) return errCard("Published files", d);
    if (!d.found) return card("Published files", tag("none"), muted("No security.txt, robots.txt or favicon was served."));
    const st = d.security_txt, rb = d.robots, fv = d.favicon;
    return card("Published files", tag(st ? "security.txt" : "no security.txt", st ? "ok" : ""),
      kv([["Security contact", st ? flat(st.contact).map((x) => (/^https?:/.test(x) ? ev(x, x) : esc(x))).join("<br>") : "Not published"], ["Expires", esc(flat(st?.expires)[0] || "")], ["Policy", st?.policy?.[0] ? ev(st.policy[0], st.policy[0]) : ""],
        ["robots.txt", rb ? esc(`${rb.disallow_count} disallowed paths`) : "Not served"], ["Sitemaps", flat(rb?.sitemaps).slice(0, 3).map((x) => ev(x, x)).join("<br>")],
        ["Favicon hash", fv ? h`<span class="mono">${fv.hash}</span> ${raw(ev(`https://www.shodan.io/search?query=${encodeURIComponent(fv.shodan_query)}`, "find hosts with this icon in Shodan"))}` : ""]])
      + (rb?.interesting?.length ? details(`Paths in robots.txt worth a look (${rb.interesting.length})`, `<div class="mono rows">${rb.interesting.map((x) => h`<div>${x}</div>`).join("")}</div>`) : ""));
  },
  certs: (d) => {
    const s = d.ct_summary;
    // crt.sh could not be read: the history is unknown, which is not the same as no certificates.
    if (!s) return d.ct_failed === true ? card("Certificate history", tag("failed", "bad"), muted("Certificate logs (crt.sh) could not be read, so this run says nothing about past certificates. crt.sh is often slow or busy: run again in a minute.") + kv([["Check", chk(evidenceUrl.crtsh(domainOf()), "Certificate logs at crt.sh")]])) : "";
    return card("Certificate history", tag(`${fmtNum(s.total)} logged`) + " " + tag(`${fmtNum(s.active)} valid`, "ok"),
      kv([["First issued", esc(s.first_issued)], ["Latest", esc(s.last_issued)], ["Wildcards", esc(s.wildcards)], ["Issuers", (s.issuers || []).slice(0, 5).map((i) => h`${i.name} <span class="dim">${i.count}</span>`).join("<br>")], ["Check", chk(evidenceUrl.crtsh(domainOf()), "Certificate logs at crt.sh")]])
      + (s.by_year?.length > 1 ? `<p class="muted small">Certificates issued per year</p>${bars(s.by_year.slice(-12))}` : "")
      + ((gone) => (gone.length ? details(`Certified names that no longer resolve (${gone.length})`, `<p class="muted small">Often retired, internal or renamed hosts. Worth a look in archives.</p><div class="mono rows">${gone.map((x) => h`<div>${x}</div>`).join("")}</div>`) : ""))(notLive(s.not_resolving))
      + ((unsure) => (unsure.length ? details(`Certified names that could not be checked (${unsure.length})`, `<p class="muted small">The DNS lookup failed, so whether these resolve is unknown.</p><div class="mono rows">${unsure.map((x) => h`<div>${x}</div>`).join("")}</div>`) : ""))(notLive(s.resolution_unknown)));
  },
  harvest: (d) => harvestCard(d),
  dns: (d) => {
    const rec = d.records || {};
    const rows = Object.entries(rec).filter(([, v]) => flat(v).length).map(([t, v]) => [t, flat(v).map((x) => mono(typeof x === "object" ? JSON.stringify(x) : x)).join("<br>")]);
    // Three answers kept apart: the name does not exist, a record type that did not answer, and no records.
    if (d.resolves === false) return card("DNS records", tag("does not resolve", "warn"), muted(d.note || "This domain does not resolve."));
    const unanswered = flat(d.failed_types).filter((t) => typeof t === "string" && /^[A-Z]{1,10}$/.test(t));
    if (unanswered.length) rows.push(["No answer for", esc(unanswered.join(", ")) + " " + muted("The lookup failed, so these are unknown, not absent.")]);
    return card("DNS records", tag(`${fmtNum(d.total ?? rows.length)} records`) + (d.cloudflare_proxied ? " " + tag("Cloudflare", "warn") : ""), rows.length ? kv([...rows.filter(([t]) => t !== "No answer for"), ...rows.filter(([t]) => t === "No answer for"), ["Look up", Object.keys(rec).filter((t) => flat(rec[t]).length).map((t) => chk(evidenceUrl.dns(domainOf(), t), t)).filter(Boolean).join(" · ")]]) : muted("Answered, nothing found: no records returned."));
  },
  whois: (d) => d.error_code === "not_found" ? card("WHOIS", tag("no record"), muted(d.error || "No WHOIS record.")) : d.error ? errCard("WHOIS", d) : card("WHOIS", d.privacy_protected ? tag("privacy") : "", kv([["Registrar", esc(d.registrar)], ["Created", esc(String(d.creation_date || "").slice(0, 10))], ["Updated", esc(String(d.updated_date || "").slice(0, 10))], ["Expires", esc(String(d.expiration_date || "").slice(0, 10))], ["Org", esc(d.org)], ["Country", esc(d.country)], ["Name servers", flat(d.name_servers).map((x) => mono(String(x).toLowerCase())).join("<br>")], ["Check", chk(evidenceUrl.rdap(isDomain(d.domain) ? d.domain : domainOf()), "RDAP record")]])),
  ssl: (d) => d.error_code === "tls" || (d.found === false && !d.error) ? card("TLS certificate", tag("none", "warn"), muted(d.error || "No certificate presented.")) : d.error ? errCard("TLS certificate", d) : card("TLS certificate", tag(d.days_left < 30 ? `${d.days_left} days left` : "valid", d.days_left < 30 ? "warn" : "ok"), kv([["Common name", mono(d.common_name)], ["Issuer", esc(d.issuer)], ["Valid from", esc(day(d.not_before))], ["Valid until", esc(day(d.not_after))], ["Also covers", flat(d.sans).slice(0, 12).map(mono).join("<br>") + (flat(d.sans).length > 12 ? h`<br>+${flat(d.sans).length - 12} more` : "")], ["Check", chk(evidenceUrl.crtsh(domainOf()), "Certificate logs at crt.sh")]])),
  headers: (d) => {
    if (d.error || d.found === false) return errCard("HTTP headers", d.error ? d : { error: "No response" });
    const g = String(d.grade || "?").toUpperCase();
    const rows = Object.entries(d.security_headers || {}).map(([k, v]) => [k, v?.present ? h`<span style="color:var(--ok)">present</span>${v.value ? raw(h` <span class="mono" style="color:var(--ink-3)">${String(v.value).slice(0, 80)}</span>`) : ""}` : `<span style="color:var(--warn)">missing</span>`]);
    return card("HTTP headers", tag(`grade ${g}`, g === "A" ? "ok" : g === "B" ? "" : "warn"), kv([["Server", esc(d.server)], ...rows]));
  },
  subdomains: (d) => {
    const subs = d.subdomains || [];
    const ct = d.ct_entries || [];
    // The wildcard state and what was left out because of it. An older case has neither.
    const w = wildcardOf({ subdomains: d }, state.target);
    const finds = (Array.isArray(d.findings) ? d.findings : []).filter((f) => f && typeof f === "object");
    const wildTag = w.state === "yes" ? " " + tag("wildcard DNS") + " " + tag(`${fmtNum(w.suppressed)} guessed ${w.suppressed === 1 ? "name" : "names"} left out`) : w.state === "unknown" ? " " + tag("wildcard DNS not checked") : w.state === "no" ? " " + tag("no wildcard DNS") : "";
    return card("Subdomains", tag(`${fmtNum(subs.length)} found`) + (d.ct_found ? " " + tag(`${fmtNum(d.ct_found)} from CT`) : "") + wildTag,
      (d.ct_failed === true ? h`<p class="card-lead" data-ct-failed>Certificate logs (crt.sh) could not be read. Names that only a certificate would show are missing from this list, so it may be short.</p>` : "")
      + (finds.length ? findingList(finds) : w.state === "yes" || w.state === "unknown" ? h`<p class="card-lead">${wildcardText(w)}</p>` : "")
      + (w.state === "yes" ? kv([["Wildcard", mono(w.name)], ["Points at", w.cnames.map(mono).join("<br>")], ["Addresses", w.ips.map(mono).join("<br>")], ["Run by", w.provider ? esc(`${w.provider.name} (${w.provider.kind})`) : ""]]) : "")
      + (subs.length ? `<div style="font-size:var(--fs-1)">${subs.slice(0, 25).map((s) => h`<div>${raw(ev(`https://${s.subdomain}`, s.subdomain))} <span style="color:var(--ink-4)" class="mono">${flat(s.ips).join(", ")}</span>${s.via_wildcard === true ? raw(' <span class="dim">through the wildcard</span>') : ""}</div>`).join("")}${subs.length > 25 ? h`<div style="color:var(--ink-4)">+${subs.length - 25} more in the ledger</div>` : ""}</div>` : muted(w.state === "yes" ? "Nothing this run could read names a host under this domain." : "Answered, nothing found."))
      + (w.suppressedNames.length ? details(`Guessed names left out (${w.suppressedNames.length})`, `<p class="muted small">Each of these resolved, but only with the wildcard's answer, and nothing this run could read names it. They are not listed as subdomains.</p><div class="mono rows">${w.suppressedNames.map((x) => h`<div>${x}</div>`).join("")}</div>`) : "")
      + (ct.length ? h`<details style="margin-top:10px;font-size:var(--fs-0)"><summary style="cursor:pointer;color:var(--ink-3)">Recent certificate log entries (${ct.length})</summary>${raw(ct.slice(0, 30).map((e) => h`<div class="mono" style="color:var(--ink-2)">${String(e.date || "").slice(0, 10)}  ${e.subdomain}  <span style="color:var(--ink-4)">${e.issuer}</span></div>`).join(""))}</details>` : ""));
  },
  asn: (d) => d.error ? errCard("Network owner", d) : d.found === false ? card("Network owner", tag("not found"), muted("No network owner on record for this address.")) : card("Network owner", tag(d.asn || ""), kv([["IP", mono(d.ip)], ["ASN", ev(evidenceUrl.asn(d.asn), d.asn) || esc(d.asn)], ["Org", esc(d.org)], ["Prefixes", flat(d.prefixes).slice(0, 8).map(mono).join("<br>")]])),
  portscan: (d) => {
    if (d.error) return errCard("Port scan", d);
    const open = (d.results || []).filter((r) => r.open);
    return card("Port scan", tag(`${open.length} of ${d.total_scanned ?? (d.results || []).length} open`, open.some((r) => RISKY[r.port]) ? "warn" : ""), open.length ? `<div style="font-size:var(--fs-1)">${open.map((r) => h`<div><span class="mono">${r.port}/tcp</span> ${r.service}${RISKY[r.port] ? raw(' <span class="tag warn">risky</span>') : ""}</div>`).join("")}</div>` : muted("No common ports answered."));
  },
  shodan: (d) => {
    const isIdb = d.source === "internetdb";
    const title = isIdb ? "Exposure (InternetDB)" : "Exposure (Shodan)";
    if (d.error) return errCard(title, d);
    if (!d.found) return card(title, tag("not indexed"), muted("Answered, nothing found: this IP is not in the index."));
    const sh = d.shared_host, nbs = sh ? flat(d.neighbors) : [], nbSet = new Set(nbs.map(lc));
    const vulns = d.vulns || [];
    const svc = (d.services || []).slice(0, 8).map((s) => h`<div><span class="mono">${s.port}/${s.transport}</span> ${[s.product, s.version].filter(Boolean).join(" ")}</div>`).join("");
    return card(title, tag(`${(d.ports || []).length} ports`) + (vulns.length ? " " + tag(`${d.vuln_count || vulns.length} CVEs`, "warn") : "") + (sh ? " " + tag(`shared ${sh.provider || "hosting"}`) : ""),
      (sh ? h`<p class="card-lead">${d.ports_note || `This address is shared ${sh.provider || "hosting"}. What is seen on it is not necessarily the target's own.`}</p>` : "") + kv([["IP", mono(d.ip)], ["Org", esc(d.org)], ["ISP", esc(d.isp)], ["OS", esc(d.os)], ["Location", esc([d.city, d.country].filter(Boolean).join(", "))], ["Ports", mono((d.ports || []).join(", "))], ["Hostnames", flat(d.hostnames).filter((x) => !nbSet.has(lc(x))).slice(0, 8).map(mono).join("<br>")], ["Tags", esc(flat(d.tags).join(", "))], ["Software", flat(d.cpes).slice(0, 6).map((x) => mono(String(x).replace(/^cpe:\/a:/, ""))).join("<br>")], ["CVEs", vulns.slice(0, 12).map((v) => ev(`https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v)}`, v)).join(", ") + (vulns.length > 12 ? h` +${vulns.length - 12}` : "")], ["Check", evLink(exposureEvidence(d))]])
      + (svc ? `<div style="margin-top:8px;font-size:var(--fs-1)">${svc}</div>` : "")
      + (nbs.length ? details(`Unrelated neighbours on this address (${nbs.length})`, `<p class="muted small">Other customers of ${esc(sh.provider || "the provider")}. They say nothing about this target.</p><div class="mono rows">${nbs.slice(0, 100).map((x) => h`<div>${x}</div>`).join("")}</div>`) : "")
      + (isIdb ? muted("Free keyless source. Add a Shodan key in Settings for banners, org and location.").replace("<p ", '<p style="margin-top:8px" ') : ""));
  },
  wayback: (d) => {
    if (!d.found) return card("Wayback Machine", tag("none"), muted("Answered, nothing found: no snapshots archived."));
    const groups = Object.entries(d.interesting_paths || {});
    const n = groups.reduce((a, [, v]) => a + v.length, 0);
    return card("Wayback Machine", tag(`${fmtNum(d.total_snapshots)} snapshots`) + (n ? " " + tag(`${n} paths worth a look`, "warn") : ""),
      kv([["Latest", ev(d.most_recent_snapshot?.url, String(d.most_recent_snapshot?.timestamp || "open"))], ["History", (d.snapshot_history || []).slice(0, 8).map((s) => ev(s.url, s.date)).join("<br>")], ["All snapshots", chk(evidenceUrl.wayback(domainOf()), "web.archive.org")]])
      + groups.map(([g, paths]) => details(`${g} (${paths.length})`, `<div class="rows mono">${paths.map((u) => h`<div>${raw(ev(`https://web.archive.org/web/*/${u}`, u))}</div>`).join("")}</div>`)).join("")
      + (n ? muted("These are archived URLs, not proof the paths still exist. Opening one loads the archive, not the target.").replace("<p ", '<p class="muted small" ') : ""));
  },
  redirects: (d) => d.error ? errCard("Redirect chain", d) : !d.found ? card("Redirect chain", tag("none"), muted("No response.")) : card("Redirect chain", tag(d.is_clean ? "clean" : "check", d.is_clean ? "ok" : "warn"), `<div style="font-size:var(--fs-1)">${(d.hops || []).map((x) => h`<div><span class="mono" style="color:var(--ink-3)">${x.status_code}</span> ${raw(ev(x.url, x.url))}${x.server ? raw(h` <span style="color:var(--ink-4)">${x.server}</span>`) : ""}</div>`).join("")}</div>`),
  techfp: (d) => {
    if (d.error) return errCard("Tech fingerprint", d);
    if (!d.found) return card("Tech fingerprint", tag("none"), muted("Answered, nothing found: nothing identified."));
    const t = d.detected_tech || {};
    return card("Tech fingerprint", "", kv([["CMS", esc(flat(t.cms).join(", "))], ["Server", esc(flat(t.server).join(", "))], ["Language", esc(flat(t.language).join(", "))], ["Frameworks", esc(flat(t.frameworks).join(", "))], ["CDN", esc(flat(t.cdn).join(", "))], ["Analytics", esc(flat(t.analytics).join(", "))], ["Missing headers", esc(flat(d.security_headers?.missing).join(", "))]]));
  },
  asn_detail: (d) => {
    if (!d.found) return card("ASN detail", tag("not found", "warn"), muted("The registry has no record for this ASN."));
    const v4 = flat(d.prefixes_v4), v6 = flat(d.prefixes_v6), peers = d.peers || [];
    return card("ASN detail", tag(d.asn), kv([["Name", esc(d.name)], ["Org", esc(d.org)], ["Handle", esc(d.handle)], ["Country", esc(d.country)], ["Registry", esc(d.rir)], ["Registered", esc(d.date_registered)], ["Lookup", chk(evidenceUrl.asn(d.asn), "bgp.he.net")]]))
      + card("Announced prefixes", tag(`${v4.length} v4 · ${v6.length} v6`), `<div class="mono" style="font-size:var(--fs-0);columns:2 160px">${[...v4.slice(0, 40), ...v6.slice(0, 20)].map(esc).join("<br>")}</div>`)
      + (peers.length ? card("Peers", tag(`${fmtNum(d.total_peers ?? peers.length)}`), `<div style="font-size:var(--fs-1)">${peers.slice(0, 25).map((p) => h`<div>${raw(ev(evidenceUrl.asn(p.asn), `AS${String(p.asn).replace(/^AS/i, "")}`))} ${p.name}</div>`).join("")}</div>`) : "");
  },
};
CARDS[TRACKER_KEY] = (d) => { const c = trackerCard(d, shared); return c ? card(TRACKER_SOURCE, c.badge, c.body) : ""; };
CARDS[DOC_KEY] = (d) => card(DOC_SOURCE, docBadge(d), docBody(d));
const CARD_ORDER = ["shodan", "portscan", "email_posture", "takeover", "headers", "ssl", "dns_depth", "dns", "whois", "subdomains", "certs", "harvest", "lookalikes", "wellknown", "asn", "asn_detail", "redirects", "techfp", TRACKER_KEY, DOC_KEY, "wayback"];
const cardData = (k) => (k === "certs" ? state.collected.subdomains : state.collected[k]);

// Every source that ran gets a card: results, "answered, nothing found", or failed. A failed
// source always gets the failed card, so no card can render an error as an empty answer.
function renderCards() {
  const html = CARD_ORDER.filter((k) => cardData(k) && !cardData(k).skipped).map((k) => {
    const d = cardData(k);
    try { return k !== "certs" && isFailed(d) && !(k === "ssl" && d.error_code === "tls") && !OWNERSHIP_KEYS.includes(k) ? errorCard(SRC_NAME[k] || k, d) : k === "certs" && isFailed(d) ? "" : CARDS[k](d); } catch (e) { return card(SRC_NAME[k] || k, tag("render error", "warn"), muted(e.message)); }
  }).join("");
  // A source that has not answered yet holds its place with a placeholder card.
  const waiting = state.running ? skeletonCards([...pending.values()]) : "";
  $("#rBySource").hidden = !html && !waiting; $("#rBySourceEmpty").hidden = !!html || !!waiting;
  // The count is sources that ran, from the shared tally. A source can show more than one card.
  setTabCount($("#rTabSources"), "By source", tally().ran);
  $("#rSourceCards").innerHTML = html + waiting;
}

// ---- timeline ------------------------------------------------------------------------
// Dated facts the sources already returned, oldest first, with today marked.
function renderTimeline() {
  const { events, today } = reconTimeline(state.collected, state.target);
  setTabCount($("#rTabTimeline"), "Timeline", events.length);
  const box = $("#rTimelineBody");
  if (!events.length) { box.innerHTML = `<p class="empty flat">${state.running ? "Collecting…" : "No dated facts yet. WHOIS, certificate logs, the TLS certificate and the Wayback Machine supply them."}</p>`; return; }
  const row = (e, i, all) => h`<li class="tl-ev ${e.future ? "future" : ""}">
      <span class="tl-year">${i === 0 || all[i - 1].date.slice(0, 4) !== e.date.slice(0, 4) ? e.date.slice(0, 4) : ""}</span>
      <time datetime="${e.date}">${e.date}</time>
      <div class="tl-what"><b>${raw(link(e.url, e.title, "", { kind: e.link_kind || "" }))}</b>${e.detail ? raw(h`<span>${e.detail}</span>`) : ""}</div>
      <span class="tl-meta"><span class="tl-when">${e.when}</span><span class="tl-src">${e.source}</span></span>
    </li>`;
  const past = events.filter((e) => !e.future), future = events.filter((e) => e.future);
  box.innerHTML = `<p class="tl-note">Every date below was reported by a source in this run. Nothing is inferred, and a source that failed leaves a gap, not a clean record.</p>
    <ol class="tl">${past.map(row).join("")}<li class="tl-now"><span class="tl-year"></span><time datetime="${esc(today)}">${esc(today)}</time><b>Today</b></li>${future.map((e, i, all) => row(e, i, all)).join("")}</ol>`;
}

function renderAll() {
  const { items, facts } = buildFindings(state.collected, state.target, state.type, { shared });
  const diff = !state.running && state.prev ? diffRuns(state.prev.keys, items) : null;
  if (diff) { const added = new Set(diff.added.map((i) => i.key)); for (const it of items) it.isNew = added.has(it.key); }
  // A name that does not exist: one notice says so and takes the name lookups that failed for that
  // reason out of the failed list. Everything else that failed is still listed as failed.
  const absent = absentDomain(state.collected, tally().rows);
  const failed = absent ? absent.failed : failedSources();
  $("#rEmpty").hidden = true;
  $("#rNotices").innerHTML = (state.scanNote ? h`<div class="notice" role="note" id="rScanNote">${state.scanNote}</div>` : "") + absentNotice(state.target, absent) + sharedNotice(state.collected[TRACKER_KEY], shared) + failedNotice(failed) + (diff ? diffNotice(diff, state.prev.ts) : "");
  const nothing = state.running ? `<div class="empty"><h3>Collecting</h3><p>Findings appear here as each source answers.</p></div>`
    : absent ? `<div class="empty"><h3>Nothing to grade</h3><p>This name does not resolve, so there is no site, mail setup or certificate to check. See the notice above.</p></div>`
    : failed.length ? `<div class="empty"><h3>No findings from the sources that answered</h3><p>Some sources failed, so this is not a clean bill of health. See the notice above.</p></div>`
    : `<div class="empty"><h3>No findings</h3><p>Nothing risky or exposed was found. Details from each source are below.</p></div>`;
  renderTiers($("#rLedger"), items, TIERS, new Set(store.get(checkKey(), [])), nothing, { pending: state.running ? [...pending.values()] : [] });
  // The verdict tiles wait for the run to finish, like the brief.
  $("#rCaseBar").hidden = !state.target;
  const trows = tally().rows;
  renderVerdict($("#rVerdict"), !state.target ? [] : reconTiles({ items, collected: withoutOwnership(state.collected), type: state.type, running: state.running, failedKeys: flagSources(failed).map((f) => f.key), partialKeys: partialGaps(trows).map((r) => r.key), missingKeys: (state.collected.notAnswered?.keys || []).filter((k) => typeof k === "string"), extra: { certDays: state.collected.ssl?.found && Number.isFinite(state.collected.ssl.days_left) ? state.collected.ssl.days_left : null } }));
  renderFacts($("#rFacts"), facts, state.running ? "Collecting…" : "No facts extracted yet.");
  setTabCount($("#rTabFindings"), "Findings", items.filter((i) => i.tier !== "neighbor").length);
  renderBrief($("#rBrief"), $("#rBriefBody"), state.running || !state.target ? { rows: [], actions: [] } : reconBrief({ collected: state.collected, items, failed: flagSources(failed), type: state.type, target: state.target }));
  renderLookups();
  renderCards();
  renderTimeline();
  if (state.tab === "topology") drawGraph();
  return items;
}

// ---- tabs + topology --------------------------------------------------------------------
// Findings, By source and Topology are a real tablist (see makeTabs in workbench.js).
const tabs = makeTabs($("#rTabs"), (tab) => { state.tab = tab; if (tab === "topology") drawGraph(); });
function setTab(tab) { tabs.set(tab); }
bindVerdict($("#rVerdict"), { ledger: $("#rLedger"), setTab, tabEl: (t) => $(`#rTabs [data-tab="${t}"]`) });

// ---- graph pivots --------------------------------------------------------------------
// Selecting a node offers to run it. One click is one run: nothing expands on its own,
// and the port scan only runs while Recon's Port scan session mode is on.
function hidePivot() { $("#rPivot").hidden = true; $("#rPivot").innerHTML = ""; }
$("#rGraph").addEventListener("crawlr:node", (e) => {
  const { type, label } = e.detail;
  const asn = (String(label).match(/AS\d+/i) || [])[0];
  const value = type === "asn" || type === "cf_asn" ? asn : String(label).trim();
  if (!value) return;
  const kind = { subdomain: "Subdomain", ip: "IP address", asn: "Network", cf_asn: "Network", domain: "Domain" }[type] || "Host";
  const same = value.toLowerCase() === state.target.toLowerCase();
  const openUrl = type === "ip" ? `https://www.shodan.io/host/${value}` : asn ? `https://bgp.he.net/${asn}` : `https://${value}`;
  const box = $("#rPivot");
  box.hidden = false;
  box.innerHTML = h`<span class="pv-k">${kind}</span><span class="pv-v mono">${value}</span>
    <span class="pv-acts">${raw(same ? '<span class="dim">this is the current target</span>' : h`<button type="button" class="btn btn-sm btn-primary" data-run-node="${value}">Run recon on it</button>`)}
    ${raw(link(openUrl, type === "ip" ? "Open in Shodan" : asn ? "Open in bgp.he.net" : "Open site", "btn btn-sm"))}
    <button type="button" class="btn btn-sm btn-ghost" data-hide-pivot>Dismiss</button></span>`;
  box.querySelector("button, a")?.focus();
});
$("#rPivot").addEventListener("click", (e) => {
  if (e.target.closest("[data-hide-pivot]")) { hidePivot(); return; }
  const b = e.target.closest("[data-run-node]"); if (!b) return;
  if (state.running) { toast("A run is in progress. Cancel it or wait for it to finish."); return; }
  // The current case is already saved in History; this starts a new one for the selected node.
  toast(`New case: ${b.dataset.runNode}. The previous one is in History.`, 4000);
  run(b.dataset.runNode);
});
let d3Loading;
function loadD3() {
  if (window.d3) return Promise.resolve();
  d3Loading ??= new Promise((res, rej) => {
    const s = document.createElement("script");
    // Self-hosted (static/v2/vendor): no third-party script host, and the CSP stays script-src 'self'.
    s.src = new URL("../vendor/d3.min.js", import.meta.url).href;
    s.onload = res; s.onerror = () => rej(new Error("Could not load the graph library."));
    document.head.appendChild(s);
  });
  return d3Loading;
}
async function drawGraph() {
  const el = $("#rGraph");
  if (!state.target) { el.innerHTML = `<div class="empty">Run a target first.</div>`; return; }
  try {
    await loadD3();
    const { renderGraph } = await import("./graph.js");
    requestAnimationFrame(() => renderGraph(el, state.collected, state.target));
  } catch (err) {
    el.innerHTML = h`<div class="empty">${err.message}</div>`;
  }
}

// ---- AI ------------------------------------------------------------------------------------
const aiBody = () => {
  const c = state.collected;
  return { target: state.target, dns: c.dns || null, whois: c.whois || null, ssl: c.ssl || null, headers: c.headers || null, subdomains: c.subdomains || null, asn: c.asn || null, portscan: c.portscan || null, asn_detail: c.asn_detail || null, shodan: c.shodan || null, email_posture: c.email_posture || null, dns_depth: c.dns_depth || null, takeover: takeoverForAi(c, state.target), lookalikes: c.lookalikes || null, wellknown: c.wellknown || null };
};
// The ownership leads are not sent to the AI: names from inside files are not its business.
const hasData = () => Object.entries(state.collected).some(([k, v]) => SRC_NAME[k] && !OWNERSHIP_KEYS.includes(k) && v && !isFailed(v));
// What the report will cover, said for the kind of target on screen.
const AI_PITCH = {
  domain: "Get an attack surface summary for this domain: what is exposed, what looks misconfigured, and what to check next.",
  ip: "Get a host summary for this address: which services answer, who runs the network, and what to check next.",
  asn: "Get a network summary for this ASN: who operates it, how large it is, and what to check next.",
};
// The panel is redrawn whole. If focus was inside it (the button that was just pressed is gone),
// focus goes to the first control of the new content, or to the panel itself while it only says
// that it is working. Otherwise focus would drop to the page, and on a phone out of the drawer.
function keepPanelFocus(box, draw) {
  const had = box.contains(document.activeElement);
  draw();
  if (!had || (box.contains(document.activeElement) && document.activeElement !== box)) return;
  const next = box.querySelector("button:not([disabled]), a[href], textarea");
  if (!next) box.tabIndex = -1;
  (next || box).focus({ preventScroll: true });
}
function renderAi() { keepPanelFocus($("#rAiPanel"), drawAi); }
function drawAi() {
  const box = $("#rAiPanel");
  const note = (t) => `<p class="empty flat">${esc(t)}</p>`;
  if (!state.ai) {
    if (state.aiBusy) { box.innerHTML = `<p class="empty flat" role="status">Asking ${esc(providerName())}…</p>`; return; }
    if (state.running) { box.innerHTML = note("Available when the sources finish. AI never runs on its own."); return; }
    if (!state.target || !hasData()) { box.innerHTML = note(state.target ? "Nothing to analyze yet." : "Run a target first. AI analysis is optional and only runs when you ask."); return; }
    box.innerHTML = aiStartHtml("rec", AI_PITCH[state.type] || AI_PITCH.domain);
    return;
  }
  const deep = state.deep ? `<button class="btn btn-sm" type="button" data-open-rreport="deep">Deep analysis</button>` : aiAvailable() ? `<button class="btn btn-sm" type="button" id="rDeepBtn">Deep analysis…</button>` : "";
  box.innerHTML = summaryBlock(state.ai, { reportId: "summary", attr: "data-open-rreport", deepDive: deep });
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-open-rreport]");
  if (b) openReport(b.dataset.openRreport);
  if (e.target.id === "rDeepBtn") confirmDeep();
  if (e.target.id === "recAiRun") runAi();
  if (e.target.id === "recAiCopy") copyPrompt("/api/infra/prompt", aiBody());
  if (e.target.id === "recAiPasteGo") parseReply($("#recAiPaste")?.value).then((ai) => { if (ai) { state.ai = ai; saveHistory(); renderAi(); openReport("summary"); } });
  const bt = e.target.closest("[data-brief-tab]"); if (bt) { setTab(bt.dataset.briefTab); $("#rTabs").scrollIntoView({ behavior: "smooth", block: "start" }); }
});
function openReport(which) {
  const ai = which === "deep" ? state.deep : state.ai;
  if (!ai) return;
  openModal({ title: which === "deep" ? "Deep analysis" : "AI analysis", wide: true, body: `<div class="report">${markdown(ai.summary)}</div>`,
    actions: [{ label: "Copy markdown", onClick: () => navigator.clipboard?.writeText(ai.summary).then(() => toast("Copied")) }, { label: "Close", primary: true, onClick: closeModal }] });
}
// Runs only from the "Analyze with AI" button, after the cost has been shown.
async function runAi() {
  if (state.aiBusy || state.running || !aiAvailable() || !hasData()) return;
  state.aiBusy = true; renderAi();
  const row = log.add(`AI analysis (${providerName()})`); log.open();
  try {
    state.ai = normalizeAi(await postAi("/api/infra/summarize", aiBody()));
    log.set(row, `AI analysis · ${state.ai.model || providerName()}${state.ai.cached ? " · cached, no credit used" : ""}`, "done");
    saveHistory();
  } catch (err) {
    log.set(row, `AI analysis: ${err.detail || err.message}`, "err", err.raw);
    toast(err.detail || err.message, 5000);
  }
  state.aiBusy = false;
  renderAi();
}
function confirmDeep() {
  openModal({ title: "Run a deep analysis?", body: h`<p class="modal-p">${providerName()} gets everything collected for ${state.target} and writes a full attack surface assessment: exposure, likely entry points, misconfigurations and prioritized next steps.</p><p class="modal-p muted">${aiCost("deepdive")}</p>`,
    actions: [{ label: "Cancel", onClick: closeModal }, { label: "Run deep analysis", primary: true, onClick: async () => {
      closeModal();
      const row = log.add("Deep analysis"); log.open();
      try { state.deep = normalizeAi(await postAi("/api/analyze/deep", aiBody())); log.set(row, "Deep analysis complete", "done"); saveHistory(); renderAi(); openReport("deep"); }
      catch (err) { log.set(row, `Deep analysis: ${err.detail || err.message}`, "err", err.raw); toast(err.detail || err.message, 5000); }
    } }] });
}

// ---- run ---------------------------------------------------------------------------------------
async function source(label, url, body, key, headers = {}) {
  const row = log.add(label);
  pending.set(row, label); asked.add(key); renderAll();
  try {
    let d = await post(url, body, headers, state.controller?.signal);
    pending.delete(row);
    // An ownership answer is kept only as its reader returns it: bounded, and without guard text.
    if (OWNERSHIP_READERS[key]) d = OWNERSHIP_READERS[key]({ ...d, domain: d?.domain || state.target }) || { state: "failed", error: "The answer could not be read.", error_code: "bad_response", error_detail: "" };
    state.collected[key] = d;
    if (key === TRACKER_KEY) refreshShared();
    if (isFailed(d)) { const o = sourceOutcome(d); log.set(row, `${label}: ${o.text}`, "err", o.detail); }
    else if (d?.skipped) log.set(row, d.skip_reason === "nxdomain" ? `${label} · skipped: the domain does not resolve` : `${label} · skipped`, "skip");
    else if (!sourceHasResults(d)) log.set(row, `${label} · nothing found`, "none");
    else log.set(row, `${label} · done`, "done");
    renderAll();
    return d;
  } catch (err) {
    pending.delete(row);
    if (err.code === "cancelled") { log.set(row, `${label} · cancelled`, "skip"); return null; }
    state.collected[key] = { error: err.detail || err.message, error_code: err.code || "request_failed", error_detail: err.raw || "" };
    if (OWNERSHIP_READERS[key]) state.collected[key] = OWNERSHIP_READERS[key]({ ...state.collected[key], domain: state.target }) || state.collected[key];
    log.set(row, `${label}: ${err.detail || err.message}`, "err", err.raw);
    renderAll();
    return null;
  }
}

function setRunning(on) {
  state.running = on;
  const b = $("#rRunBtn");
  b.textContent = on ? "Cancel run" : "Run recon";
  b.classList.toggle("btn-primary", !on); b.classList.toggle("btn-cancel", on);
  if (!on) pending.clear();
  $("#rMain").setAttribute("aria-busy", on);
  paintModes();
}
export function cancel() {
  if (!state.running) return;
  state.cancelled = true;
  state.controller?.abort();
}

// opts.startedBy: "run" only when the investigator pressed Run recon (or Enter) in Recon's own box.
// Every other way in (a lead, a brief action, a topology node, the landing form, the other
// workbench) is a pivot, and a pivot never scans ports.
export async function run(raw0, opts = {}) {
  // One reading for every box (readTarget in core.js): scheme, credentials, port, path and a
  // trailing dot come off, an internationalized name runs in its ASCII form, an IPv6 address
  // without its brackets. Every source is then sent that one form.
  const read = readTarget(raw0), target = read.text;
  if (!target || state.running) return;
  stopDoc();
  // opts.type: the button that started this run knows what its value is (a domain lead). A URL
  // typed with its scheme says the same about its host.
  const type = reconType(target, opts.type || read.known);
  if (!RECON_TYPES.includes(type)) { toast(`${TYPE_LABEL[type] || "That"} targets run in Investigate.`); return; }
  // A private or reserved address: refused here, once, with one sentence, and nothing is sent.
  // The line under the box keeps the sentence after the toast has gone.
  const closed = ipProblem(target);
  if (closed) { $("#rTargetInput").value = target; $("#rTargetInput").dispatchEvent(new Event("input")); toast(`Not searched. ${closed}`, 7000); return; }
  const last = store.get(HISTORY_KEY, []).find((e) => e.type === "RECON" && e.v2 && e.target.toLowerCase() === target.toLowerCase());
  const prev = last ? { keys: buildFindings(last.results || {}, last.target, type).items.map((i) => i.key), ts: last.timestamp } : null;
  // opts.trail: how this case was reached, when it was opened from a lead of an Investigate case
  // (casework.js). A re-run of the same target keeps the trail its last run had.
  const trail = readTrail(opts.trail).length ? readTrail(opts.trail) : readTrail(last?.trail);
  Object.assign(state, { target, type, collected: {}, ai: null, deep: null, historyId: null, cancelled: false, controller: new AbortController(), prev, aiBusy: false, ran: Date.now(), scanNote: "", trail });
  // Decided once, when the run starts, and kept: switching Port scan on mid-run changes the next run.
  const scan = portscanFor({ on: session.on("portscan"), type, startedBy: opts.startedBy === "run" ? "run" : "pivot" });
  state.scanNote = scan.note;
  store.del(checkKey()); asked.clear(); shared = { byKey: {}, compared: 0 };
  $("#rTargetInput").value = target; renderSources(type);
  setRunning(true);
  $("#rLedger").innerHTML = ""; $("#rNotices").innerHTML = ""; $("#rEmpty").hidden = true; $("#rBySource").hidden = true; $("#rBySourceEmpty").hidden = false;
  $("#rTabs").hidden = false; setTab("findings"); hidePivot();
  $("#rNotes").value = ""; $("#rPurpose").value = ""; notesMeta();
  head(); log.start();
  if (scan.note) log.add(scan.note, "skip");
  renderAll(); renderAi();

  const on = srcOn;
  const T = { domain: target };
  if (type === "asn") {
    if (on("asndetail")) await source("ASN detail", "/api/infra/asn-detail", { asn_number: parseInt(target.replace(/^AS/i, ""), 10) }, "asn_detail");
  } else {
    const jobs = [];
    if (type === "domain" && on("dns")) jobs.push(source("DNS records", "/api/infra/dns", T, "dns"));
    if (type === "domain" && on("whois")) jobs.push(source("WHOIS", "/api/infra/whois", T, "whois"));
    if (on("ssl")) jobs.push(source("TLS certificate", "/api/infra/ssl", T, "ssl"));
    if (on("headers")) jobs.push(source("HTTP headers", "/api/infra/headers", T, "headers"));
    if (type === "domain" && on("subdomains")) jobs.push(source("Subdomains", "/api/infra/subdomains", T, "subdomains"));
    if (type === "domain" && on("harvest")) jobs.push(source("Passive discovery", "/api/recon/harvester", T, "harvest"));
    if (type === "domain" && on("emailsec")) jobs.push(source("Email security", "/api/infra/email-posture", T, "email_posture"));
    if (type === "domain" && on("dnsdepth")) jobs.push(source("DNS hardening", "/api/infra/dns-depth", T, "dns_depth"));
    if (type === "domain" && on("wellknown")) jobs.push(source("Published files", "/api/infra/wellknown", T, "wellknown"));
    if (on("asn")) jobs.push(source("Network owner", "/api/infra/asn", T, "asn"));
    if (on("exposure")) jobs.push(getKey("shodan") ? source("Exposure (Shodan)", "/api/recon/shodan", { target }, "shodan", { "X-Shodan-Key": getKey("shodan") }) : source("Exposure (InternetDB)", "/api/recon/internetdb", { target }, "shodan"));
    if (on("redirects")) jobs.push(source("Redirect chain", "/api/infra/redirects", { target }, "redirects"));
    if (on("techfp")) jobs.push(source("Tech fingerprint", "/api/infra/techfingerprint", T, "techfp"));
    if (type === "domain" && on("wayback")) jobs.push(source("Wayback Machine", "/api/infra/wayback", T, "wayback"));
    // One GET of the home page, like the header and fingerprint checks. Its IDs are compared with
    // the Recon cases saved in this browser; no ID is sent to anyone.
    if (type === "domain" && on("trackers")) jobs.push(source(TRACKER_SOURCE, "/api/recon/tracker-ids", T, TRACKER_KEY));
    await Promise.all(jobs);
    // Takeover candidates need the subdomain list, so they run once discovery is in.
    // Names that only resolve through a wildcard record are not asked about (see takeoverInput).
    const { hosts, wildcard_cnames } = takeoverInput(state.collected, target);
    const late = [];
    if (type === "domain" && on("takeover") && hosts.length && !state.cancelled) late.push(source("Takeover candidates", "/api/infra/takeover", { domain: target, hosts, wildcard_cnames }, "takeover"));
    if (scan.scan && !state.cancelled) late.push(source("Port scan", "/api/infra/portscan", T, "portscan"));
    // A few hundred DNS queries: kept out of the first wave so it does not slow the core checks.
    if (type === "domain" && on("lookalikes") && !state.cancelled) late.push(source("Lookalike domains", "/api/infra/lookalikes", T, "lookalikes"));
    await Promise.all(late);
    // IP to ASN map for the topology graph
    const c = state.collected;
    const ips = [...new Set([...(c.subdomains?.subdomains || []).flatMap((s) => flat(s.ips)), ...wildcardOf(c, target).ips, ...flat(c.dns?.records?.A)].filter((x) => /^\d+\.\d+\.\d+\.\d+$/.test(String(x))))].slice(0, 100);
    if (ips.length && !state.cancelled) { try { c.ipAsn = (await post("/api/infra/ip-asn", { ips }, {}, state.controller.signal)).results || {}; } catch { /* graph falls back to the main ASN */ } }
  }

  const silent = state.cancelled ? [...asked].filter((k) => !(k in state.collected)) : [];
  if (silent.length) state.collected.notAnswered = { keys: silent };
  setRunning(false);
  const items = renderAll();
  renderAi();
  const flags = items.filter((i) => i.tier === "flag").length;
  const t = tally(), other = items.filter((i) => i.tier !== "flag" && i.tier !== "neighbor").length;
  log.finish(`${state.cancelled ? "Cancelled · partial results · " : ""}${tallyText(t)} · ${plural(flags, "flag")}`, t.failed);
  head(`${TYPE_LABEL[type]} · ${plural(flags, "flag")} · ${plural(other, "other finding")} · ${tallyText(t)}${state.cancelled ? " · cancelled, partial" : ""}`);
  if (Object.keys(state.collected).length) saveHistory();
}

function head(meta) {
  // How the case was reached, when it was opened from a lead of another case.
  const view = trailView(state.trail, state.target, state.type), ids = new Set(store.get(HISTORY_KEY, []).map((e) => e.id));
  $("#rTrail").innerHTML = trailHtml(view, (id) => ids.has(id)); $("#rTrail").hidden = !view.length;
  $("#rMainHead").hidden = false;
  $("#rCaseTarget").textContent = state.target;
  $("#rCaseMeta").textContent = meta || TYPE_LABEL[state.type] || "";
}

// ---- document metadata: one lookup, on a click ---------------------------------------------------------
// It asks the Internet Archive for a list and then requests files from the target's own site, so
// it never runs with the other sources: the section under the findings says what it asks for and
// from whom, and the button starts it. It can take a minute and a half, so there is a clock and a
// Cancel, and a lookup that failed or timed out offers "Try again".
const docUi = { busy: false, seconds: 0, controller: null, timer: 0 };
function stopDoc() {
  docUi.controller?.abort(); clearInterval(docUi.timer);
  Object.assign(docUi, { busy: false, seconds: 0, controller: null, timer: 0 });
}
function renderLookups() {
  const box = $("#rLookups"), on = !!state.target && state.type === "domain";
  box.hidden = !on;
  box.innerHTML = on ? docLookup(state.target, state.collected[DOC_KEY], { busy: docUi.busy, seconds: docUi.seconds, blocked: state.running }) : "";
}
async function runDocMeta() {
  if (docUi.busy || state.running || state.type !== "domain" || !state.target) return;
  const target = state.target, started = Date.now(), ctl = new AbortController();
  Object.assign(docUi, { busy: true, seconds: 0, controller: ctl });
  // The clock ticks in place: the section is redrawn only when its state changes.
  docUi.timer = setInterval(() => { docUi.seconds = Math.round((Date.now() - started) / 1000); const c = $("#rLookups [data-doc-clock]"); if (c) c.textContent = `${docUi.seconds} s`; }, 1000);
  // A case opened from History has no run log: the section itself says what happened.
  const row = log.live ? log.add(`${DOC_SOURCE} (requests files from ${target})`) : null;
  const say = (text, status, detail) => { if (row) log.set(row, text, status, detail); };
  if (row) log.open();
  renderLookups(); $("#rLookups [data-doc-cancel]")?.focus({ preventScroll: true });
  let d;
  try { d = await post("/api/recon/doc-metadata", { domain: target }, {}, ctl.signal); }
  catch (err) {
    if (err.code === "cancelled") {
      // Aborted by Cancel, a new run or another case. Nothing is kept.
      if (docUi.controller === ctl) stopDoc();
      say(`${DOC_SOURCE} · cancelled`, "skip");
      if (state.target === target) { renderLookups(); $("#rLookups [data-doc-meta]")?.focus({ preventScroll: true }); }
      return;
    }
    d = { state: err.code === "rate_limited" ? "rate_limited" : "failed", error: err.detail || err.message, error_code: err.code || "request_failed", error_detail: err.raw || "" };
  }
  if (docUi.controller === ctl) stopDoc();
  if (state.target !== target) return;
  // Kept only as the reader returns it: bounded, and with the guard text read and removed.
  const read = readDocMeta({ ...d, domain: d?.domain || target }) || readDocMeta({ domain: target, state: "failed", error: "The answer could not be read.", error_code: "bad_response" });
  state.collected[DOC_KEY] = read;
  if (read.state === "refused") say(`${DOC_SOURCE} · not read: adult or dating site`, "skip");
  else if (isFailed(read)) say(`${DOC_SOURCE}: ${read.error}`, "err", read.error_detail);
  else if (!read.documents.length) say(`${DOC_SOURCE} · the archive lists no document`, "none");
  else say(`${DOC_SOURCE} · ${countsText(read.counts)}`, read.state === "ok" ? "done" : "none");
  saveHistory();
  renderAll();
  $("#rLookups [data-doc-meta]")?.focus({ preventScroll: true });
  toast(read.state === "ok" ? `Document metadata: ${countsText(read.counts)}.` : read.state === "refused" ? "Document metadata: not read." : isFailed(read) ? "Document metadata could not be read." : read.documents.length ? "Document metadata: the files declare nothing." : "Document metadata: the archive lists no document.", 4000);
}
$("#rLookups").addEventListener("click", (e) => {
  if (e.target.closest("[data-doc-cancel]")) { docUi.controller?.abort(); return; }
  if (e.target.closest("[data-doc-meta]")) runDocMeta();
});

// ---- history (classic-compatible RECON entries) ---------------------------------------------------
const HISTORY_KEY = "crawlr_history";
function saveHistory() {
  const list = store.get(HISTORY_KEY, []);
  const entry = { id: state.historyId || `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`, target: state.target, type: "RECON", kind: state.type, timestamp: Date.now(), results: state.collected, aiSummary: state.ai?.summary || null, ai: state.ai, deep: state.deep, notes: $("#rNotes").value, purpose: $("#rPurpose").value.trim(), ...(state.trail?.length ? { trail: state.trail } : {}), v2: true };
  state.historyId = entry.id;
  const i = list.findIndex((e) => e.id === entry.id);
  if (i >= 0) { entry.timestamp = list[i].timestamp; if (list[i].imported) entry.imported = list[i].imported; list[i] = entry; } else list.unshift(entry);
  while (list.length > 50) list.pop();
  writeHistory(list, entry.id, (l) => store.set(HISTORY_KEY, l));
}
export function loadHistory(e) {
  stopDoc();
  Object.assign(state, { target: e.target, type: reconType(e.target, e.kind), collected: readOwnership(e.results || {}), ai: e.ai || (e.aiSummary ? normalizeAi({ summary: e.aiSummary }) : null), deep: e.deep ? normalizeAi(e.deep) : null, historyId: e.id, running: false, prev: null, aiBusy: false, ran: e.timestamp, scanNote: "", trail: readTrail(e.trail) });
  $("#rTargetInput").value = e.target; renderSources(state.type); $("#rRunlog").hidden = true; $("#rTabs").hidden = false; setTab("findings"); hidePivot();
  head(`${TYPE_LABEL[state.type]} · ${e.imported ? "opened from a case file · collected" : "from history ·"} ${new Date(e.timestamp).toLocaleString()}`);
  $("#rNotes").value = e.notes || ""; $("#rPurpose").value = e.purpose || ""; notesMeta();
  refreshShared();
  renderAll(); renderAi();
}
export function clearCase() {
  cancel(); stopDoc(); shared = { byKey: {}, compared: 0 };
  Object.assign(state, { target: "", type: "", collected: {}, ai: null, deep: null, historyId: null, prev: null, aiBusy: false, scanNote: "", trail: [] });
  $("#rTrail").hidden = true; $("#rTrail").innerHTML = "";
  $("#rTargetInput").value = ""; $("#rMainHead").hidden = true; $("#rRunlog").hidden = true; $("#rLedger").innerHTML = ""; $("#rNotices").innerHTML = ""; $("#rBySource").hidden = true;
  $("#rEmpty").hidden = false; $("#rFacts").innerHTML = `<p class="empty flat">Nothing yet.</p>`; $("#rNotes").value = ""; $("#rPurpose").value = ""; notesMeta();
  renderSources(""); renderAi(); setTab("findings"); hidePivot(); renderLookups();
  $("#rCaseBar").hidden = true; $("#rVerdict").innerHTML = "";
  $("#rBrief").hidden = true; $("#rTabs").hidden = true; $("#rBySourceEmpty").hidden = false; $("#rTimelineBody").innerHTML = ""; setTabCount($("#rTabTimeline"), "Timeline", 0);
}

// ---- notes + export ----------------------------------------------------------------------------------
let notesTimer;
function notesMeta() {
  $("#rNotesCount").textContent = `${fmtNum($("#rNotes").value.length)} chars`;
  casePrint($("#rCasePrint"), { purpose: $("#rPurpose").value, notes: $("#rNotes").value, ran: state.target ? state.ran : 0 });
}
const noteSave = () => {
  notesMeta(); $("#rNotesStatus").textContent = "Saving…"; clearTimeout(notesTimer);
  notesTimer = setTimeout(() => { if (state.target) saveHistory(); $("#rNotesStatus").textContent = "Saved"; }, 600);
};
$("#rNotes").addEventListener("input", noteSave);
$("#rPurpose").addEventListener("input", noteSave);

export function exportCase() {
  if (!state.target) return;
  const { items, facts } = buildFindings(state.collected, state.target, state.type);
  const failed = failedSources();
  const purpose = $("#rPurpose").value.trim();
  const md = [`# CrawlR recon: ${state.target}`, `Generated ${new Date().toISOString()} · ${TYPE_LABEL[state.type]}${state.ran ? ` · collected ${new Date(state.ran).toISOString()}` : ""}`, "", ...(purpose ? [`**Purpose:** ${purpose}`, ""] : []),
    ...(failed.length ? ["## Sources that failed", ...failed.map((f) => `- **${f.name}:** ${f.text} (unknown, not a clean result)`), ""] : []),
    "## What we know", ...(facts.length ? facts.map((f) => `- **${f.k}:** ${mdLink(f, f.v)} _(${f.source})_`) : ["- Nothing extracted"]), "",
    ...TIERS.flatMap((t) => { const rows = items.filter((i) => i.tier === t.id); return rows.length ? [`## ${t.title} (${rows.length})`, ...rows.map((i) => `- ${mdLink(i)}${mdNote(i) ? ` · ${mdNote(i)}` : ""} _(${i.source})_`), ""] : []; }),
    ...ownershipMarkdown(state.collected, shared),
    ...((tl) => (tl.length ? ["## Timeline", ...tl.map((e) => `- ${e.date} · ${mdLink(e, e.title)}${e.detail ? ` · ${e.detail}` : ""} _(${e.source})_`), ""] : []))(reconTimeline(state.collected, state.target).events),
    ...(state.ai ? ["## AI analysis", state.ai.summary, ""] : []), ...(state.deep ? ["## Deep analysis", state.deep.summary, ""] : []),
    ...($("#rNotes").value.trim() ? ["## Notes", $("#rNotes").value.trim(), ""] : [])].join("\n");
  const name = `crawlr-recon-${slug(state.target)}`;
  const done = (fn) => () => { fn(); closeModal(); };
  openModal({ title: "Export recon",
    body: `<p class="modal-p">Everything is built in your browser. Nothing is uploaded.</p>
      <ul class="export-list"><li><b>Print or PDF</b> opens the print dialog with a clean, light layout. Choose "Save as PDF" there.</li><li><b>HTML</b> is one self-contained page you can send or archive.</li><li><b>Markdown</b> has findings, facts, AI reports and notes.</li><li><b>Case file</b> is the raw data from every source as JSON, with your notes. Open it in CrawlR on another machine from History.</li></ul>`,
    actions: [
      { label: "Case file", onClick: done(() => download(`${name}.json`, JSON.stringify(buildCaseFile({ mode: "recon", target: state.target, type: state.type, ran: state.ran, collected: { ...state.collected, ...(readTrail(state.trail).length ? { trail: readTrail(state.trail) } : {}) }, ai: state.ai, deep: state.deep, notes: $("#rNotes").value, purpose }), null, 2), "application/json")) },
      { label: "Markdown", onClick: done(() => download(`${name}.md`, md, "text/markdown")) },
      { label: "HTML", onClick: async () => { setTab("findings"); const html = await standaloneHtml(`CrawlR recon: ${state.target}`, $("#rMain"), $("#rAside")); download(`${name}.html`, html, "text/html"); closeModal(); } },
      { label: "Print or PDF", primary: true, onClick: () => { closeModal(); setTab("findings"); setTimeout(() => window.print(), 50); } },
    ] });
}

// ---- rail wiring -----------------------------------------------------------------------------------------
$("#rTargetInput").addEventListener("input", () => { const ch = choices($("#rTargetInput").value); const t = ch?.kind === "tld" ? "domain" : detect($("#rTargetInput").value); renderSources(RECON_TYPES.includes(t) ? t : ""); const note = readAs($("#rTargetInput").value); $("#rTargetDetected").innerHTML = $("#rTargetInput").value.trim() ? h`<span>Detected</span> <span class="pill ${RECON_TYPES.includes(t) ? "violet" : ""}">${TYPE_LABEL[t] || ""}</span>${RECON_TYPES.includes(t) ? "" : raw(' <span>runs in <a href="#investigate" data-goto="investigate">Investigate</a></span>')}${note ? raw(h` <span class="read-as">${note}</span>`) : ""}${ipProblem($("#rTargetInput").value) ? raw(h` <span class="read-as" id="rNotPublic">${ipProblem($("#rTargetInput").value)}</span>`) : ""}${raw(choiceHtml(ch, ch?.kind === "www" ? "" : "recon"))}` : ""; });
$("#rTargetInput").addEventListener("keydown", (e) => { if (e.key === "Enter" && !state.running) $("#rRunBtn").click(); });
$("#rRunBtn").addEventListener("click", () => { if (state.running) { cancel(); return; } document.dispatchEvent(new CustomEvent("crawlr:close-rail")); run($("#rTargetInput").value, { startedBy: "run" }); });
$("#rClearBtn").addEventListener("click", clearCase);
$("#rExportBtn").addEventListener("click", exportCase);
renderSources("");
