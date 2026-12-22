// Investigate mode: run sources, build the ledger, AI on request, deep dive, history, notes, export.
import { howTag, $, $$, h, raw, esc, link, store, toast, post, postAi, ApiError, getKey, aiAvailable, aiCost, freeLeft, userAiKey, providerName, detect, readTarget, notSearchable, baseAddress, handleUsable, TYPE_LABEL, fmtNum, fmtAgo, plural, partialGaps, sourceOutcome, sourceHasResults, sourceCoverage, coverageText, statusForAi, sourceTally, tallyText, download, slug } from "./core.js";
import { buildEvidence, ledgerTiers, aiSignature, isFinding, factsFor, avatarImages, hashView, hashCoverage, sourcePlan, emailParts, isFreeMail, aiPayloadFor, caseMarkdown, caseAnalysis, deepDiveUrls, ordinaryRequests, adultPassPlan, adultRefusal, makeGuardMemory, storedCase, activityReadings, offsetComparison, FOOTPRINT_NOTE } from "./evidence.js";
import { adultLeadsView, readAdultLeads, ADULT_LEADS_SOURCE, adultHost, adultOn, adultAllowed, usernameBody, withoutAdult, scrubResponse, scrubCollected, tallyView, reportForExport, isAdultRow, adultSummary, adultCheckText, guardText, adultFound, isBlockRow, isBlocked, readBlock, blockText, blockHtml, handleOf, readiness, stripGuard, ADULT_NOTICE, ADULT_SOURCE, ADULT_LOG, ADULT_PASS_KEYS, GUARD_VERDICT, NOT_RUN_KINDS, NOT_CHECKED_BLURB, NOT_RUN_BLURB } from "./adult.js";
import { session, MODE, normHandle, adultFor, startAdult, mayAddAdult, suspendContent, activeCase, portscanCase, deepDiveFor, makeSuspended, cleanPrefs, mayStore, sheetRowHtml, RUN_IN_PROGRESS_CASE } from "./modes.js";
import { paintBar, paintStatus } from "./modeui.js";
import { sourceCards } from "./renderers.js";
import { normalizeAi, markdown, summaryBlock, aiStartHtml, copyPrompt, parseReply } from "./ai.js";
import { investigateBrief } from "./brief.js";
import { reportHtml } from "./report.js";
import { openModal, closeModal } from "./ui.js";
import { pendingChecks, mergeChecks, linkCheckSource, checkPolicy, checkConfirmText } from "./links.js";
import { makeLinkChecker } from "./linkcheck.js";
import { readSocial, socialPanel, SOCIAL_CAP } from "./social.js";
import { readWeb, webPanel, WEB_CAP } from "./websearch.js";
import { nameCase, nameNotices, nameKnown, nameTierView, profileStatus, directoryText, readNameResult, readProfile, readProfiles, readQualifiers, scrubNames, QUALIFIERS, NAME_SOURCE, NAME_SOURCE_DESC, NAME_NOT_USABLE } from "./names.js";
import { adultToolsHtml, renderNameKnown, nameNoticesHtml, patchRow, makeLog, renderTiers, bindLedger, renderFacts, renderIdentityFacts, failedNotice, diffRuns, diffNotice, standaloneHtml, makeTabs, setTabCount, renderBrief, casePrint, renderVerdict, bindVerdict, identityHead, skeletonCards, addedFactsHtml, renderAnalysis, renderNext, trailHtml, activityBlocks, readingId, footprintHtml, diffCaptures, diffChoice, diffHint, DIFF_SAME } from "./workbench.js";
import { investigateTiles, writeHistory, boundAvatarHash } from "./present.js";
import { caseSpellings, checkFromProbe, checkFailed, checkLog, readSpellingChecks, SPELLING_SOURCE } from "./variants.js";
import { readPhone, phoneTileExtra, readRegion, needsCountry, defaultRegion, PHONE_REGIONS, PHONE_SOURCE, PHONE_SOURCE_DESC, PHONE_NOT_USABLE } from "./phone.js";
import { buildCaseFile } from "./casefile.js";
import { readSimilar, readProbe, similarBase, probeStatus, readSweep, sweepFromAnswer, sweepList, similarTier, sweepStatus } from "./similar.js";
import { readPick } from "./identity.js";
import { readCasework, readSteps, setStep, extendTrail, trailView, selfAuditOn, setSelfAudit, CASEWORK_KEYS } from "./casework.js";
import { carryEarlierReads, carrySource, markLastRead, ownRuns, linkHubPages, mergePlatformRetry, readProfileSources, readBlueskyHistory, readBlueskyHistories, blueskyHistoryView, BLUESKY_HISTORY_SOURCE, readLinkPages, linkHopAccounts, linkHopView, linkPageCandidates, linkPagesUnread, LINK_PAGES_MAX, linkPagesText, LINK_PAGES_SOURCE, readEmailAccounts, readDeep, readArchive, readArchives, archivable, archiveView, readCommitEmail, readCommitEmails, commitEmailsView, readPostActivity, readPostActivities, postActivityView, readArchiveDiff, readArchiveDiffs, archiveDiffView, COMMIT_EMAILS_SOURCE, POST_ACTIVITY_SOURCE, ARCHIVE_SOURCE, profileSourcesText, emailAccountsText, activityView, DEEP_READERS, PROFILE_SOURCE, PROFILE_SOURCE_DESC, EMAIL_ACCOUNTS_SOURCE, EMAIL_ACCOUNTS_DESC, ACTIVITY_SOURCE } from "./deep.js";
import { personTimeline } from "./timeline.js";
import { activityViewHtml } from "./renderers.js";
import { selfAudit, selfAuditText, SELF_AUDIT_TITLE, SELF_AUDIT_NOTE } from "./selfaudit.js";

// ---- sources ---------------------------------------------------------------
// AI analysis is not in this list on purpose: it never runs on its own. The investigator
// asks for it from the AI panel once the sources are in, and sees what it will cost first.
export const SOURCES = [
  { id: "sherlock", how: "guess",  name: "Sherlock",        desc: "username across 400+ sites",            types: ["username"],          on: true },
  { id: "maigret", how: "guess",   name: "Maigret",         desc: "username across 500 top sites, reads profile data where it can", types: ["username"], on: true },
  { id: "github", how: "record",    name: "GitHub",          desc: "profile, organisations, repos, linked accounts and commit emails", types: ["username"], on: true },
  { id: "profiles", how: "record", name: PROFILE_SOURCE,     desc: PROFILE_SOURCE_DESC,                      types: ["username"],          on: true },
  { id: "platform", how: "guess",  name: "Platform check",  desc: "reads the profile page on major platforms, asks Reddit and Discord directly, and says when a site blocks the check", types: ["username"], on: true },
  { id: "holehe", how: "guess",    name: "Holehe",          desc: "accounts registered to this email",     types: ["email"],             on: true },
  { id: "hibp", how: "index",      name: "Breaches",        desc: "known credential exposures",            types: ["email"],             on: true },
  { id: "gravatar", how: "record",  name: "Gravatar",        desc: "avatar profile for this email",         types: ["email"],             on: true },
  { id: "emailaccounts", how: "record", name: EMAIL_ACCOUNTS_SOURCE, desc: EMAIL_ACCOUNTS_DESC,              types: ["email"],             on: true },
  { id: "hunter", how: "index",    name: "Hunter.io",       desc: "addresses on the email's domain",       types: ["email"],             on: false, pro: "hunter" },
  { id: "harvester", how: "index", name: "Domain harvest",  desc: "hosts and other addresses on this email's domain, from 8 public sources. Skipped for mail providers such as gmail.com", types: ["email"], on: true },
  { id: "hash", how: "index",      name: "Hash lookup",     desc: "MalwareBazaar, CIRCL, OTX, ThreatFox",  types: ["hash"],              on: true },
  { id: "phone", how: "index",     name: PHONE_SOURCE,      desc: PHONE_SOURCE_DESC,                        types: ["phone"],             on: true, pro: "numlookup", proOptional: true },
  { id: "namesearch", how: "index", name: NAME_SOURCE,      desc: NAME_SOURCE_DESC,                         types: ["name"],              on: true },
  // Not part of the run: it starts when a ledger group with unchecked profile URLs is on screen.
  { id: "linkcheck", how: "guess", name: "Link check",      desc: "checks that each reported profile URL really exists, when you open a group", types: ["username"], on: true },
];
// "Active techniques" and "Adult sites" are not in this list: they are session modes (modes.js),
// off on every page load and never stored with these preferences.

// Stored switches for ordinary sources only. An older version kept "active" and an adult sites
// choice here; both are ignored and removed at once, so nobody arrives with a mode already on.
const { prefs: srcState, dirty: srcDirty } = cleanPrefs(store.get("crawlr_v2_sources", {}));
const saveSrc = () => store.set("crawlr_v2_sources", srcState);
if (srcDirty) saveSrc();
export const srcOn = (id) => (id in srcState ? !!srcState[id] : SOURCES.find((s) => s.id === id)?.on ?? false);
const setSrc = (id, v) => { if (!mayStore(id)) return; srcState[id] = v; saveSrc(); };

// ---- session modes: Adult sites and Active techniques ------------------------------------------
// Both live in modes.js, in memory only: off when the page loads, and on until the investigator
// switches them off or reloads. Nothing in this file switches one off for a new handle, a new
// case, Clear or a case opened from History, and nothing a case holds can switch one on.
// The handles the adult mode is suspended for in this session: one whose handle states an age
// under 18, one whose profiles stopped a run (the content check, here or on the server), and
// every case opened by a pivot from such a case. In memory only.
const suspended = makeSuspended();
const adultView = (type, target = $("#targetInput").value) => adultFor({ on: session.on("adult"), type, target, suspended }).view;
const activeView = (type) => activeCase(session.on("active"), type);
// The same two switches for the landing form, so they can be set before the first run starts.
export const modeRows = (type, target, prefix = "") => [{ id: "adult", view: adultView(type, target), desc: MODE.adult.desc, prefix }, { id: "active", view: activeView(type), desc: MODE.active.desc, prefix }];
// The two switches in the case bar, the status line under them, and the same two rows in the sheet.
function paintModes() {
  // For the case on screen the reason is the one its run was given (it may have been opened by a pivot).
  const same = normHandle($("#targetInput").value) === normHandle(state.target);
  const av = adultView(sourcesType), mine = av.state === "suspended" && state.minor && same;
  // The adult pass of the case on screen did not run (a fresh run is needed, or no source that
  // reads profiles answered): the strip says so, in the same words as the notice.
  const notRun = av.state === "applies" && same && state.type === "username" ? readBlock(state.collected.adultBlock) : null;
  const adultRowView = mine ? { ...av, reason: state.minor.reason } : notRun && NOT_RUN_KINDS.includes(notRun.kind) ? { ...av, state: "suspended", note: blockText(notRun), reason: blockText(notRun) } : av;
  const rows = [{ id: "adult", view: adultRowView, desc: MODE.adult.desc }, { id: "active", view: activeView(sourcesType), desc: MODE.active.desc }];
  paintBar($("#modes"), rows);
  // The line stays in view at every width, is repeated in the Case details drawer, and also names
  // Recon's mode while that is on: it is on for the session wherever the investigator is.
  paintStatus([$("#modeStatus"), $("#modeEcho")], [...rows, { id: "portscan", view: portscanCase(session.on("portscan"), ""), foreign: "Recon" }], { running: state.running, wait: RUN_IN_PROGRESS_CASE });
  for (const r of rows) $(`#sources [data-mode-row="${r.id}"]`)?.classList.toggle("off", !r.view.on);
}

// ---- name qualifiers ---------------------------------------------------------------
// Three optional boxes under the target, shown for a name. They rank what comes back and are
// never sent to a directory. Saved with the case and put back when it is opened from History.
const QUAL_INPUT = { location: "#qLocation", employer: "#qEmployer", keyword: "#qKeyword" };
const qualifiers = () => readQualifiers(Object.fromEntries(Object.entries(QUAL_INPUT).map(([k, sel]) => [k, $(sel).value])));
const setQualifiers = (q) => { const r = readQualifiers(q); for (const [k, sel] of Object.entries(QUAL_INPUT)) $(sel).value = r[k]; };
// A string the server will not search as a name: said under the target box, in plain words.
function nameError(msg) { const el = $("#nameError"); el.textContent = msg || ""; el.hidden = !msg; }
$("#targetInput").addEventListener("input", () => nameError(""));
$("#nameQualifiers").addEventListener("keydown", (e) => { if (e.key === "Enter" && !state.running) $("#runBtn").click(); });

// ---- the country of a phone number typed without a country code --------------------------------
// One select under the target, shown while the Phone type is active and the text does not start
// with a +. It starts on the browser's region when the numbering data knows it, otherwise
// the United States. The choice goes with the lookup as `region` and is saved with the case.
const regionSelect = $("#phoneRegion");
regionSelect.innerHTML = PHONE_REGIONS.map(([code, name]) => h`<option value="${code}">${name}</option>`).join("");
regionSelect.value = defaultRegion(globalThis.navigator?.language);
const phoneRegion = (target) => (needsCountry(target) ? readRegion(regionSelect.value) || "US" : "");
const paintCountry = (type) => { $("#phoneCountry").hidden = !(type === "phone" && needsCountry($("#targetInput").value)); };

let sourcesType = "";   // the target type the panel was last drawn for
export function renderSources(type) {
  sourcesType = type || "";
  $("#nameQualifiers").hidden = type !== "name";
  paintCountry(type);
  const box = $("#sources");
  const rows = SOURCES.filter((s) => !type || s.types.includes(type));
  box.innerHTML = rows.map((s) => h`
    <div class="source ${srcOn(s.id) ? "" : "off"}" data-src="${s.id}">
      <div>
        <div class="name" id="src-${s.id}">${s.name}${s.warn ? raw(' <span class="tag warn">caution</span>') : ""}${s.pro && !s.proOptional ? raw(' <span class="tag violet">your key</span>') : ""}</div>
        <div class="desc" id="srcd-${s.id}">${raw(howTag(s.how))}${s.desc}</div>
      </div>
      <label class="switch"><input type="checkbox" role="switch" data-toggle="${s.id}" ${srcOn(s.id) ? "checked" : ""} aria-label="${s.name}" aria-labelledby="src-${s.id}" aria-describedby="srcd-${s.id}"><span></span></label>
    </div>`).join("");
  if (!rows.length) box.innerHTML = h`<p class="empty flat">Type a target to see which sources apply.</p>`;
  // The two session modes close the list: the same switches as in the case bar, one state.
  box.insertAdjacentHTML("beforeend", sheetRowHtml("adult", adultView(sourcesType)) + sheetRowHtml("active", activeView(sourcesType)));
  paintModes();
  paintCount();
}
// The modes as they stand now, redrawn in place (the minor rules finished loading, for one).
export function refreshModes() { paintModes(); paintCount(); }
// The Sources button shows how many are switched on for this target type.
function paintCount() {
  const sw = $$("#sources [data-toggle], #sources [data-session-mode]"), on = sw.filter((el) => el.checked).length, all = sw.length;
  $("#sourcesCount").textContent = all ? `${on} of ${all}` : "";
}
$("#sources").addEventListener("change", (e) => {
  const t = e.target.dataset.toggle;
  if (t) {
    const s = SOURCES.find((q) => q.id === t);
    if (e.target.checked && s?.pro && !s.proOptional && !getKey(s.pro)) {
      e.target.checked = false;
      toast(`${s.name} needs your key. Add it in Settings.`);
      return;
    }
    setSrc(t, e.target.checked);
    e.target.closest(".source").classList.toggle("off", !e.target.checked);
    paintCount();
    if (t === "linkcheck") { if (e.target.checked) checker.watch(); else { checker.reset(); renderLedger(); } }
  }
});

// A mode changed: the bar and the sheet follow in place (no redraw, so focus stays on the switch),
// and Deep Dive in the AI panel becomes available or not.
// Active techniques gates Deep Dive only, so it applies the moment it is switched: no run is needed.
// Adult sites switched on with a finished case on screen offers to add the check to that case.
session.subscribe((id) => { paintModes(); paintCount(); if (id === "active" && state.target && !state.aiBusy) renderAiPanel(); if (id === "adult" && state.target && !state.running) renderLedger({ keep: true }); });

// ---- run log + result tabs -----------------------------------------------------
const log = makeLog($("#runlog"));
const tabs = makeTabs($("#tabs"));

// ---- state -------------------------------------------------------------------
// prev: { keys, ts, ai, sig } from the last saved run of the same target, for the diff.
// view: which identity cluster "What we know" shows; "" means the primary one.
// live: this case was run in this session, so its header and run log follow the tally.
// pending: sources of the run in flight that have not answered yet (label by key), for the placeholders.
const pending = new Map();
// asked: the keys of every source this run started, so a cancelled run knows which never answered.
const asked = new Set();
export const state = { nameInvalid: "", offers: [], target: "", type: "", collected: {}, ai: null, deepDive: null, historyId: null, running: false, cancelled: false, controller: null, prev: null, aiBusy: false, ran: 0, view: "", live: false, imported: false, adultMode: false, adultBlocked: "", minor: null };
// The social site search of a name case (social.js). Kept apart from state.collected on purpose:
// what is in there is saved, exported and given to the AI, and these rows must be none of those.
const social = { name: "", phase: "idle", result: null, used: 0 };
const socialHtml = () => {
  if (state.type !== "name" || state.nameInvalid || !state.target || state.running) return "";
  if (social.name !== state.target) Object.assign(social, { name: state.target, phase: "idle", result: null });
  return socialPanel({ name: state.target, hasKey: !!getKey("brave"), phase: social.phase, result: social.result, used: social.used });
};
async function runSocialSearch() {
  const name = state.target, key = getKey("brave");
  if (state.type !== "name" || state.nameInvalid || !name || !key || state.running || social.phase === "busy" || social.used >= SOCIAL_CAP) return;
  Object.assign(social, { name, phase: "busy", result: null, used: social.used + 1 });
  renderLedger();
  let result;
  try {
    result = readSocial(await post("/api/recon/social-search", { name }, { "X-Brave-Key": key })) || { failed: true, error: "The answer could not be read.", auth: false, profiles: [], sites: {} };
  } catch (err) {
    result = { failed: true, error: String(err?.detail || err?.message || "The search failed.").slice(0, 200), auth: err?.status === 401, profiles: [], sites: {} };
  }
  // The case on screen may have changed while the search ran. Its answer belongs to the name asked.
  if (state.target !== name || state.type !== "name") { Object.assign(social, { name: "", phase: "idle", result: null }); return; }
  Object.assign(social, { phase: "done", result });
  renderLedger();
  $("#socialPanel")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
}
// The web search of a name case (websearch.js). Outside state.collected for the same reason.
const web = { name: "", phase: "idle", result: null, used: 0 };
const webHtml = () => {
  if (state.type !== "name" || state.nameInvalid || !state.target || state.running) return "";
  if (web.name !== state.target) Object.assign(web, { name: state.target, phase: "idle", result: null });
  const known = nameCase(state.collected, state.target).people.filter((r) => r.kind === "account" && r.profile !== "gone").map((r) => `${r.source}:${r.handle}`.toLowerCase());
  return webPanel({ name: state.target, hasKey: !!getKey("brave"), phase: web.phase, result: web.result, used: web.used, known });
};
async function runWebSearch() {
  const name = state.target, key = getKey("brave");
  if (state.type !== "name" || state.nameInvalid || !name || !key || state.running || web.phase === "busy" || web.used >= WEB_CAP) return;
  Object.assign(web, { name, phase: "busy", result: null, used: web.used + 1 });
  renderLedger();
  const failed = (error, auth = false) => ({ failed: true, error, auth, sent: [], results: [] });
  let result;
  try {
    // The details as they stand in the boxes now, so one can be changed and the search made again.
    result = readWeb(await post("/api/recon/web-search", { name, ...qualifiers() }, { "X-Brave-Key": key }), name) || failed("The answer could not be read.");
  } catch (err) {
    result = failed(String(err?.detail || err?.message || "The search failed.").slice(0, 200), err?.status === 401);
  }
  if (state.target !== name || state.type !== "name") { Object.assign(web, { name: "", phase: "idle", result: null }); return; }
  Object.assign(web, { phase: "done", result });
  renderLedger();
  $("#webPanel")?.scrollIntoView({ behavior: "smooth", block: "nearest" });
}
const checkKey = () => `crawlr_checked_${state.target}`;
const checked = () => new Set(store.get(checkKey(), []));

const SRC_NAME = { sherlock: "Sherlock", maigret: "Maigret", github: "GitHub", holehe: "Holehe", hibp: "Breaches", gravatar: "Gravatar", hunter: "Hunter.io", harvester: "Domain harvest", hash: "Hash lookup", phone: PHONE_SOURCE, nameResult: NAME_SOURCE, enricher: "Profile enrichment", platformCheck: "Platform check", profileScrape: "Profile scrape", githubDeep: "GitHub details", profiles: PROFILE_SOURCE, linkPages: LINK_PAGES_SOURCE, emailAccounts: EMAIL_ACCOUNTS_SOURCE, githubActivity: ACTIVITY_SOURCE, avatarHash: "Avatar comparison", adultCheck: ADULT_SOURCE, linkCheck: "Link check" };
// Every count of sources on this page comes from this one tally. The link check is a source like
// any other: its row is built from the stored results, or from the error if the verifier failed.
// Counted over the adult-free view: Sherlock and Maigret are never "with results" for rows on
// adult sites. Those are tallied only as the separate adult site check, in a case with the mode on.
const tally = () => sourceTally({ ...tallyView(state.collected, state.target, state.type), linkCheck: linkCheckSource(state.collected) }, SRC_NAME);
const failedSources = () => tally().rows.filter((r) => r.state === "failed");
// Identical evidence means an identical AI answer, so a re-run can reuse the last one.
const adultItems = (items) => items.filter((i) => i.tier === "adult");
const hasAdult = () => adultAllowed(state.collected, state.target, state.type);
// Above the findings: what the adult and dating site rows are, or why they were not asked for.
// A case the minor guard stopped says which profile triggered it, with the source as a link to
// that profile, so it can be checked. The quoted text is remote and is escaped in blockHtml.
// What a case that was not searched could have been meant as. One button each, and a click starts
// that case: nothing here runs on its own. (The click is handled in app.js, data-search-as.)
const offersHtml = (offers) => (offers.length ? `<p class="empty-offers">${offers.map((o) => h`<button type="button" class="btn btn-sm" data-search-as="${o.to}" data-value="${o.value}" data-search-type="${o.type}">${o.label}</button>`).join(" ")}</p>` : "");
// Text with a space, typed as a username: why it was not searched as typed, and what was done instead.
function spellingNotice() {
  if (state.type !== "username" || !state.nameInvalid || !caseSpellings(state.type, state.target).length) return "";
  return h`<div class="notice" role="note" id="spellingNotice">${state.nameInvalid} Its spellings as one handle are listed below${state.running ? " and are being checked" : ""}. ${raw(offersHtml(state.offers))}</div>`;
}
// A plus address is a search of its own. The notice says so and offers the address it delivers to.
function plusNotice() {
  const base = state.type === "email" && !state.running ? baseAddress(state.target) : "";
  return base ? h`<div class="notice" role="note" id="plusNotice">This is a tagged address, and sources index an address as it was given to them. The same mailbox without the tag is <span class="mono">${base}</span>. <button type="button" class="btn btn-sm" data-search-as="investigate" data-value="${base}" data-search-type="email">Search ${base}</button></div>` : "";
}
function adultNotice() {
  if (state.type === "username" && isBlocked(state.collected)) return `<div class="notice" role="note" id="adultNotice">${blockHtml(state.collected.adultBlock, handleOf(state.target))}${NOT_RUN_KINDS.includes(readBlock(state.collected.adultBlock)?.kind) ? "" : " The other sources ran as usual."}</div>`;
  if (state.adultBlocked) return h`<div class="notice" role="note" id="adultNotice">${state.adultBlocked}</div>`;
  if (canAddAdult()) return `<div class="notice" role="note" id="adultNotice">Adult sites is on, and this case ran without it. The case does not need to run again. <button type="button" class="btn btn-sm" data-adult-add>Check adult and dating sites for this case</button></div>`;
  if (!hasAdult()) return "";
  // A part of the adult pass that failed is unknown, never "not found". (A case saved before the
  // pass was its own request keeps Maigret's failure inside its ordinary answer.)
  const c = state.collected, why = (d) => (d && (d.adult_error || d.error) ? String(d.adult_error || d.error).slice(0, 160) : "");
  const failedParts = [["Sherlock", why(c.sherlockAdult)], ["Maigret", why(c.maigretAdult) || (c.maigret?.adult_error ? why(c.maigret) : "")]].filter(([, w]) => w);
  // A source the profile check could not read (GitHub is rate limited often) is said too.
  const silent = readiness(c).silent;
  return h`<div class="notice" role="note" id="adultNotice">${ADULT_NOTICE}${silent.length ? ` Profile check: ${silent.join(", ")} did not answer, so its text was not read.` : ""}${failedParts.map(([name, w]) => ` ${name} could not check adult and dating sites (${w}), so that part is unknown, not "not found".`).join("")}</div>`;
}

// ---- ledger + facts -------------------------------------------------------------
// Similar handles whose check is in flight (see simCheck), and rows whose archive lookup is.
const simBusy = new Set();
// The sweep of the similar handles (see simSweep): in flight, and why the last one did not run.
let sweepBusy = false, sweepError = { target: "", text: "" };
const archBusy = new Set();
// The other lookups made on a click, while in flight: "commit:<row>", "post:<row>", "diff:<row>".
const lookBusy = new Set();
// The two captures the investigator chose to compare on a row, so a redraw keeps the selects.
const diffPick = new Map();
function evidence() {
  const ev = buildEvidence(state.collected, state.target, state.type);
  // Leads and host inventory are not findings, so they are not part of "what changed".
  // A name case has candidates and no findings, so there is nothing for "what changed" to compare.
  const diff = !state.running && state.prev && state.type !== "name" ? diffRuns(state.prev.keys, ev.items.filter(isFinding)) : null;
  if (diff) { const added = new Set(diff.added.map((i) => i.key)); for (const it of ev.items) it.isNew = added.has(it.key); }
  // Similar handles are offered once the run is in: they are built from the handle and from the
  // name on the primary profile, which is not known until the sources have answered.
  // A handle whose check is in flight says so in every redraw, not only on the button that was pressed.
  for (const it of ev.items) if (it.sim && simBusy.has(it.sim.variant)) it.sim.busy = true;
  // A lead the investigator parked or followed says so on its row, and an archive lookup in
  // flight says so on its button, in every redraw.
  const steps = readSteps(state.collected.nextSteps);
  for (const it of ev.items) { if (it.tier === "lead" && steps[it.key]) it.step = steps[it.key].state; if (it.archive && archBusy.has(it.key)) it.archive.busy = true; }
  // So do the commit email, post activity and archive comparison lookups, and a row keeps the
  // two captures that were chosen on it.
  for (const it of ev.items) {
    if (it.canCommitEmails && lookBusy.has(`commit:${it.key}`)) it.commitBusy = true;
    if (it.canPostActivity && lookBusy.has(`post:${it.key}`)) it.postBusy = true;
    if (it.canBlueskyHistory && lookBusy.has(`bluesky:${it.key}`)) it.blueskyBusy = true;
    if (it.pcRetry && state.type === "username") { it.pcRetryOn = true; if (lookBusy.has(`pc:${it.key}`)) it.pcBusy = true; }
    // The archive lookup of a linked account: offered while the adult mode is on for this case.
    if (it.adult?.lead?.archive && adultLeadsOn()) it.adultArchive = { busy: lookBusy.has(`adultarch:${it.key}`), retry: !!readAdultLeads(state.collected.adultLeads)?.archives?.[`${it.adult.lead.site}/${it.adult.lead.slug}`] };
    if (it.archiveDiffPairs) { if (lookBusy.has(`diff:${it.key}`)) it.diffBusy = true; if (diffPick.has(it.key)) it.diffPick = diffPick.get(it.key); }
  }
  return { ...ev, items: state.running ? ev.items.filter((i) => i.tier !== "similar") : ev.items, diff };
}
// opts.keep: a redraw after the investigator changed one row (added or removed a profile from a
// similar handle). Every group stays open or closed as it was.
function renderLedger(opts = {}) {
  const ev = evidence();
  const open = opts.keep ? new Map($$("#ledger .tier").map((t) => [t.dataset.tier, !t.classList.contains("collapsed")])) : null;
  if (open && opts.openTier) open.delete(opts.openTier);
  const { items, facts, diff } = ev;
  $("#emptyState").hidden = true;
  // A name case opens with its caveat, always, then says how the search went.
  const isName = state.type === "name" && !state.nameInvalid;
  // When the search answered but its directories did not, the name notice already names each one.
  const failedShown = failedSources().filter((f) => !(isName && f.key === "nameResult" && nameCase(state.collected, state.target).result));
  $("#notices").innerHTML = (isName ? nameNoticesHtml(nameNotices(state.collected, state.target)) : "") + failedNotice(failedShown) + spellingNotice() + plusNotice() + adultNotice() + (diff ? diffNotice(diff, state.prev.ts) : "") + webHtml() + socialHtml();
  const nothing = state.running
    ? `<div class="empty"><h3>Collecting</h3><p>Findings appear here as each source answers.</p></div>`
    : state.nameInvalid ? h`<div class="empty"><h3>Not searched</h3><p>${state.nameInvalid} ${state.type === "phone" ? "Nothing was looked up." : state.type === "username" ? "No source was asked." : "No directory was asked."}</p>${raw(offersHtml(state.offers))}</div>`
    : failedSources().length
      ? `<div class="empty"><h3>No findings from the sources that answered</h3><p>Some sources failed, so this is not a clean negative. See the notice above and try again.</p></div>`
      : `<div class="empty"><h3>Nothing found</h3><p>Every source answered and none had a result for this target.</p></div>`;
  // The adult group says what its count is made of, under its heading.
  // A case the minor guard stopped has one row in that group's place, open, saying why.
  const stopped = adultItems(items).some(isBlockRow);
  const tiers = nameTierView(ledgerTiers(state.target, state.type, state.collected).map((t) => (t.id === "adult" ? (stopped ? { ...t, open: true, count: "not checked", blurb: NOT_RUN_KINDS.includes(readBlock(state.collected.adultBlock)?.kind) ? NOT_RUN_BLURB : NOT_CHECKED_BLURB } : { ...t, note: adultSummary(adultItems(items)), ...(adultLeadsOn() ? { tools: adultToolsHtml(adultLeadsView(state.collected, state.target, { hasKey: !!getKey("brave"), busy: { hubs: lookBusy.has("adult:hubs"), search: lookBusy.has("adult:search") }, pages: adultLeadPages().length })) } : {}) }) : t.id === "similar" ? { ...t, ...similarTier(items, readSweep(state.collected.similarSweep, similarBase(state.target, state.type)), { busy: sweepBusy, error: sweepError.target === state.target ? sweepError.text : "", gate: ev.similarGate }) }
    // After a pick the rows that moved to another person are shown, not folded away.
    : t.id === "different" && ev.identity.picked ? { ...t, open: true }
    // Unverified leads stay closed beside a Linked group. With nothing Linked they are what the case has, so they are shown.
    : t.id === "matches" && !items.some((i) => i.tier === "linked") ? { ...t, open: true } : t)), items);
  renderTiers($("#ledger"), items, tiers, checked(), nothing, { check: (tier) => checker.waiting(tier), pending: state.running ? [...pending.values()] : [], imported: state.imported, handle: state.type === "username" ? state.target.replace(/^@/, "") : "", open });
  paintSummary(ev);
  renderTimeline(ev);
  renderFootprint(ev);
  checker.watch();
}
// What sits beside and above the rows: "What we know", the tab count and the brief. Drawn with the
// ledger, and on its own when a single row changes.
function paintSummary(ev) {
  const { items, facts } = ev;
  const isName = state.type === "name" && !state.nameInvalid;
  const emptyFacts = state.running ? "Collecting…" : "No facts extracted yet.";
  // A person case shows one identity at a time, so one person's name never sits beside another's.
  // state.view is only ever what the investigator picked; with no pick the primary cluster shows.
  // A name case selects nobody: no facts, no identity, only what is known about the search.
  if (isName && !state.running) renderNameKnown($("#facts"), nameKnown(state.collected, state.target));
  else if (ev.identity.views.length) renderIdentityFacts($("#facts"), ev.identity, (id) => factsFor(ev, id), state.view, emptyFacts);
  else renderFacts($("#facts"), facts, emptyFacts);
  // Facts of profiles added from a similar handle: apart from every identity, at the end.
  if (!isName && ev.added?.length) $("#facts").insertAdjacentHTML("beforeend", addedFactsHtml(ev.added));
  if (state.type === "name") setTabCount($("#tabFindings"), "Candidates", items.filter((i) => i.tier === "people").length);
  else setTabCount($("#tabFindings"), "Findings", items.filter(isFinding).length);
  // The identity header: whose profiles these are. Username and email cases only.
  const head = !isName && (state.type === "username" || state.type === "email") ? identityHead(ev.identity, state.view) : "";
  $("#identity").innerHTML = head; $("#identity").hidden = !head;
  // The verdict tiles wait for the run to finish, like the brief: a count mid-run is half a picture.
  $("#caseBar").hidden = !state.target;
  const rows = tally().rows, keysOf = (st) => rows.filter((r) => r.state === st).map((r) => r.key);
  // Sources that were asked and had not answered when the run was cancelled: unknown, never zero.
  const missing = (state.collected.notAnswered?.keys || []).filter((k) => typeof k === "string");
  renderVerdict($("#verdict"), !state.target || state.nameInvalid ? [] : investigateTiles({ items, collected: state.collected, type: state.type, running: state.running, failedKeys: keysOf("failed"), partialKeys: partialGaps(rows).map((r) => r.key), missingKeys: missing, extra: tileExtra() }));
  // The written brief waits for the run to finish, so it never describes half a picture.
  // A person case's brief ends on the one thing to check first: the top of the ranked next steps.
  const quiet = state.running || !state.target || state.nameInvalid;
  const first = !quiet && person() ? analysisOf(ev).suggestions.top[0]?.title || "" : "";
  const brief = quiet ? { rows: [], actions: [] } : investigateBrief({ collected: state.collected, items, facts, identity: ev.identity, failed: failedSources(), incomplete: [...rows.filter((r) => r.state === "failed").map((r) => r.name), ...partialGaps(rows).map((r) => r.name), ...missing.map((k) => SRC_NAME[k] || k)], type: state.type, target: state.target, similarLine: ev.similarLine, first });
  // A person case has its next steps in their own ranked list, so the brief carries no buttons.
  renderBrief($("#brief"), $("#briefBody"), person() ? { ...brief, actions: [] } : brief);
  if (!quiet) setFolds(brief.rows);
  paintAnalysis(ev);
  paintTrail();
}
// The three summaries above the findings are folded, so the findings come first. Each says its
// main point on the closed line. "At a glance" starts open when it has something to check, and
// always in a case with no identity or next steps. Set once per run: after that the reader decides.
let foldKey = "";
function setFolds(rows) {
  $("#briefPeek").textContent = rows[0]?.text || "";
  const key = `${state.type}|${state.target}|${state.ran}`;
  if (key === foldKey) return;
  foldKey = key;
  $("#briefFold").open = !person() || rows.some((r) => r.level === "flag");
  $("#analysisFold").open = false; $("#nextFold").open = false;
}
// Paper has no closed sections: they open for printing and go back afterwards.
let printed = [];
addEventListener("beforeprint", () => { printed = $$(".fold:not([open])"); for (const d of printed) d.open = true; });
addEventListener("afterprint", () => { for (const d of printed) d.open = false; printed = []; });
// What the evidence says and what to do next (analysis.js): rules only, and like the brief they
// wait for the run to finish. Drawn with the summary and again when a step is parked or followed.
const analysisOf = (ev) => caseAnalysis(ev, { collected: state.collected, target: state.target, type: state.type, failed: failedSources().map((f) => f.name) });
function paintAnalysis(ev = evidence()) {
  const show = person() && !state.running && !!state.target;
  const a = show ? analysisOf(ev) : null;
  const was = (sel) => !!$(`#nextBody ${sel}`)?.open;
  const more = was(".next-more:not(.next-held)"), held = was(".next-held");
  renderAnalysis($("#analysis"), $("#analysisBody"), a?.assessment);
  renderNext($("#nextSteps"), $("#nextBody"), a?.suggestions, { busy: archBusy, look: lookBusy, open: more, held });
  $("#analysisPeek").textContent = a?.assessment?.headline?.split(". ")[0] || "";
  $("#nextPeek").textContent = a?.suggestions?.top[0]?.title || "";
}
// How the case was reached. An earlier case is a button while it is still in History.
function paintTrail() {
  const el = $("#trail"), view = state.target ? trailView(state.collected.trail, state.target, state.type) : [];
  const ids = new Set(getHistory().map((e) => e.id));
  el.innerHTML = trailHtml(view, (id) => ids.has(id));
  el.hidden = !view.length;
}
bindLedger($("#ledger"), checkKey);
// ---- timeline -----------------------------------------------------------------------------------
// A username or an email case: every dated fact the sources returned, oldest first, each with its
// source and with whether the date is a record or self-declared. Under it, when GitHub's public
// events were read, the hours and weekdays they fall on. Nothing here is inferred.
const person = () => (state.type === "username" || state.type === "email") && !state.nameInvalid;
const timeline = () => (person() ? personTimeline(state.collected, state.target, state.type) : { events: [], today: "" });
function renderTimeline(ev) {
  const tab = $("#tabTimeline"), box = $("#timelineBody"), act = $("#activityBox");
  const show = person() && !!state.target;
  tab.hidden = !show; tab.disabled = !show;
  if (!show) { if (tabs.get() === "timeline") tabs.set("findings"); box.innerHTML = ""; act.hidden = true; act.innerHTML = ""; setTabCount(tab, "Timeline", 0); return; }
  const { events, today } = timeline();
  setTabCount(tab, "Timeline", events.length);
  const row = (e, i, all) => h`<li class="tl-ev ${e.future ? "future" : ""} ${e.basis === "self" ? "self" : ""}">
      <span class="tl-year">${i === 0 || all[i - 1].date.slice(0, 4) !== e.date.slice(0, 4) ? e.date.slice(0, 4) : ""}</span>
      <time datetime="${e.date}">${e.date}</time>
      <div class="tl-what"><b>${raw(link(e.url, e.title, "", { kind: e.link_kind || "" }))}</b>${e.detail ? raw(h`<span>${e.detail}</span>`) : ""}</div>
      <span class="tl-meta"><span class="tl-when">${e.when}</span><span class="tl-src">${e.source}</span><span class="tl-basis ${e.basis}">${e.basis_text}</span></span>
    </li>`;
  const past = events.filter((e) => !e.future), future = events.filter((e) => e.future);
  box.innerHTML = events.length ? `<p class="tl-note">Every date below was reported by a source in this run, for an account the findings file as Linked or Matches. "Site record" means the site or the index wrote the date. "Self-declared" means the account holder, a commit or a key says so, and it can be false. A source that failed leaves a gap, not a clean record.</p>
    <ol class="tl">${past.map(row).join("")}<li class="tl-now"><span class="tl-year"></span><time datetime="${esc(today)}">${esc(today)}</time><b>Today</b></li>${future.map((e, i, all) => row(e, i, all)).join("")}</ol>`
    : `<p class="empty flat">${state.running ? "Collecting…" : "No dated facts in this case. Profiles that state when they were made, commits, keys and breaches supply them."}</p>`;
  // When the accounts are active: GitHub's public events, and the posts of each account whose
  // post activity was asked for on a click. One block per reading, drawn by one renderer, the
  // primary identity's first. A reading is shown as the case's own only while its account is the
  // person the case is about; any other stays on the page under a pill and a note that say whose
  // account it is. Above them, when two or more of the identity's readings carry a range, one
  // sentence on whether the ranges fit, tagged as the hint it is. Never an adult or dating site.
  const view = ev || evidence();
  const a = activityBlocks(activityReadings(view), offsetComparison(view), activityViewHtml);
  act.hidden = !a;
  act.innerHTML = a;
}
// ---- "This is me" and the footprint view ----------------------------------------------------------
// The switch is the investigator's own statement about the case (collected.selfAudit, casework.js):
// kept with the case in this browser, never taken from a case file, never sent anywhere. While it
// is on, a fourth tab lists what the case shows about them and what to do about each item, built
// by rules (selfaudit.js). Like the brief, the list waits for the run to finish.
function renderFootprint(ev) {
  const tab = $("#tabFootprint"), box = $("#footprintBody"), set = $("#selfSet"), sw = $("#selfSwitch");
  const may = person() && !!state.target, on = may && selfAuditOn(state.collected, state.type);
  set.hidden = !may;
  sw.checked = on; $("#selfMode").classList.toggle("off", !on);
  const show = on && !state.running;
  tab.hidden = !show; tab.disabled = !show;
  if (!show) { if (tabs.get() === "footprint") tabs.set("findings"); box.innerHTML = ""; setTabCount(tab, "Footprint", 0); return; }
  const res = selfAudit(ev || evidence(), state.collected, { target: state.target, type: state.type });
  setTabCount(tab, "Footprint", res.items.length);
  box.innerHTML = footprintHtml(res, { title: SELF_AUDIT_TITLE, note: SELF_AUDIT_NOTE, sum: selfAuditText(res), statement: FOOTPRINT_NOTE });
}
function openFootprint() {
  if ($("#tabFootprint").hidden) return;
  tabs.set("footprint");
  const head = $("#footprintH");
  head?.scrollIntoView({ block: "start" }); head?.focus({ preventScroll: true });
}
$("#selfSwitch").addEventListener("change", (e) => {
  if (!person() || !state.target) { e.target.checked = false; return; }
  // Set in place: a run in flight holds this object.
  const next = setSelfAudit(state.collected, e.target.checked);
  if (next.selfAudit) state.collected.selfAudit = next.selfAudit; else delete state.collected.selfAudit;
  saveHistory();
  renderLedger({ keep: true });
  const n = e.target.checked && !state.running ? selfAudit(evidence(), state.collected, { target: state.target, type: state.type }).items.length : 0;
  profileLive.textContent = !e.target.checked ? "This case is no longer marked as being about you. The Footprint tab was removed."
    : state.running ? "This case is marked as being about you. The Footprint tab appears when the run finishes."
      : `This case is marked as being about you. The Footprint tab lists ${plural(n, "thing")} to look at.`;
});
// What the tiles of a hash, phone or name case show, from the same functions the cards use.
function tileExtra() {
  const c = state.collected;
  if (state.type === "hash") { const v = hashView(c.hash); if (!v) return {}; const cov = hashCoverage(c.hash); return { hash: { verdict: v.verdict, detection: v.detection || null, answered: cov.answered, asked: cov.answered + cov.failed.length } }; }
  if (state.type === "phone") return phoneTileExtra(c.phone);
  if (state.type === "name") { const cv = sourceCoverage(c.nameResult); return { name: cv ? { answered: cv.answered, asked: cv.total } : { answered: 0, asked: 0 } }; }
  return {};
}
bindVerdict($("#verdict"), { ledger: $("#ledger"), setTab: (t) => tabs.set(t), tabEl: (t) => $(`#tabs [data-tab="${t}"]`) });
// One identity at a time: the select in "What we know" and the buttons in the identity header
// set the same view. Focus stays on the control that was used.
function showIdentity(id, focusSel) {
  state.view = id || "";
  paintSummary(evidence());
  $(focusSel)?.focus({ preventScroll: true });
}
$("#facts").addEventListener("change", (e) => { if (e.target.matches("[data-cluster-pick]")) showIdentity(e.target.value, "#factsPick"); });
// ---- the person the case is about ----------------------------------------------------------------
// A name in the identity header picks that person: the pick is kept with the case
// (collected.pick, the member ids of the cluster) and the whole case is filed again around it:
// tiers, tiles, facts, brief, leads, timeline, exports and what the AI is told all read it through
// buildEvidence. Nothing is removed. Picking the automatic choice, or "Back to the automatic
// choice", clears the pick. The pick is the investigator's judgment and is labelled as theirs.
function setPick(viewId) {
  if (!person() || state.running) return;
  const id = evidence().identity, v = viewId ? id.views.find((x) => x.id === viewId && x.pickable) : null;
  if (viewId && !v) return;
  if (v && v.primary) return;                                    // already the person the case is about
  const before = new Map(buildEvidence(state.collected, state.target, state.type).items.filter((i) => i.key?.startsWith("acct:")).map((i) => [i.key, i.tier]));
  if (!v || v.auto) delete state.collected.pick; else state.collected.pick = { members: v.members.slice(0, 40), at: Date.now() };
  state.view = "";
  // A report written for another identity says so until it is run again.
  if (state.ai && !state.ai.stale) state.ai = { ...state.ai, stale: true };
  saveHistory();
  renderLedger({ keep: true, openTier: "different" }); renderAiPanel();
  const now = evidence(), main = now.identity.views.find((x) => x.primary);
  const moved = now.items.filter((i) => before.has(i.key) && before.get(i.key) !== i.tier).length;
  profileLive.textContent = now.identity.picked ? `The case is now filed around ${main.label}, your pick. ${plural(moved, "account")} changed group. Nothing was removed.` : `Back to the automatic choice${main ? `, ${main.label}` : ": nobody is chosen"}. ${plural(moved, "account")} changed group.`;
  ($("#identity [data-pick][aria-pressed=true]") || $("#identity [data-pick]") || $("#identity"))?.focus?.({ preventScroll: true });
}
$("#identity").addEventListener("click", (e) => {
  const b = e.target.closest("[data-pick]"), auto = e.target.closest("[data-pick-auto]");
  if (b) setPick(b.dataset.pick); else if (auto) setPick("");
});

// A case is about to be opened from a lead or a suggestion of the case on screen. Returns the
// trail of the new case (the seed, each lead that was followed and where it was found), and marks
// the lead as followed here, so it is not suggested again. null when there is no case to leave,
// or the new case is this one. Recorded in the browser only.
//   via: { label, source, step, title }   stays: the case on screen stays open (a Recon pivot)
export function trailFrom(target, type, via = {}, { stays = false } = {}) {
  if (!state.target || (state.target.toLowerCase() === String(target).toLowerCase() && state.type === type)) return null;
  const trail = extendTrail({ target: state.target, type: state.type, id: state.historyId || "", at: state.ran, trail: state.collected.trail }, { label: via?.label || `the ${(TYPE_LABEL[type] || "target").toLowerCase()} ${target}`, source: via?.source || "" });
  if (via?.step && state.historyId && !state.running) {
    setStepState(via.step, "followed", via.title || (["domain", "ip", "asn"].includes(type) ? `Open ${target} in Recon` : `Investigate ${target}`));
    if (stays) { paintAnalysis(); renderLedger({ keep: true }); }
  }
  return trail;
}

// ---- next steps: one hop per click, park, bring back ------------------------------------------------
function setStepState(id, st, title = "") {
  if (!state.target || !id) return;
  const steps = setStep(state.collected.nextSteps, id, st, title);
  if (Object.keys(steps).length) state.collected.nextSteps = steps; else delete state.collected.nextSteps;
  saveHistory();
}
function jumpToTier(tier) {
  tabs.set("findings");
  const sec = $$("#ledger .tier").find((x) => x.dataset.tier === tier), head = sec?.querySelector(".tier-head");
  if (!head) return;
  if (sec.classList.contains("collapsed")) head.click();
  sec.scrollIntoView({ block: "start" }); head.focus({ preventScroll: true });
}
$("#main").addEventListener("click", (e) => {
  const park = e.target.closest("[data-step-park]"), back = e.target.closest("[data-step-back]");
  if (park || back) {
    const id = park ? park.dataset.stepPark : back.dataset.stepBack, inList = !!e.target.closest("#nextSteps");
    setStepState(id, park ? "parked" : "", park?.dataset.stepTitle || "");
    if (inList) { paintAnalysis(); if (park) { const held = $("#nextBody .next-held"); if (held) held.open = true; } ($(`#nextBody [data-step-back="${CSS.escape(id)}"]`) || $(`#nextBody [data-step-park="${CSS.escape(id)}"]`) || $("#nextSteps"))?.focus({ preventScroll: true }); renderLedger({ keep: true }); }
    else { renderLedger({ keep: true }); $$("#ledger [data-step-back], #ledger [data-step-park]").find((x) => (x.dataset.stepBack || x.dataset.stepPark) === id)?.focus({ preventScroll: true }); }
    profileLive.textContent = park ? "Parked. It stays listed and is not suggested while it is parked." : "Brought back.";
    return;
  }
  const jump = e.target.closest("[data-next-jump]"), focus = e.target.closest("[data-next-focus]"), copy = e.target.closest("[data-next-copy]"), rerun = e.target.closest("[data-next-rerun]"), arch = e.target.closest("[data-archive]");
  const commit = e.target.closest("[data-commit-emails]"), posts = e.target.closest("[data-post-activity]"), diff = e.target.closest("[data-archive-diff]"), reading = e.target.closest("[data-open-reading]");
  const hop = e.target.closest("[data-link-hop]"), bsky = e.target.closest("[data-bluesky-history]");
  const aHubs = e.target.closest("[data-adult-hubs]"), aSearch = e.target.closest("[data-adult-search]"), aCopy = e.target.closest("[data-adult-copy]"), aArch = e.target.closest("[data-adult-archive]");
  if (aHubs) return void askAdultLeads(aHubs, "hubs");
  if (aSearch) return void askAdultLeads(aSearch, "search");
  if (aArch) return void askAdultArchive(aArch);
  if (aCopy) { const b = aCopy; navigator.clipboard?.writeText(b.dataset.adultCopy).then(() => { b.textContent = "Copied"; profileLive.textContent = "The search was copied. Paste it into a search engine."; setTimeout(() => { if (b.isConnected) b.textContent = b.dataset.label; }, 1600); }).catch(() => { profileLive.textContent = "The search could not be copied."; }); return; }
  const pcr = e.target.closest("[data-pc-retry]");
  if (pcr) return void askPlatformAgain(pcr);
  if (hop) askHop(hop);
  else if (bsky) askBluesky(bsky);
  else if (commit) askCommits(commit);
  else if (posts) askPosts(posts);
  else if (diff) askDiff(diff);
  else if (reading) openReading(reading.dataset.openReading);
  else if (jump) jumpToTier(jump.dataset.nextJump);
  else if (focus && focus.dataset.nextFocus === "footprint") openFootprint();
  else if (focus) { $("#identity").scrollIntoView({ block: "center" }); ($("#identity [data-pick]") || $("#identity"))?.focus({ preventScroll: true }); }
  else if (copy) { const b = copy, text = b.dataset.nextCopy; navigator.clipboard?.writeText(text).then(() => { b.textContent = "Copied"; profileLive.textContent = "The search was copied. Paste it into a search engine."; setTimeout(() => { if (b.isConnected) b.textContent = "Copy search"; }, 1600); }, () => toast("Could not copy. The search text is shown beside the button.")); }
  else if (rerun) { if (!state.running && state.target) $("#runBtn").click(); }
  else if (arch) askArchive(arch);
});

// ---- archived copies of one read profile, on a click ------------------------------------------------
// One request to CrawlR, which asks the Internet Archive's index about that one address (POST
// /api/recon/profile-archive). Nothing is fetched from the archive or from the profile's own host,
// and nothing here runs without the click. The answer is kept with the case. A lookup that failed
// is kept as unknown, with "Try again" on the row.
async function askArchive(b) {
  const key = b.dataset.archive, target = state.target;
  if (!person() || state.running || archBusy.has(key)) return;
  const it = evidence().items.find((i) => i.key === key);
  // Only a row this case offers the lookup for: a read profile, never an adult or dating site.
  if (!it?.archive || (it.archive.view && !it.archive.view.retry) || !archivable(it.archive.url) || adultHost(it.archive.url)) return;
  const url = it.archive.url, inList = !!b.closest("#nextSteps");
  archBusy.add(key);
  b.setAttribute("aria-disabled", "true"); b.innerHTML = h`Asking…<span class="sr-only">: archived copies of ${it.what}</span>`;
  profileLive.textContent = `Asking the Internet Archive about the ${it.what} profile`;
  let answer;
  try { answer = readArchive({ ...(await post("/api/recon/profile-archive", { url })), asked_at: Date.now() }, url); }
  catch (err) { answer = readArchive({ state: err.status === 429 || err.code === "rate_limited" ? "rate_limited" : "failed", error: err.detail || err.message, error_code: err.code || "request_failed", asked_at: Date.now() }, url); }
  archBusy.delete(key);
  if (state.target !== target || !person()) return;
  answer ||= readArchive({ state: "failed", error: "The answer could not be read.", error_code: "bad_response", asked_at: Date.now() }, url);
  state.collected.archives = { ...readArchives(state.collected.archives || {}), [key]: answer };
  saveHistory();
  renderLedger({ keep: true });
  const row = $$("#ledger .ev[data-row]").find((r) => r.dataset.row === key);
  if (inList) ($("#nextSteps [data-archive]") || $("#nextSteps"))?.focus({ preventScroll: true });
  else (row?.querySelector("[data-archive]") || row?.querySelector(".ev-arch a") || row?.querySelector("input"))?.focus({ preventScroll: true });
  profileLive.textContent = `${it.what}: ${archiveView(answer).text}`;
  if (log.live) log.add(`${ARCHIVE_SOURCE} · ${it.what} · ${answer.state === "ok" ? `captured on ${plural(answer.count, "day")}` : answer.state === "none" ? "no copies" : answer.state === "refused" ? "not looked up" : "could not be asked"}`, answer.state === "ok" ? "done" : answer.state === "none" ? "none" : answer.state === "refused" ? "skip" : "err");
}

// ---- three more lookups on a click: commit emails, post activity, two archived copies compared ------
// Each follows the archive lookup: one request to CrawlR for one row, only on a click, only for
// a row the case offers it for (never an adult or dating site), the answer kept with the case
// through its reader, a failure kept as unknown with "Try again", the outcome said through the
// polite live region, and focus left on the answer (or in the list of next steps when the click
// was there). An answer that arrives after the case changed is dropped.
const rowEl = (key) => $$("#ledger .ev[data-row]").find((r) => r.dataset.row === key);
const sameCase = (target, ran) => state.target === target && state.ran === ran && person();
const failWord = (err) => (err.status === 429 || err.code === "rate_limited" ? "rate_limited" : "failed");
const failOf = (err) => ({ state: failWord(err), error: err.detail || err.message, error_code: err.status === 429 ? "rate_limited" : err.code || "request_failed", error_detail: err.status === 429 ? "" : err.raw || "", ...(err.retryAfter > 0 ? { retry_after: err.retryAfter } : {}), asked_at: Date.now() });
const UNREADABLE = { state: "failed", error: "The answer could not be read.", error_code: "bad_response" };
// The answers of one kind, in the order they arrived, with this one last.
const putLast = (map, key, value) => { const { [key]: _was, ...rest } = map; return { ...rest, [key]: value }; };
// The page's content check reads commit author names, archived text and scraped profile pages too
// (profileTexts in evidence.js). Each such answer goes to guardMem as it came, the moment it
// arrives and before anything else is decided, under the handle it was asked for: the case keeps
// only a checked copy (and only the last comparison of a row), the check reads all of it.
function lookStart(b, id, word, name) {
  lookBusy.add(id);
  // aria-disabled, not disabled: the button keeps focus while it loads.
  b.setAttribute("aria-disabled", "true"); b.innerHTML = h`${word}<span class="sr-only">: ${name}</span>`;
}
// After the redraw: focus goes to the answer on the row, or stays in the list of next steps.
function lookDone(key, inList, sel) {
  renderLedger({ keep: true });
  if (inList) ($("#nextBody .next-act button") || $("#nextSteps"))?.focus({ preventScroll: true });
  else { const box = rowEl(key)?.querySelector(sel); (box?.querySelector("button:not([aria-disabled=true]), a[href]") || box || rowEl(key)?.querySelector("input"))?.focus({ preventScroll: true }); }
}
// The second hop from a link page: one request to CrawlR, which reads up to eight of the accounts
// that page lists (readers the app already has, never an adult or dating site) and says which
// name the page back. Only on this click, once per page, and nothing is followed further. The
// answer is kept with the case as what was found out, with no name or bio.
async function askHop(b) {
  const key = b.dataset.linkHop, id = `hop:${key}`, target = state.target, ran = state.ran;
  if (!person() || state.type !== "username" || state.running || lookBusy.has(id)) return;
  const r = readLinkPages(state.collected.linkPages), page = r?.pages?.find((p) => `${p.source}:${p.handle}` === key), accounts = linkHopAccounts(page);
  if (!accounts.length || (r.hops?.[key] && !r.hops[key].retry)) return;
  lookStart(b, id, "Checking…", `the accounts the ${page.site} page lists`);
  profileLive.textContent = `Reading ${plural(accounts.length, "account")} the ${page.site} page lists`;
  let answer;
  try { answer = { ...(await post("/api/recon/link-hop", { username: target.replace(/^@/, ""), page: page.url, accounts })), asked_at: Date.now() }; }
  catch (err) { answer = failOf(err); }
  lookBusy.delete(id);
  if (!sameCase(target, ran)) return;
  const now = readLinkPages(state.collected.linkPages) || r;
  state.collected.linkPages = readLinkPages({ ...now, hops: { ...(now.hops || {}), [key]: answer } }) || now;
  saveHistory();
  renderLedger({ keep: true }); renderSourceCards();
  const box = $$("#sourceCards [data-hop]").find((x) => x.dataset.hop === key);
  (box?.querySelector("button:not([aria-disabled=true]), a[href]") || box)?.focus({ preventScroll: true });
  const v = linkHopView(state.collected.linkPages.hops?.[key]);
  profileLive.textContent = `${page.site} page: ${v ? v.text : "the answer could not be read"}`;
  if (log.live) log.add(`${LINK_PAGES_SOURCE} · ${page.site} page, listed accounts · ${v ? v.text : "could not be read"}`, v && !v.retry ? (v.tied ? "done" : "none") : "err");
}
async function askCommits(b) {
  const key = b.dataset.commitEmails, id = `commit:${key}`, target = state.target, ran = state.ran;
  if (!person() || state.running || lookBusy.has(id)) return;
  const it = evidence().items.find((i) => i.key === key);
  // Only a row this case offers the lookup for, and only one with no answer yet (or an unknown one).
  if (!it?.canCommitEmails || (it.commitEmails && !it.commitEmails.retry) || adultHost(it.url)) return;
  const body = { site: it.canCommitEmails.site, username: it.canCommitEmails.username }, inList = !!b.closest("#nextSteps");
  lookStart(b, id, "Asking…", `commit emails of ${it.what}`);
  profileLive.textContent = `Reading the commits of the ${it.what} account`;
  let answer, got = null;
  try { got = await post("/api/recon/commit-emails", body); answer = readCommitEmail({ ...got, asked_at: Date.now() }); }
  catch (err) { answer = readCommitEmail({ ...body, ...failOf(err) }); }
  if (got) guardMem.keep([target, body.username], "commitEmails", key, got);
  lookBusy.delete(id);
  if (!sameCase(target, ran)) return;
  answer ||= readCommitEmail({ ...body, ...UNREADABLE, asked_at: Date.now() });
  if (!answer) { renderLedger({ keep: true }); return; }
  state.collected.commitEmails = putLast(readCommitEmails(state.collected.commitEmails || {}) || {}, key, answer);
  saveHistory();
  lookDone(key, inList, '[data-look="commit"]');
  const v = commitEmailsView(answer);
  profileLive.textContent = `${it.what} commit emails: ${v?.text || ""}${inList ? ` The answer is on the ${it.what} row in the findings.` : ""}`;
  if (log.live) log.add(`${COMMIT_EMAILS_SOURCE} · ${it.what} · ${v?.state === "found" ? `${plural(v.rows.length, "address", "addresses")}${v.partial ? ", and maybe more" : ""}` : v?.state === "none" ? "no address on the commits read" : v?.state === "not_found" ? "no such account" : "could not be read"}`, v?.state === "found" ? "done" : v?.state === "none" || v?.state === "not_found" ? "none" : "err");
}
// ---- linked accounts in the adult group -----------------------------------------------------------
// Three lookups, each on its own click, each only while the adult mode is on and the case was
// not stopped by the minor guard. The server runs the guard again before any request and over
// what it reads; a refusal is applied the way a refusal of the adult pass is (adultRefused), so
// the group is cleared and the case records why.
const adultLeadsOn = () => state.type === "username" && session.on("adult") && adultAllowed(state.collected, state.target, state.type);
// The link pages this case found, read again for links to creator accounts alone.
const adultLeadPages = () => linkHubPages(withoutAdult(state.collected));
function keepAdultLead(patch) {
  const now = readAdultLeads(state.collected.adultLeads) || {};
  const next = readAdultLeads({ ...now, ...patch, archives: { ...(now.archives || {}), ...(patch.archives || {}) } });
  if (next) state.collected.adultLeads = next; else delete state.collected.adultLeads;
  saveHistory();
}
async function askAdultLeads(b, kind) {
  const id = `adult:${kind}`, target = state.target, ran = state.ran, handle = handleOf(target), key = kind === "search" ? getKey("brave") : "";
  if (!adultLeadsOn() || state.running || lookBusy.has(id) || (kind === "search" && !key)) return;
  lookStart(b, id, "Asking…", kind === "hubs" ? "link hubs" : "web search");
  profileLive.textContent = kind === "hubs" ? "Reading the link hubs for linked accounts" : "Searching for linked accounts with your Brave Search key";
  let answer;
  try { answer = kind === "hubs" ? await post("/api/recon/adult-hubs", { username: handle, pages: adultLeadPages() }) : await post("/api/recon/adult-promo-search", { username: handle }, { "X-Brave-Key": key }); }
  catch (err) {
    lookBusy.delete(id);
    if (!sameCase(target, ran)) return;
    if (adultRefused(err)) { renderLedger({ keep: true }); return; }
    answer = { state: "failed", error: String(err?.detail || err?.message || "The lookup failed.").slice(0, 200), error_code: err?.status === 401 ? "auth" : String(err?.code || "request_failed").slice(0, 40) };
  }
  lookBusy.delete(id);
  if (!sameCase(target, ran)) return;
  keepAdultLead({ [kind]: { ...answer, asked_at: Date.now() } });
  renderLedger({ keep: true });
  const v = adultLeadsView(state.collected, target, { hasKey: !!getKey("brave") });
  profileLive.textContent = v[kind].text;
  ($("[data-adult-tools] button:not([aria-disabled=true])") || $("[data-adult-tools]"))?.focus({ preventScroll: true });
  if (log.live) log.add(`${ADULT_LEADS_SOURCE} · ${kind === "hubs" ? "link hubs" : "web search"} · ${answer.state === "failed" ? "could not be asked" : "done"}`, answer.state === "failed" ? "err" : "done");
}
async function askAdultArchive(b) {
  const key = b.dataset.adultArchive, id = `adultarch:${key}`, target = state.target, ran = state.ran;
  const it = evidence().items.find((i) => i.key === key), lead = it?.adult?.lead;
  if (!adultLeadsOn() || state.running || lookBusy.has(id) || !lead?.archive) return;
  const body = { username: handleOf(target), site: lead.site, slug: lead.slug };
  lookStart(b, id, "Asking…", `archived copy of ${it.what}`);
  profileLive.textContent = "Asking the Internet Archive for copies of the page";
  let answer;
  try { answer = await post("/api/recon/adult-archive", body); }
  catch (err) {
    lookBusy.delete(id);
    if (!sameCase(target, ran)) return;
    if (adultRefused(err)) { renderLedger({ keep: true }); return; }
    answer = { state: "failed", error: String(err?.detail || err?.message || "The lookup failed.").slice(0, 200), error_code: String(err?.code || "request_failed").slice(0, 40) };
  }
  lookBusy.delete(id);
  if (!sameCase(target, ran)) return;
  keepAdultLead({ archives: { [`${lead.site}/${lead.slug}`]: { ...answer, site: lead.site, slug: lead.slug, asked_at: Date.now() } } });
  renderLedger({ keep: true });
  rowEl(key)?.querySelector("button, a[href]")?.focus({ preventScroll: true });
  profileLive.textContent = answer.state === "ok" ? "The Internet Archive answered. The dates and any archived text are on the row." : answer.state === "none" ? "The Internet Archive has no copy of the page." : "The Internet Archive could not be asked.";
}
// The handles a Bluesky account has gone by: one request to CrawlR, which asks Bluesky's resolver
// and the public PLC directory. Only on this click, for one row, and the handle's own server is
// never contacted.
// One site asked again: the platform check for that platform alone, for a row the site blocked.
async function askPlatformAgain(b) {
  const key = b.dataset.pcRetry, id = `pc:${key}`, target = state.target, ran = state.ran;
  if (state.type !== "username" || state.running || lookBusy.has(id)) return;
  const it = evidence().items.find((i) => i.key === key);
  if (!it?.pcRetry) return;
  lookStart(b, id, "Asking…", `${it.what} again`);
  profileLive.textContent = `Asking ${it.what} again`;
  let answer = null, fail = "";
  try { answer = scrubResponse("platformCheck", await post("/api/recon/platform-check", { username: handleOf(target), only: [it.pcRetry] }), state.adultMode); }
  catch (err) { fail = err?.status === 429 ? "CrawlR's own limit was reached. Try again in a minute." : "The site could not be asked."; }
  lookBusy.delete(id);
  if (!sameCase(target, ran)) return;
  const before = state.collected.platformCheck, next = answer ? mergePlatformRetry(before, answer) : before;
  const row = next?.results?.find((r) => String(r?.platform || "").toLowerCase() === it.pcRetry.toLowerCase());
  if (next && next !== before) { state.collected.platformCheck = next; saveHistory(); }
  renderLedger({ keep: true });
  rowEl(key)?.querySelector("button, a[href]")?.focus({ preventScroll: true });
  const said = fail || (!row || next === before ? "The site could not be asked." : row.now_state || row.state === "blocked" || row.state === "unknown" ? `${it.what} turned the check away again.` : row.state === "found" ? `${it.what} answered: the profile was read.` : row.state === "not_found" ? (it.unavailable ? `${it.what} still says the page is not available.` : `${it.what} answered: no such account.`) : `${it.what} answered.`);
  profileLive.textContent = said; toast(said, 4000);
  if (log.live) log.add(`Platform check · ${it.what} asked again · ${said}`, fail ? "err" : "done");
}
async function askBluesky(b) {
  const key = b.dataset.blueskyHistory, id = `bluesky:${key}`, target = state.target, ran = state.ran;
  if (!person() || state.running || lookBusy.has(id)) return;
  const it = evidence().items.find((i) => i.key === key);
  if (!it?.canBlueskyHistory || (it.blueskyHistory && !it.blueskyHistory.retry)) return;
  const body = { handle: it.canBlueskyHistory.handle };
  lookStart(b, id, "Asking…", `Bluesky handle history of ${it.what}`);
  profileLive.textContent = `Reading the Bluesky handle history of ${body.handle}`;
  let answer;
  try { answer = readBlueskyHistory({ ...(await post("/api/recon/bluesky-history", body)), asked_at: Date.now() }); }
  catch (err) { answer = readBlueskyHistory({ ...body, ...failOf(err) }); }
  lookBusy.delete(id);
  if (!sameCase(target, ran)) return;
  answer ||= readBlueskyHistory({ ...body, ...UNREADABLE, asked_at: Date.now() });
  if (!answer) { renderLedger({ keep: true }); return; }
  state.collected.blueskyHistory = putLast(readBlueskyHistories(state.collected.blueskyHistory || {}) || {}, key, answer);
  saveHistory();
  lookDone(key, false, '[data-look="bluesky"]');
  const v = blueskyHistoryView(answer);
  profileLive.textContent = `Bluesky handle history: ${v?.text || ""}`;
  if (log.live) log.add(`${BLUESKY_HISTORY_SOURCE} · ${v?.state === "ok" ? plural(v.rows.length, "handle") : v?.state === "not_found" ? "not a Bluesky handle" : v?.state === "no_log" ? "no public log" : "could not be read"}`, v?.state === "ok" ? "done" : v?.retry ? "err" : "none");
}
async function askPosts(b) {
  const key = b.dataset.postActivity, id = `post:${key}`, target = state.target, ran = state.ran;
  if (!person() || state.running || lookBusy.has(id)) return;
  const it = evidence().items.find((i) => i.key === key);
  if (!it?.canPostActivity || (it.postActivity && !it.postActivity.retry) || adultHost(it.url)) return;
  // The handle goes exactly as the row has it: Hacker News names are case sensitive.
  const can = it.canPostActivity, body = { site: can.site, username: can.username, ...(can.instance ? { instance: can.instance } : {}) }, inList = !!b.closest("#nextSteps");
  lookStart(b, id, "Asking…", `post activity of ${it.what}`);
  profileLive.textContent = `Reading when the ${it.what} account posts`;
  let answer;
  try { answer = readPostActivity({ ...(await post("/api/recon/post-activity", body)), asked_at: Date.now() }); }
  catch (err) { answer = readPostActivity({ ...body, ...failOf(err) }); }
  lookBusy.delete(id);
  if (!sameCase(target, ran)) return;
  answer ||= readPostActivity({ ...body, ...UNREADABLE, asked_at: Date.now() });
  if (!answer) { renderLedger({ keep: true }); return; }
  state.collected.postActivity = putLast(readPostActivities(state.collected.postActivity || {}) || {}, key, answer);
  saveHistory();
  lookDone(key, inList, '[data-look="post"]');
  const v = postActivityView(answer), cmp = offsetComparison(evidence());
  profileLive.textContent = `${it.what} post activity: ${v?.text || ""}${v?.state === "ok" ? " The hours are on the Timeline tab." : ""}${cmp.verdict !== "not_enough_data" ? ` ${cmp.text} A hint, not a fact.` : ""}`;
  if (log.live) log.add(`${POST_ACTIVITY_SOURCE} · ${it.what} · ${v?.state === "ok" ? `${fmtNum(v.events)} ${v.unit}${v.estimate ? `, offset estimate ${v.estimate.label}` : ""}` : v?.state === "none" ? "no public posts" : v?.state === "not_found" ? "no such account" : "could not be asked"}`, v?.state === "ok" ? "done" : v?.state === "none" || v?.state === "not_found" ? "none" : "err");
}
// Two captures of one archived profile. The pair is the one the step names, else the one the
// row's two selects show. The server requires a handle with every comparison (row.archiveDiffUser:
// the case's handle, or the row's own in an email case), and files the text under it for its
// minor guard; the page's own check reads the same text.
async function askDiff(b) {
  const key = b.dataset.archiveDiff, id = `diff:${key}`, target = state.target, ran = state.ran;
  if (!person() || state.running || lookBusy.has(id)) return;
  const it = evidence().items.find((i) => i.key === key);
  if (!it?.archiveDiffPairs?.length || !it.archiveDiffUser || !it.archive || !archivable(it.archive.url) || adultHost(it.archive.url)) return;
  const caps = diffCaptures(it.archiveDiffPairs), form = b.closest("[data-diff]"), chosen = diffChoice(it);
  let from = b.dataset.from || form?.querySelector('[data-diff-pick="from"]')?.value || chosen.from, to = b.dataset.to || form?.querySelector('[data-diff-pick="to"]')?.value || chosen.to;
  // Only two different captures the archive listed for this row.
  if (!caps.includes(from) || !caps.includes(to) || from === to) { profileLive.textContent = DIFF_SAME; return; }
  if (from > to) [from, to] = [to, from];
  diffPick.set(key, { from, to });
  const url = it.archive.url, user = it.archiveDiffUser, inList = !!b.closest("#nextSteps");
  lookStart(b, id, "Comparing…", `two archived copies of the ${it.what} profile`);
  profileLive.textContent = `Comparing two archived copies of the ${it.what} profile. This can take a few seconds.`;
  let answer, got = null;
  try { got = await post("/api/recon/archive-diff", { url, from, to, username: user }); answer = readArchiveDiff({ ...got, asked_at: Date.now() }, url); }
  catch (err) { answer = readArchiveDiff(failOf(err), url); }
  // Every pair, and an answer that cannot be shown too: the server scanned its text either way.
  if (got) guardMem.keep([target, user], "archiveDiffs", `${key}|${from}|${to}`, { ...got, url });
  lookBusy.delete(id);
  if (!sameCase(target, ran)) return;
  answer ||= readArchiveDiff({ ...UNREADABLE, asked_at: Date.now() }, url);
  if (!answer) { renderLedger({ keep: true }); return; }
  state.collected.archiveDiffs = putLast(readArchiveDiffs(state.collected.archiveDiffs || {}) || {}, key, answer);
  saveHistory();
  lookDone(key, inList, "[data-diff-result]");
  if (!inList) rowEl(key)?.querySelector("[data-diff-result]")?.focus({ preventScroll: true });
  const v = archiveDiffView(answer);
  profileLive.textContent = `${it.what}: ${v?.text || ""}${inList ? ` The answer is on the ${it.what} row in the findings.` : ""}`;
  if (log.live) log.add(`${ARCHIVE_SOURCE} · ${it.what} · ${answer.state === "ok" ? "two copies compared" : answer.state === "same" ? "two copies compared, no difference" : answer.state === "none" ? "a copy was missing" : answer.state === "refused" ? "not compared" : "could not be asked"}`, answer.state === "ok" ? "done" : answer.state === "same" || answer.state === "none" ? "none" : answer.state === "refused" ? "skip" : "err");
}
// Choosing a capture changes nothing but the line under the selects: whether the pair can be
// compared, and a warning when the two are far apart. The choice is kept for the next redraw.
$("#ledger").addEventListener("change", (e) => {
  const sel = e.target.closest("[data-diff-pick]"), box = sel?.closest("[data-diff]");
  if (!box) return;
  const key = box.dataset.diff, it = evidence().items.find((i) => i.key === key);
  if (!it?.archiveDiffPairs) return;
  const from = box.querySelector('[data-diff-pick="from"]').value, to = box.querySelector('[data-diff-pick="to"]').value;
  diffPick.set(key, { from, to });
  const hint = diffHint(diffCaptures(it.archiveDiffPairs), from, to);
  box.querySelector("[data-diff-warn]").textContent = hint.text;
  const btn = box.querySelector("[data-archive-diff]");
  if (!lookBusy.has(`diff:${key}`)) { if (hint.ok) btn.removeAttribute("aria-disabled"); else btn.setAttribute("aria-disabled", "true"); }
});
// From a row's one-line result to the reading on the Timeline tab.
function openReading(key) {
  if ($("#tabTimeline").hidden) return;
  tabs.set("timeline");
  const el = document.getElementById(readingId(key));
  el?.scrollIntoView({ block: "start" }); el?.focus({ preventScroll: true });
}

// ---- link check -----------------------------------------------------------------------
// Templated profile URLs are checked by the server (see linkcheck.js). For a run started in this
// session that begins when the group is on screen. A case from History or from a case file is
// never checked without a click: opening a file must not make anything fetch the links in it.
// Results are stored in the case, so history, exports and case files keep them.
const linkHandle = () => state.target.replace(/^@/, "");
const policy = () => checkPolicy({ on: srcOn("linkcheck"), running: state.running, type: state.type, handleOk: handleUsable(linkHandle()), live: state.live, imported: state.imported });
let linkRow = null;
// The case header and the run log summary, from the one tally.
function summary() {
  const { items } = evidence();
  // A name case counts candidates. They are not findings, and are never called that.
  const t = tally(), isName = state.type === "name";
  const found = isName ? plural(items.filter((i) => i.tier === "people").length, "candidate") : plural(items.filter(isFinding).length, "finding");
  // Text with a space was not searched as typed, and its spellings were checked instead.
  const spelled = state.nameInvalid && state.type === "username" ? items.filter((i) => i.tier === "handles") : [];
  if (spelled.length) { const n = spelled.filter((i) => i.check).length, ex = spelled.filter((i) => i.check === "exists").length, bad = spelled.filter((i) => i.check === "failed" || i.check === "unknown").length; const said = `not searched as typed · ${plural(n, "spelling")} checked · ${ex} ${ex === 1 ? "exists" : "exist"}${bad ? ` · ${bad} could not be checked` : ""}`; return { items, t, log: `${state.cancelled ? "Cancelled · " : ""}${said[0].toUpperCase()}${said.slice(1)}`, head: `${TYPE_LABEL[state.type]} · ${said}` }; }
  if (state.nameInvalid) return { items, t, log: `Not searched: that is not a usable ${state.type === "phone" ? "phone number" : state.type === "username" ? "username" : "name"}`, head: `${TYPE_LABEL[state.type]} · not searched` };
  return { items, t, log: `${state.cancelled ? "Cancelled · partial results · " : ""}${tallyText(t)} · ${found}`, head: `${TYPE_LABEL[state.type]} · ${found} · ${tallyText(t)}${state.cancelled ? " · cancelled, partial" : ""}` };
}
function linkCheckDone(text, status, detail = "") {
  if (linkRow && log.live) log.set(linkRow, text, status, detail);
  if (state.live && !state.running) { const s = summary(); log.resummarize(s.log, s.t.failed); renderHead(s.head); }
  renderSourceCards();
  if (state.target) saveHistory();
}
const linkCounts = () => { const r = linkCheckSource({ linkChecks: state.collected.linkChecks })?.results || []; return `${fmtNum(r.filter((x) => x.state === "verified").length)} of ${plural(r.length, "page")} exist`; };
const checker = makeLinkChecker({
  ledger: $("#ledger"),
  allowed: () => policy().allowed,
  auto: () => policy().auto,
  username: linkHandle,
  // Account rows only, and never an address on an adult or dating host. The verifier's `adult`
  // field is never sent: no adult row goes to the link check.
  rows: (tier) => pendingChecks(buildEvidence(state.collected, state.target, state.type).items, tier).filter((r) => !adultHost(r.url)),
  // A case file's links were chosen by whoever made the file, so say so before fetching them.
  request: (tier, n, go) => {
    if (!policy().confirm) { go(); return; }
    openModal({ title: "Check the links in this case file?", body: h`<p class="modal-p">${checkConfirmText(n)}</p>`,
      actions: [{ label: "Cancel", onClick: closeModal }, { label: "Check these links", primary: true, onClick: () => { closeModal(); go(); } }] });
  },
  onStart: () => { if (log.live) { if (linkRow?.isConnected) log.set(linkRow, "Link check", "run"); else linkRow = log.add("Link check"); } },
  onBatch: (sent, results) => {
    state.collected.linkChecks = mergeChecks(state.collected.linkChecks, sent, results);
    const { items } = evidence();
    for (const r of sent) { const it = items.find((i) => i.key === r.id); if (it) patchRow($("#ledger"), it); }
    if (state.target) saveHistory();
  },
  onFail: (err) => {
    // Unknown, never "not found": no row changes, and the failure is shown like any failed source.
    state.collected.linkCheck = { error: err.detail || err.message, error_code: err.code || "request_failed", error_detail: err.raw || "" };
    renderLedger();
    linkCheckDone(`Link check: ${err.detail || err.message}`, "err", err.raw);
  },
  // "Try again" in the status bar: the failure is cleared and the same groups are asked again.
  onRetry: () => { delete state.collected.linkCheck; renderLedger(); },
  onIdle: ({ stopped }) => {
    if (state.collected.linkCheck) { delete state.collected.linkCheck; renderLedger(); }
    linkCheckDone(`Link check · ${linkCounts()}${stopped ? " · stopped" : ""}`, "done");
  },
});

function renderSourceCards() {
  // Drawn from the adult-free view: no card lists an adult row or a link to an adult site. The
  // adult site check has its own card, built from the ledger's adult group.
  const all = state.collected, c = withoutAdult(all);
  const cards = [];
  // Every source that ran gets a card: with results, "answered, nothing found", or failed.
  const push = (id, d, extra) => { if (d !== undefined && d !== null && !d.skipped && sourceCards[id]) { const html = sourceCards[id](d, extra); if (html) cards.push(html); } };
  push("hash", c.hash); push("phone", c.phone);
  push("hibp", c.hibp); push("emailAccounts", c.emailAccounts); push("holehe", c.holehe); push("github", c.github, c.githubDeep); push("githubDeep", c.githubDeep, c.github); push("githubActivity", c.githubActivity); push("gravatar", c.gravatar);
  push("profiles", c.profiles); push("linkPages", c.linkPages, { busy: lookBusy });
  push("sherlock", c.sherlock, c.linkChecks); push("maigret", c.maigret, c.linkChecks); push("platformCheck", c.platformCheck, c.linkChecks);
  // Its rows are the ledger's adult group, so the card and the group cannot disagree.
  // One card for the one source: the check with the adult pass of Sherlock and of Maigret as its parts.
  if (hasAdult()) { const d = tallyView(all, state.target, state.type).adultCheck; if (d) cards.push(sourceCards.adultCheck(d, adultItems(buildEvidence(all, state.target, state.type).items), { parts: ADULT_PASS_KEYS.some((k) => k in all) })); }
  push("linkCheck", linkCheckSource(all));
  push("enricher", c.enricher); push("avatarHash", c.avatarHash); push("profileScrape", c.profileScrape); push("hunter", c.hunter); push("harvester", c.harvester);
  push("nameResult", c.nameResult);
  if (c.reverseImage) cards.push(sourceCards.reverseImage(c.reverseImage));
  // A source that has not answered yet holds its place with a placeholder card.
  const waiting = state.running ? skeletonCards([...pending.values()]) : "";
  $("#bySource").hidden = !cards.length && !waiting; $("#bySourceEmpty").hidden = !!cards.length || !!waiting;
  setTabCount($("#tabSources"), "By source", tally().ran);
  $("#sourceCards").innerHTML = cards.join("") + waiting;
}

function renderHead(meta) {
  $("#mainHead").hidden = false;
  $("#caseTarget").textContent = state.target;
  $("#caseMeta").textContent = meta || TYPE_LABEL[state.type] || "";
}

// ---- AI panel ---------------------------------------------------------------------
// Never an adult or dating site: Deep Dive reads the pages it is given (see deepDiveUrls).
const profileUrls = () => deepDiveUrls(state.collected);
const hasData = () => Object.entries(state.collected).some(([k, v]) => !["adultMode", "adultBlock", "nameQualifiers", "nameProfiles", "notAnswered", "phoneRegion", "similar", "similarSweep", "handleChecks", ...CASEWORK_KEYS].includes(k) && v && (typeof v === "object" ? sourceOutcome(v).state !== "error" : true));

// What the report will cover, said for the kind of target on screen.
const AI_PITCH = {
  username: "Get a written report: who this most likely is, what links the accounts, and what to check next.",
  email: "Get a written report: who this most likely is, what links the accounts, and what to check next.",
  hash: "Get a written report: what this file is, how sure the sources are, and what to do with it.",
  phone: "Get a written report: what kind of number this is, what its flags mean and what to check next. It never guesses who uses the number.",
  name: "Get a search plan: how to narrow people-search results for this name and what to check first.",
  nameFound: "Get a written comparison of the people found with this name and what would tell them apart.",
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
function renderAiPanel() { keepPanelFocus($("#aiPanel"), drawAiPanel); }
function drawAiPanel() {
  const box = $("#aiPanel");
  const note = (t) => `<p class="empty flat">${esc(t)}</p>`;
  if (!state.ai) {
    if (state.aiBusy) { box.innerHTML = `<p class="empty flat" role="status">Asking ${esc(providerName())}…</p>`; return; }
    if (state.running) { box.innerHTML = note("Available when the sources finish. AI never runs on its own."); return; }
    if (!state.target || !hasData()) { box.innerHTML = note(state.target ? "Nothing to analyze yet." : "Run a target first. AI analysis is optional and only runs when you ask."); return; }
    // With candidates on screen the offer is a comparison of them; without, the older search plan.
    box.innerHTML = aiStartHtml("inv", state.type === "name" && nameCase(state.collected, state.target).people.length ? AI_PITCH.nameFound : AI_PITCH[state.type] || AI_PITCH.username);
    return;
  }
  const canDeep = session.on("active") && profileUrls().length && aiAvailable();
  const deepBtn = state.deepDive
    ? `<button class="btn btn-sm" type="button" data-open-report="deep">Deep Dive report</button>`
    : canDeep ? `<button class="btn btn-sm" type="button" id="deepDiveBtn">Deep Dive…</button>`
    : session.on("active") ? "" : `<span class="hint-inline">Deep Dive needs Active techniques on</span>`;
  box.innerHTML = summaryBlock(state.ai, { reportId: "summary", attr: "data-open-report", deepDive: deepBtn }).replace(">Full report<", ">Read report<");
  renderReport();
}

// The full investigation report lives in the main column, right under the case header.
function renderReport() {
  const sec = $("#reportSection");
  if (!state.ai?.summary) { sec.hidden = true; return; }
  sec.hidden = false;
  const { items, facts } = buildEvidence(state.collected, state.target, state.type);
  $("#reportBody").innerHTML = reportHtml({ ai: state.ai, target: state.target, items, facts, collected: state.collected, imported: state.imported, type: state.type });
  $("#reportMeta").textContent = [state.ai.model, state.ai.ai_source === "house" ? "free tier" : state.ai.ai_source === "pasted" ? "from your own assistant" : "", state.ai.reused ? "from your last run, no credit used" : state.ai.cached ? "cached, no credit used" : "", state.ai.stale ? "written before you changed who this case is about" : ""].filter(Boolean).join(" · ");
}
$("#reportToggle").addEventListener("click", (e) => {
  const body = $("#reportBody"), open = body.hidden;
  body.hidden = !open; e.currentTarget.textContent = open ? "Collapse" : "Expand"; e.currentTarget.setAttribute("aria-expanded", open);
});
$("#reportCopy").addEventListener("click", (e) => { const b = e.currentTarget; navigator.clipboard?.writeText(state.ai?.summary || "").then(() => { b.textContent = "Copied"; setTimeout(() => (b.textContent = "Copy"), 1400); }); });
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-open-report]");
  if (b && b.dataset.openReport === "summary" && !$("#reportSection").hidden) { $("#reportBody").hidden = false; $("#reportSection").scrollIntoView({ behavior: "smooth", block: "start" }); $("#reportSection").focus({ preventScroll: true }); }
  else if (b) openReport(b.dataset.openReport);
  if (e.target.closest('[data-retry-source="emailAccounts"]')) retryEmailAccounts();
  if (e.target.closest("[data-social-search]")) runSocialSearch();
  if (e.target.closest("[data-web-search]")) runWebSearch();
  if (e.target.id === "deepDiveBtn") confirmDeepDive();
  if (e.target.id === "invAiRun") runAi();
  if (e.target.id === "invAiCopy") copyPrompt("/api/analyze/prompt", aiPayload());
  if (e.target.id === "invAiPasteGo") usePastedReply();
});
// A reply from the investigator's own assistant, formatted like any other report.
async function usePastedReply() {
  const ai = await parseReply($("#invAiPaste")?.value);
  if (!ai) return;
  state.ai = ai; saveHistory(); renderAiPanel();
  $("#reportSection").scrollIntoView({ behavior: "smooth", block: "start" });
}

function openReport(which) {
  const ai = which === "deep" ? state.deepDive : state.ai;
  if (!ai) return;
  openModal({
    title: which === "deep" ? "Deep Dive report" : "AI analysis",
    wide: true,
    // Sections about adult or dating sites are shown only for a case that has such rows, and never in a Deep Dive.
    body: `<div class="report">${markdown(reportForExport(ai.summary, which !== "deep" && adultFound(adultItems(buildEvidence(state.collected, state.target, state.type).items)).length > 0))}</div>`,
    actions: [{ label: "Copy markdown", onClick: () => navigator.clipboard?.writeText(ai.summary).then(() => toast("Copied")) }, { label: "Close", primary: true, onClick: closeModal }],
  });
}

// Everything the model is told about what ran and how it went.
function aiPayload(extra = {}, opts = {}) {
  // A source that was not asked (no site could hold the handle) is told as that, never left out
  // as if it had answered. The failed list is the tally's own, so the assessment the model reads
  // names the same sources as the one on screen.
  const rows = tally().rows;
  const source_status = Object.fromEntries(rows.filter((r) => r.state !== "skipped" || r.notAsked).map((r) => [r.name, statusForAi(r)]));
  // Built in evidence.js so it can be tested: adult and dating site rows travel only as their
  // own field, and only for a case that had the mode on. A Deep Dive's page reads go through it
  // too (opts.profileScrape), so another person's page is never sent as the target's.
  return { ...aiPayloadFor(state.collected, state.target, state.type, { source_status, active: session.on("active"), failed: rows.filter((r) => r.state === "failed").map((r) => r.name), profileScrape: opts.profileScrape || null }), ...extra };
}

// Runs only from the "Analyze with AI" button. One click, one credit, and the cost is on screen first.
async function runAi() {
  if (state.aiBusy || state.running || !aiAvailable() || !hasData()) return;
  state.aiBusy = true; renderAiPanel();
  const row = log.add(`AI analysis (${providerName()})`); log.open();
  try {
    const data = await postAi("/api/analyze/summarize", aiPayload());
    state.ai = normalizeAi(data);
    log.set(row, `AI analysis · ${data.model || providerName()}${data.cached ? " · cached, no credit used" : ""}`, "done");
    saveHistory();
  } catch (err) {
    log.set(row, `AI analysis: ${err.detail || err.message}`, "err", err.raw);
    toast(err.detail || err.message, 5000);
  }
  state.aiBusy = false;
  renderAiPanel();
}

function confirmDeepDive() {
  const urls = profileUrls();
  openModal({
    title: "Run a Deep Dive?",
    body: h`<p class="modal-p">CrawlR will open ${plural(urls.length, "profile page")} it found, read what's public, and ask ${providerName()} for a full dossier: likely identity, confidence matrix, OPSEC assessment and search leads.</p>
            <p class="modal-p warn">This fetches the target's pages. Some sites log visits.</p>
            <p class="modal-p muted">${aiCost("deepdive")}</p>`,
    actions: [{ label: "Cancel", onClick: closeModal }, { label: "Run Deep Dive", primary: true, onClick: () => { closeModal(); runDeepDive(urls); } }],
  });
}

async function runDeepDive(urls) {
  // Asked again at the moment it would fetch: the mode may have been switched off since the button was drawn.
  const may = deepDiveFor({ on: session.on("active") });
  if (!may.fetch) { toast(may.note, 5000); renderAiPanel(); return; }
  const target = state.target, ran = state.ran, type = state.type, same = () => state.target === target && state.ran === ran;
  const row = log.add(`Scraping ${plural(urls.length, "profile")}`);
  log.open();
  // A lookup in flight: the adult pass is not added to the case until its text is in (mayAddAdult).
  lookBusy.add("deep");
  try {
    // The handle goes with the request so the server puts the names and bios it reads on this
    // visitor's record for the minor guard, as it does for every other profile text.
    const scraped = await post("/api/recon/scrape-profiles", { urls, ...(type === "username" ? { username: handleOf(target) } : {}) });
    guardMem.keep([target], "profileScrape", "", scraped);
    // An answer that arrives after the case changed belongs to no case on screen.
    if (!same()) return;
    state.collected.profileScrape = scraped;
    log.set(row, `Scraped ${plural((scraped.results || []).filter((r) => !r.error).length, "profile")}`, "done");
    renderLedger(); renderSourceCards();
    const row2 = log.add(`Deep Dive (${providerName()})`);
    try {
      const data = await postAi("/api/analyze/deep-dive", aiPayload({ shodan: null, name_search: null, active_techniques: true, adult_sites: null }, { profileScrape: scraped }));
      state.deepDive = normalizeAi(data);
      log.set(row2, "Deep Dive complete", "done");
      saveHistory();
      renderAiPanel();
      openReport("deep");
    } catch (err) {
      log.set(row2, `Deep Dive: ${err.detail || err.message}`, "err", err.raw);
      toast(err.detail || err.message, 5000);
    }
  } catch (err) {
    log.set(row, `Profile scrape: ${err.detail || err.message}`, "err", err.raw);
    toast(err.detail || err.message, 5000);
  } finally { lookBusy.delete("deep"); if (same() && !state.running) renderLedger({ keep: true }); }
}

// "Try again" on the accounts and keys card, when it shows a saved answer in which a lookup did
// not answer. One request, on a click, for the address of the case on screen. The server asks its
// sources again only when the saved answer is incomplete and at least half a minute old;
// otherwise the same saved answer comes back, and the card says so again.
let retrying = false;
async function retryEmailAccounts() {
  if (retrying || state.running || state.type !== "email" || !state.target || !readEmailAccounts(state.collected.emailAccounts)?.saved) return;
  retrying = true;
  log.open?.();
  const before = state.collected.emailAccounts;
  const data = await runSource(`${EMAIL_ACCOUNTS_SOURCE} (asked again)`, "/api/recon/email-accounts", { email: state.target, fresh: true }, {}, "emailAccounts");
  // A request that failed outright keeps the saved answer: it is still the best this case has.
  if (!data || sourceOutcome(state.collected.emailAccounts).state === "error") state.collected.emailAccounts = before;
  else if (readEmailAccounts(data)?.saved) toast("Still the saved answer. It can be asked again half a minute after it was saved.", 5000);
  retrying = false;
  renderLedger(); renderSourceCards(); saveHistory();
}

// ---- the run --------------------------------------------------------------------
function resultText(key, data) {
  if (key === "sherlock" || key === "maigret") {
    // Adult and dating site rows are counted apart, and only reach here when the mode is on.
    const ad = (data.results || []).filter(isAdultRow).length;
    const ok = (data.results || []).filter((r) => !isAdultRow(r) && r.confidence !== "false_positive");
    const v = ok.filter((r) => r.verified).length;
    return ok.length || ad ? [v && `${plural(v, "profile")} read`, ok.length ? `${ok.length - v} unverified` : "", ad && `${ad} on adult and dating sites, listed in their own group`].filter(Boolean).join(", ") : "";
  }
  // The adult pass of a tool: every row is a site that reported the handle.
  if (ADULT_PASS_KEYS.includes(key)) { const n = (data.results || []).length; return n ? `${plural(n, "site")} reported, listed in their own group` : ""; }
  if (key === "githubDeep") return "";
  if (key === "profiles") return profileSourcesText(data);
  if (key === "linkPages") return linkPagesText(data);
  if (key === "emailAccounts") return emailAccountsText(data);
  if (key === "githubActivity") { const v = activityView(data); return v && v.state === "ok" ? `${plural(v.events, "public event")}${v.estimate ? `, offset estimate ${v.estimate.label}` : ""}` : ""; }
  // "Wikidata 1 · GitHub 8 · ORCID none · OpenAlex rate limited · Bluesky 1"
  if (key === "nameResult") return directoryText(data);
  if (key === "avatarHash") { const r = data?.results || [], n = r.filter((x) => x.hash && !x.error).length; return n === r.length ? `${plural(n, "image")} compared` : ""; }
  if (key === "adultCheck") return adultCheckText(data);
  if (key === "platformCheck" && (data?.results || []).some((r) => r.state)) { const r = data.results, n = (st) => r.filter((x) => x.state === st).length; 
    // Reddit and Discord are always asked, and are named with their state: neither can be read off a count.
    const WORD = { found: "read", taken: "handle taken", not_found: "not found", blocked: "blocked by site", unknown: "unclear" };
    const named = r.filter((x) => (x.platform === "Reddit" || x.platform === "Discord") && WORD[x.state]).map((x) => `${x.platform} ${WORD[x.state]}`).join(", ");
    return [n("found") && `${n("found")} read`, n("taken") && `${n("taken")} handle taken`, n("blocked") && `${n("blocked")} blocked by site`, n("unknown") && `${n("unknown")} unclear`].filter(Boolean).join(", ") + (named ? ` (${named})` : ""); }
  if (key === "harvester") return [data?.hosts?.length && plural(data.hosts.length, "host"), data?.emails?.length && plural(data.emails.length, "address", "addresses")].filter(Boolean).join(", ");
  const n = data?.total ?? data?.breaches?.length ?? data?.results?.filter?.((r) => r.found === true).length ?? (data?.found ? 1 : 0);
  return n ? `${fmtNum(n)} result${n === 1 ? "" : "s"}` : "";
}
// The server's own minor guard refused an adult request. It runs the same two stages as the page
// and wins when they disagree: the mode is suspended for this handle (it stays on for the
// session), the server's reason is recorded and shown, and nothing adult is kept.
const GUARDED = Symbol("minor guard");
function dropAdult() {
  state.adultMode = false;
  const clean = withoutAdult(state.collected);
  for (const k of Object.keys(state.collected)) delete state.collected[k];
  Object.assign(state.collected, clean);
}
// What the run does with a refusal is decided in evidence.js (adultRefusal): what the case
// records, and the words. Here it is applied to the page.
let adultRow = null;      // the run log's one "Adult sites" row, for the run in flight
// What the content check reads beyond the case on screen (makeGuardMemory in evidence.js): the
// last run's answers as they came, with the text only the check reads and the Sources switches,
// and every answer read on a click since, per handle. Memory only, never stored. It lets the
// adult pass be added to a finished case with a content check that reads everything the case
// holds at that moment, and a later run of the same handle read what a click found.
const guardMem = makeGuardMemory();
// The page's own check blocked the adult pass, so no adult request goes out and the server
// would never hear of it. This asks the server for its verdict (it contacts no site), so the
// block is counted there by rule ID. The answer changes nothing here: the page's block stands.
const reportBlock = (handle) => { post(GUARD_VERDICT.url, GUARD_VERDICT.body(handle)).catch(() => {}); };
function adultRefused(err) {
  const out = adultRefusal(err);
  if (!out) return false;
  const first = !isBlocked(state.collected);
  dropAdult();
  state.collected.adultBlock = out.block;
  if (first) { if (out.state === "refused") toast(out.notice, 7000); adultSay(out.notice); }
  if (out.minor === "content") state.minor = suspendContent(suspended, state.target, out.block);
  else if (out.minor === "server") { suspended.add(state.target, { server: true, detail: err.reason || "" }); state.minor = { kind: "server", via: "handle", origin: handleOf(state.target), reason: guardText(err.reason || ""), block: out.block }; }
  // A fresh run is needed (409): the server's record of this run lapsed, the cookie was lost
  // or the server restarted. Not a block on the handle: running the case again fixes it.
  if (out.state === "fresh" && adultRow && log.live) log.set(adultRow, out.log, "skip");
  renderSources(state.type);
  return true;
}
// opts.badInput(err): the server refused the input itself (400 or 422). That is a message for the
// person typing, not a source that failed, so nothing is stored for it.
// The light check of each spelling of a name, or of text with a space (variants.js): one request
// per handle to CrawlR's probe, two at a time, at most six. Only whether an account exists is kept.
// A check that fails is recorded as failed for that handle, and the others go on.
async function runSpellings(list) {
  const c = state.collected, queue = list.slice(0, 6);
  if (!queue.length) return;
  asked.add("handleChecks");
  const one = async () => {
    for (let x = queue.shift(); x && !state.cancelled; x = queue.shift()) {
      const v = x.value, row = log.add(`${SPELLING_SOURCE} · ${v}`);
      pending.set(row, SPELLING_SOURCE);
      let entry;
      try {
        entry = checkFromProbe(await post("/api/recon/handle-probe", { username: v }, {}, state.controller?.signal), v) || checkFailed(v, { message: "The answer could not be read." });
      } catch (err) {
        pending.delete(row);
        if (err.code === "cancelled") { log.set(row, `${SPELLING_SOURCE} · ${v} · cancelled`, "skip"); return; }
        entry = checkFailed(v, err);
      }
      pending.delete(row);
      c.handleChecks = { ...(c.handleChecks || {}), [v]: entry };
      log.set(row, checkLog(v, entry), entry.error ? "err" : entry.sources && Object.values(entry.sources).some((s) => s === "found" || s === "taken") ? "done" : "none");
      renderLedger();
    }
  };
  await Promise.all([one(), one()]);
  // Kept in the checked, bounded shape, so History and exports hold nothing else.
  if (c.handleChecks) { c.handleChecks = readSpellingChecks(c.handleChecks, list); if (!Object.keys(c.handleChecks).length) delete c.handleChecks; }
}
// What the run's sources returned that a holder wrote: { site, bio, links } per read profile.
function bioTexts(c) {
  const rows = (d, k) => (d && !d.error && !d.error_code && Array.isArray(d[k]) ? d[k].filter((r) => r && typeof r === "object") : []);
  return [
    ...rows(c.platformCheck, "results").filter((r) => r.state === "found").map((r) => ({ site: r.platform, bio: r.bio, links: r.links })),
    ...rows(c.profiles, "profiles").filter((r) => r.state === "found").map((r) => ({ site: r.site, bio: r.bio, links: [r.website, ...(Array.isArray(r.links) ? r.links : [])] })),
    ...rows(c.enricher, "profiles").map((r) => ({ site: r.platform, bio: r.bio, links: r.links })),
    ...(c.github?.found && !c.github.error ? [{ site: "GitHub", bio: c.github.bio, links: [c.github.blog, c.github.website] }] : []),
  ];
}
async function runSource(label, url, body, headers, key, opts = {}) {
  const row = log.add(label);
  pending.set(row, label); asked.add(key);
  renderLedger(); renderSourceCards();
  try {
    // With the mode off any adult row in an answer is dropped here, before it is stored. With it
    // on, those rows keep their text fields and nothing else.
    const answer = await post(url, body, headers, state.controller?.signal);
    pending.delete(row);
    const data = scrubResponse(key, answer, state.adultMode);
    if (data === null) { log.set(row, `${label} · not kept`, "skip"); return null; }
    state.collected[key] = data;
    const o = sourceOutcome(data);
    const found = resultText(key, data);
    // A source whose every part was blocked or errored did not answer: that is a failure, not "nothing found".
    const cv = sourceCoverage(data);
    if (o.state === "error") log.set(row, `${label}: ${o.text}`, "err", o.detail);
    else if (o.state === "skipped") log.set(row, `${label} · skipped`, "skip");
    else if (cv && cv.notAsked && cv.total === 0) log.set(row, `${label} · ${cv.notAsked}`, "skip");
    else if (cv && cv.total > 0 && cv.answered === 0) log.set(row, `${label} · ${cv.failedText}${key === "nameResult" && found ? ` (${found})` : ""}`, "err");
    else if (cv && cv.answered < cv.total) log.set(row, `${label} · ${[found, coverageText(cv)].filter(Boolean).join(" · ")}`, "done");
    else if (!sourceHasResults(key === "sherlock" || key === "maigret" ? withoutAdult({ [key]: data })[key] : data)) log.set(row, `${label} · nothing found${found ? ` (${found})` : ""}`, "none");
    else log.set(row, `${label} · ${found || "done"}`, "done");
    renderLedger(); renderSourceCards();
    return data;
  } catch (err) {
    pending.delete(row);
    if (err.code === "cancelled") { log.set(row, `${label} · cancelled`, "skip"); return null; }
    if (opts.badInput && (err.status === 400 || err.status === 422)) { log.set(row, `${label} · not run: that is not a usable ${opts.what || "name"}`, "skip"); opts.badInput(err); return null; }
    if (err.code === "minor_guard" && adultRefused(err)) { log.set(row, `${label} · not run: the server's minor guard refused it`, "skip"); renderLedger(); return GUARDED; }
    if (err.code === "mainstream_first" && adultRefused(err)) { log.set(row, `${label} · not run`, "skip"); renderLedger(); return null; }
    // Keep the failure with the results, so the screen and the AI both know this source is unknown.
    // CrawlR's own limit per visitor (a few of these lookups a minute or an hour) is said as that:
    // rate limited, try again later. It is still unknown, and never a negative result.
    const limited = err.status === 429;
    const text = limited ? `Rate limited: CrawlR allows only a few of these lookups in a short time. Try again ${err.retryAfter > 0 ? `in ${err.retryAfter < 90 ? "a minute" : `${Math.ceil(err.retryAfter / 60)} minutes`}` : "later"}.` : err.detail || err.message;
    state.collected[key] = { error: text, error_code: limited ? "rate_limited" : err.code || "request_failed", error_detail: limited ? "" : err.raw || "" };
    log.set(row, `${label}: ${text}`, "err", limited ? "" : err.raw);
    renderLedger(); renderSourceCards();
    return null;
  }
}

// The adult pass. Everything that returns profile text has answered, so the decision can be made
// (adultPassPlan in evidence.js): cancelled, nothing to read, a sign of a minor in a profile, or
// clean. Only a clean check has requests to send. `read` is what the content check reads: the
// run's answers as they came. `also` is the rest of it (guardMem.also): what a click read for this
// handle, and for addAdult() the case as it stands. Used by a run, and by addAdult() for a case
// that ran with the mode off.
async function runAdultPass({ planned, read, also, target, type, handle, switched }) {
  const c = state.collected;
  const pass = adultPassPlan({ planned, cancelled: state.cancelled, collected: read, also, target, type, switched });
  if (pass.state === "none") return;
  log.set(adultRow, pass.log, pass.state === "clean" ? "done" : "skip");
  adultSay(pass.notice || pass.log);
  if (pass.state === "cancelled") { state.adultBlocked = pass.notice; return; }
  if (pass.block) {
    c.adultBlock = pass.block;
    if (pass.state === "blocked") { state.minor = suspendContent(suspended, target, pass.block); reportBlock(handle); }
    renderSources(type); renderLedger();
    return;
  }
  c.adultMode = true; state.adultMode = true;
  await Promise.all(pass.requests.map((r) => runSource(r.label, r.url, r.body, {}, r.key)));
}
// May the adult pass be added to the case on screen? The rule is mayAddAdult in modes.js: only a
// live username case whose run finished without one (mode off when it started, not cancelled,
// nothing blocked or suspended), while the mode is on now, the run's answers are still in memory
// and no lookup, Deep Dive or AI request is in flight. Both stages of the minor guard run again
// in addAdult(); nothing here overrides either.
const canAddAdult = () => mayAddAdult({ on: session.on("adult"), held: guardMem.held(state.ran, state.target), running: state.running, busy: lookBusy.size > 0 || state.aiBusy, live: state.live, cancelled: state.cancelled,
  type: state.type, target: state.target, adultMode: state.adultMode, adultBlocked: state.adultBlocked, minor: state.minor, blocked: "adultBlock" in state.collected, suspended });
// Adult sites was switched on during or after a run: the check is added to that case on a click,
// without running the other sources again. Stage 1 (the handle) is asked again, then the same
// pass a run makes: the content check over what the run read, what every click since read, and
// the case as it stands now, then the requests. The server runs its own two stages as always,
// and says so if its record of the run has lapsed.
async function addAdult() {
  if (!canAddAdult()) return;
  const target = state.target, type = state.type, handle = target.replace(/^@/, "");
  const mode = startAdult({ on: session.on("adult"), type, target, suspended });
  if (!adultOn(type, target, mode.adult) || !sourcePlan(type, target, { adult: true }).includes("adult")) { state.minor = mode.minor; renderSources(type); renderLedger(); return; }
  const kept = guardMem.take(state.ran, target);   // one pass per run
  if (!kept) return;
  Object.assign(state, { cancelled: false, controller: new AbortController() });
  setRunning(true);
  adultRow = log.add(ADULT_LOG.waiting);
  await runAdultPass({ planned: true, read: kept.c, also: guardMem.also(target, state.collected), target, type, handle, switched: kept.switched });
  const c = state.collected;
  if (state.cancelled && ADULT_PASS_KEYS.some((k) => asked.has(k) && !(k in c)) && !("adultCheck" in c)) c.notAnswered = { keys: [...new Set([...(c.notAnswered?.keys || []), "adultCheck"])] };
  { const bare = stripGuard(c); for (const k of Object.keys(bare)) c[k] = bare[k]; }
  adultRow = null;
  setRunning(false);
  const sum = summary();
  log.finish(sum.log, sum.t.failed);
  renderHead(sum.head);
  renderLedger(); renderSourceCards(); renderAiPanel();
  saveHistory();
}
$("#notices").addEventListener("click", (e) => {
  if (!e.target.closest("[data-adult-add]")) return;
  // The button was drawn before a lookup started: say why nothing happens, and offer it again after.
  if (lookBusy.size > 0 || state.aiBusy) { toast("A lookup is still running. The check can be added when it has answered.", 5000); return; }
  addAdult();
});

function setRunning(on) {
  state.running = on;
  const b = $("#runBtn");
  b.textContent = on ? "Cancel run" : "Run investigation";
  // Cancel is a ghost button: the run is the thing in progress, not a second primary action.
  b.classList.toggle("btn-primary", !on); b.classList.toggle("btn-cancel", on);
  if (!on) pending.clear();
  $("#main").setAttribute("aria-busy", on);
  paintModes();
}
export function cancel() {
  if (!state.running) return;
  state.cancelled = true;
  state.controller?.abort();
}

// opts.pivot: the run was started by a button on a case (a lead, a similar handle, "Investigate
// this"), not typed. opts.from: "case" when that button was on the Investigate case on screen.
export async function run(targetRaw, typeOverride, opts = {}) {
  // One reading for every box (readTarget in core.js): an address pasted in angle brackets or
  // after "mailto:" runs as the address. A type picked by hand searches the text as typed.
  const read = typeOverride ? null : readTarget(targetRaw);
  const target = read ? read.text : String(targetRaw || "").trim();
  if (!target || state.running) return;
  const type = typeOverride || read.type;
  if (type === "multi") { toast("One target at a time for now."); return; }
  if (!["username", "email", "hash", "phone", "name"].includes(type)) { toast(`That looks like a ${(TYPE_LABEL[type] || "domain").toLowerCase()}. Pick Username under the target to search it as a handle, or run it in Recon.`, 5000); return; }

  // The last saved run of this target, for "what changed" and to reuse its AI report.
  const last = getHistory().find((e) => e.type === "INVESTIGATE" && e.v2 && e.target.toLowerCase() === target.toLowerCase());
  const runs = ownRuns(getHistory(), target), kept = carrySource(getHistory(), target);     // the run an earlier profile reading may come from
  let prev = null;
  if (last) { const ev = buildEvidence(last.results || {}, last.target, last.kind); prev = { keys: ev.items.filter(isFinding).map((i) => i.key), ts: last.timestamp, ai: last.ai || null, sig: aiSignature(scrubNames(last.results || {}, last.target), last.target, last.kind) }; }

  checker.reset(); linkRow = null; nameError(""); state.nameInvalid = ""; state.offers = []; pending.clear(); asked.clear(); guardMem.drop(); diffPick.clear();
  // The session mode as it applies to this target, decided once and kept for the whole run
  // (startAdult in modes.js): a username, and only if nothing suspends it. A pivot, a similar
  // handle or a re-run reads the same session state, with no click. A case opened by a pivot from
  // a case that is suspended for a minor inherits the suspension, and so on down the chain.
  const from = opts.pivot === true && opts.from === "case" && state.minor ? { minor: state.minor } : null;
  const mode = startAdult({ on: session.on("adult"), type, target, from, suspended });
  const av = mode.view;
  // Stage 1 of the minor guard (the handle) is in that answer. `adult` only says that an adult
  // pass is planned: it runs after the ordinary sources, and only if stage 2 (their profiles) is clean.
  const adult = adultOn(type, target, mode.adult);
  // The mode is on and this case is suspended: the case records why its adult group is absent.
  const block0 = type === "username" && av.state === "suspended" && mode.minor ? readBlock(mode.minor.block) : null;
  // The similar handles checked in the last run of this target are the investigator's work: they
  // are carried into the new run, and every line-up is evaluated again against what it finds.
  const carried = last && last.kind === type ? readSimilar(last.results?.similar, similarBase(target, type)) : {};
  // So is the answer to "which of them exist": the handles are the same ones.
  const carriedSweep = last && last.kind === type ? readSweep(last.results?.similarSweep, similarBase(target, type)) : null;
  // So are the pick, the parked and followed steps, the archive answers and the trail. The pick
  // is matched by members again once the profiles are in: if its cluster is gone, the automatic
  // choice stands and the pick is dropped at the end of the run.
  const work = last && last.kind === type ? readCasework(readDeep(Object.fromEntries(CASEWORK_KEYS.filter((k) => last.results && k in last.results).map((k) => [k, last.results[k]])))) : {};
  // A case opened from a lead or a suggestion of the case on screen records where it came from:
  // the seed, the lead that was followed and where that lead was found. Browser only.
  const hop = opts.pivot === true && opts.from === "case" ? trailFrom(target, type, opts.via) : null;
  if (hop) work.trail = hop;
  if (work.trail && !work.trail.length) delete work.trail;
  Object.assign(state, { target, type, collected: { ...(block0 ? { adultBlock: block0 } : {}), ...(Object.keys(carried).length ? { similar: carried } : {}), ...(carriedSweep ? { similarSweep: carriedSweep } : {}), ...work }, ai: null, deepDive: null, historyId: null, cancelled: false, controller: new AbortController(), prev, aiBusy: false, ran: Date.now(), view: "", live: true, imported: false, adultMode: false, adultBlocked: "", minor: mode.minor });
  store.del(checkKey());
  setRunning(true);
  $("#ledger").innerHTML = ""; $("#notices").innerHTML = ""; $("#emptyState").hidden = true; $("#bySource").hidden = true; $("#bySourceEmpty").hidden = false;
  $("#tabs").hidden = false; tabs.set("findings"); setTabCount($("#tabSources"), "By source", 0);
  renderHead(); loadNotes(); $("#reportSection").hidden = true;
  log.start();
  renderLedger(); renderAiPanel();

  // What runs for this kind of target is decided in one place (sourcePlan), then filtered by the switches.
  const plan = new Set(sourcePlan(type, target, { adult }));
  const on = (id) => plan.has(id) && srcOn(id);
  const c = state.collected;
  const isEmail = type === "email", isUser = type === "username";
  const domain = isEmail ? emailParts(target).domain : "";
  // An email's local part is not searched as a username: it is shown as a lead the investigator
  // can choose to follow. Username tools only ever run on a handle that was typed.
  const handle = target.replace(/^@/, "");
  const handleOk = isUser && handleUsable(handle);
  // Text no username source can search is not dropped quietly: the case says "Not searched", the
  // sentence goes under the box as well, and what it may have been meant as is offered as buttons.
  const refused = isUser ? notSearchable(target) : null;
  // Text with a space has spellings as one handle. They are rows of the case, checked below, so
  // the joined handle is not offered as a button of its own. The name search still is.
  const spelled = refused ? caseSpellings(type, target) : [];
  if (refused) { state.nameInvalid = refused.message; state.offers = spelled.length ? refused.offers.filter((o) => o.type !== "username") : refused.offers; nameError(refused.message); }

  if (type === "hash") {
    if (srcOn("hash")) await runSource("Hash lookup", "/api/hash/hash", { hash: target }, {}, "hash");
  } else if (type === "phone") {
    if (srcOn("phone")) {
      // One request. The open numbering data needs no key; a NumLookup key only adds to it, and a
      // rejected key is reported as that source failing while everything else stands.
      // A number with no country code is read as the country in the select, and the case keeps which.
      const k = getKey("numlookup"), region = phoneRegion(target);
      if (region) c.phoneRegion = region;
      await runSource(PHONE_SOURCE, "/api/phone/lookup", { phone: target, ...(region ? { region } : {}) }, k ? { "X-Numlookup-Key": k } : {}, "phone", { what: "phone number", badInput: (err) => {
        state.nameInvalid = err.status === 400 && err.detail ? err.detail : PHONE_NOT_USABLE;
        nameError(state.nameInvalid); delete c.phoneRegion;
      } });
      // Kept in the checked, bounded shape, so History and exports hold nothing else.
      if (c.phone && !c.phone.error && !c.phone.error_code) c.phone = readPhone(c.phone) || { error: "The answer could not be read.", error_code: "bad_response", error_detail: "" };
    }
  } else if (type === "name") {
    // One request to CrawlR, which asks the five directories. The qualifiers go with it only to
    // rank the answer. Nothing else is fetched: profiles and handles wait for a click.
    c.nameSearch = target;
    const q = qualifiers();
    if (QUALIFIERS.some((k) => q[k])) c.nameQualifiers = q;
    if (on("namesearch")) {
      await runSource(NAME_SOURCE, "/api/recon/name-search", { name: target, ...q }, {}, "nameResult", { badInput: (err) => {
        state.nameInvalid = err.status === 400 && err.detail ? err.detail : NAME_NOT_USABLE;
        nameError(state.nameInvalid); delete c.nameSearch; delete c.nameQualifiers;
      } });
      // Kept in the checked, bounded shape, so History and exports hold nothing else.
      if (c.nameResult && !c.nameResult.error && !c.nameResult.error_code) c.nameResult = readNameResult(c.nameResult) || { error: "The answer could not be read.", error_code: "bad_response", error_detail: "" };
      // The spellings of the name as handles, checked on their own (variants.js). The full
      // search of one stays a click.
      if (!state.nameInvalid && c.nameResult && !c.nameResult.error && !c.nameResult.error_code) await runSpellings(caseSpellings(type, target, c.nameResult.handles));
    } else log.add(`${NAME_SOURCE} · switched off, so only the outbound searches are listed`, "skip");
  } else {
    const jobs = [];
    if (spelled.length) await runSpellings(spelled);
    // The ordinary run never asks an adult or dating site: nsfw is false on these two requests,
    // whatever the mode. Those sites are a pass of their own, after everything below has answered.
    if (handleOk) for (const r of ordinaryRequests(handle, { sherlock: on("sherlock"), maigret: on("maigret") })) jobs.push(runSource(r.label, r.url, r.body, {}, r.key));
    // One row holds the adult pass's place while the ordinary sources run.
    const wantAdult = handleOk && plan.has("adult");
    adultRow = wantAdult ? log.add(ADULT_LOG.waiting) : null;
    if (block0) log.add(ADULT_LOG.blocked(block0), "skip");
    if (block0 && handleOk && mode.minor.kind === "guard") reportBlock(handle);
    if (handleOk && on("github")) jobs.push(runSource("GitHub", "/api/recon/github", { username: handle }, {}, "github"));
    // The handle's own record on sites with an open API. One request to CrawlR; never an adult site.
    if (handleOk && on("profiles")) jobs.push(runSource(PROFILE_SOURCE, "/api/recon/profiles", { username: handle }, {}, "profiles"));
    // The address itself: the GitHub account that commits with it, and keys published for it.
    if (isEmail && on("emailaccounts")) jobs.push(runSource(EMAIL_ACCOUNTS_SOURCE, "/api/recon/email-accounts", { email: target }, {}, "emailAccounts"));
    if (on("holehe")) jobs.push(runSource("Holehe", "/api/recon/holehe", { email: target }, {}, "holehe"));
    if (on("hibp")) jobs.push(runSource("Breaches", "/api/recon/hibp", { email: target }, {}, "hibp"));
    if (on("gravatar")) jobs.push(runSource("Gravatar", "/api/recon/gravatar", { email: target }, {}, "gravatar"));
    if (on("harvester")) jobs.push(runSource("Domain harvest", "/api/recon/harvester", { domain }, {}, "harvester"));
    else if (isEmail && srcOn("harvester") && isFreeMail(domain)) {
      // A mail provider's hosts say nothing about one of its users.
      c.harvester = { skipped: true, message: `${domain} is a mail provider, so its hosts say nothing about this person.` };
      log.add(`Domain harvest · skipped: ${domain} is a mail provider`, "skip");
    }
    if (on("hunter") && getKey("hunter")) jobs.push(runSource("Hunter.io", "/api/recon/hunter", { domain }, { "X-Hunter-Key": getKey("hunter") }, "hunter"));
    await Promise.all(jobs);
    if (!state.cancelled && handleOk) {
      // Follow-up sources read profile pages, so they are never given an adult or dating site.
      const main = withoutAdult(c);
      const sites = [...(main.sherlock?.results || []), ...(main.maigret?.results || [])].filter((r) => r.confidence !== "false_positive").map((r) => r.site).slice(0, 1000);
      const after = [];
      if (sites.length) after.push(runSource("Profile enrichment", "/api/recon/enrich", { username: handle, sherlock_sites: sites }, {}, "enricher"));
      if (on("platform")) after.push(runSource("Platform check", "/api/recon/platform-check", { username: handle, sherlock_sites: sites }, {}, "platformCheck").then((d) => {
        // A profile the last saved run read and this run was turned away from keeps that reading, marked.
        if (d && d !== GUARDED && kept && c.platformCheck === d) { c.platformCheck = markLastRead(carryEarlierReads(d, kept.results?.platformCheck, kept.timestamp), runs); if (c.platformCheck !== d) renderLedger(); }
        return d;
      }));
      // One follow-up call when GitHub has the user: organisations, repos, linked accounts, commit emails.
      if (c.github?.found && sourceOutcome(c.github).state === "ok") after.push(runSource("GitHub details", "/api/recon/github-deep", { username: handle }, {}, "githubDeep"));
      // And, like GitHub details, when its public events happen. Only for the searched handle's own account.
      if (c.github?.found && sourceOutcome(c.github).state === "ok") after.push(runSource(ACTIVITY_SOURCE, "/api/recon/github-activity", { username: handle }, {}, "githubActivity"));
      await Promise.all(after);
      // The link-in-bio pages those profiles name in a bio, under whatever handle the holder gave
      // them. Part of the run: a bio that says "linktr.ee/name" is pointing at that page. What a
      // page links to stays a lead for a click.
      // The case's own pages that would not answer go along, so the archive's copy can stand in.
      // Only Linktree: it is the one service that refuses this server as a rule.
      const named = state.cancelled || !on("profiles") ? [] : linkPageCandidates(bioTexts(withoutAdult(c)), handle);
      const pages = state.cancelled || !on("profiles") ? [] : [...named, ...linkPagesUnread(c.profiles, handle).filter((p) => /^(linktree|lnkbio|gunslol):/.test(p.key) && !named.some((x) => x.key === p.key))].slice(0, LINK_PAGES_MAX);
      if (pages.length) await runSource(LINK_PAGES_SOURCE, "/api/recon/link-pages", { username: handle, urls: pages.map((p) => p.url) }, {}, "linkPages");
    }
    // Compare profile pictures once every profile is in. A passive read of public CDN images;
    // it needs at least two to say anything. If it fails, clusters fall back to the other signals.
    const images = state.cancelled ? [] : avatarImages(c, target, type);
    // The adult pass (runAdultPass). Everything that returns profile text has answered by now.
    // One picture is still fetched: it cannot be compared, but its thumbnail is shown on the card.
    // The avatar comparison returns no text, so the adult pass does not wait for it.
    await Promise.all([images.length > 0 ? runSource("Avatar comparison", "/api/recon/avatar-hash", { images }, {}, "avatarHash") : null, handleOk ? runAdultPass({ planned: wantAdult, read: c, also: guardMem.also(target), target, type, handle, switched: { sherlock: on("sherlock"), maigret: on("maigret"), platformCheck: on("platform") } }) : null]);
    const img = [target, ...(withoutAdult(c).maigret?.results || []).map((r) => r.profile?.image)].find((u) => /^https?:\/\/\S+\.(jpe?g|png|gif|webp)(\?|$)/i.test(String(u || "")));
    if (img) { c.reverseImage = img; renderSourceCards(); }
  }

  // A source that was asked and never answered (the run was cancelled) is recorded with the case,
  // so its counts read "unknown" or "at least" now and when the case is opened again.
  // (The adult pass of Sherlock and of Maigret are parts of the one adult site check.)
  const silent = state.cancelled ? [...new Set([...asked].filter((k) => !(k in c)).map((k) => (ADULT_PASS_KEYS.includes(k) ? "adultCheck" : k)))].filter((k) => !(k in c)) : [];
  if (silent.length) c.notAnswered = { keys: silent };
  // Kept in memory for this run only, so the adult pass can be added on a click (addAdult).
  if (handleOk && !state.cancelled) guardMem.ran({ ran: state.ran, target, collected: c, switched: { sherlock: on("sherlock"), maigret: on("maigret"), platformCheck: on("platform") } }); else guardMem.drop();
  // Guard-only text has been read by now (or the mode is off): it is not kept with the case.
  { const bare = stripGuard(c); for (const k of Object.keys(bare)) c[k] = bare[k]; }
  // The record sources are kept in their checked, bounded shape (deep.js), so History, exports and
  // case files hold nothing else. This comes after the content check, which reads the rows as they came.
  for (const [k, read] of Object.entries(DEEP_READERS)) if (c[k] && typeof c[k] === "object") c[k] = read(c[k]) || { error: "The answer could not be read.", error_code: "bad_response", error_detail: "" };
  // A pick whose cluster is not there any more is dropped: the automatic choice stands.
  if (c.pick && !buildEvidence(c, target, type).identity.picked) delete c.pick;
  adultRow = null;
  setRunning(false);
  const { items, facts } = evidence();
  const sum = summary();
  log.finish(sum.log, sum.t.failed);
  renderHead(sum.head);
  // Same evidence as last time: show the report already paid for instead of asking again.
  if (!state.cancelled && prev?.ai && prev.sig === aiSignature(state.collected, state.target, state.type)) state.ai = { ...prev.ai, reused: true };
  renderLedger(); renderSourceCards(); renderAiPanel();
  if (Object.keys(c).length) saveHistory();
}

// ---- a name case: one GitHub profile, on a click -----------------------------------------
// GitHub's search gives a login and nothing else. "Show profile" asks GitHub's record for that
// one login, once, and keeps four text fields in the case (never the picture). The row then
// shows the name and bio and is re-matched against the searched name. A failure or a rate limit
// is kept as unknown, with "Try again" on the row. Nothing here runs without the click.
// Loading and its outcome are said through a polite live region, the row is marked busy, and
// only that row is redrawn: other rows that are loading keep their state, the groups stay as
// they are, and focus stays where the investigator is.
const profileBusy = new Set();
const profileLive = document.createElement("div");
profileLive.className = "sr-only"; profileLive.setAttribute("role", "status"); profileLive.setAttribute("aria-live", "polite");
$("#ledger").after(profileLive);
// The outcome of the adult pass's profile check is said through the same polite live region.
function adultSay(text) { profileLive.textContent = text; }
$("#ledger").addEventListener("click", async (e) => {
  const b = e.target.closest("[data-name-profile]");
  if (!b) return;
  const login = b.dataset.nameProfile, target = state.target;
  if (state.type !== "name" || state.running || profileBusy.has(login)) return;
  // Only a login this case's GitHub rows carry, and only one that has not been read.
  if (!nameCase(state.collected, state.target).people.some((r) => r.source === "GitHub" && r.handle === login && (r.profile === "none" || r.profile === "unknown"))) return;
  profileBusy.add(login);
  // aria-disabled, not disabled: the button keeps focus while it loads.
  b.setAttribute("aria-disabled", "true"); b.innerHTML = h`Loading…<span class="sr-only">: ${login}</span>`;
  b.closest(".ev")?.setAttribute("aria-busy", "true");
  profileLive.textContent = profileStatus(login, "loading");
  let p;
  try { p = readProfile(await post("/api/recon/github", { username: login })); }
  catch (err) { p = { error: err.detail || err.message, error_code: err.status === 429 || err.code === "rate_limited" ? "rate_limited" : "request_failed" }; }
  profileBusy.delete(login);
  if (state.target !== target || state.type !== "name" || state.running) return;
  p ||= { error: "The answer could not be read.", error_code: "bad_response" };
  state.collected.nameProfiles = { ...readProfiles(state.collected.nameProfiles), [login]: p };
  saveHistory();
  const ev = evidence(), key = `cand:github:${login.toLowerCase()}`;
  const it = ev.items.find((x) => x.key === key);
  const row = $$("#ledger .ev[data-row]").find((r) => r.dataset.row === key);
  if (it && row && patchRow($("#ledger"), it, document, { actions: true })) row.setAttribute("aria-busy", "false");
  else renderLedger();
  paintSummary(ev);
  profileLive.textContent = profileStatus(login, "done", p);
});

// ---- similar handles: one handle, on a click ------------------------------------------------
// "Check" asks CrawlR about one handle close to this one (POST /api/recon/handle-probe: GitHub, the
// platform check and Bluesky, never Sherlock or Maigret). One click here is one
// handle; which handles have an account at all is the sweep (simSweep, below). The answer is kept with the case, so opening the case again asks nothing. Whether a
// profile that was read lines up with this case is decided by the identity rules (similar.js),
// and adding one to the case is the investigator's click, per profile, and can be undone.
// Loading and the outcome are said through the polite live region, only that row is redrawn while
// a handle is checked, and focus stays where the investigator is.
const simRow = (variant) => evidence().items.find((i) => i.tier === "similar" && i.sim.variant === variant);
const simOk = () => (state.type === "username" || state.type === "email") && !state.running && !!similarBase(state.target, state.type);
async function simCheck(b) {
  const variant = b.dataset.simCheck, target = state.target;
  const it = simOk() ? simRow(variant) : null;
  // Only a handle this case offers, and only one that has not been checked.
  if (!it || it.sim.state === "checked" || simBusy.has(variant)) return;
  simBusy.add(variant);
  // aria-disabled, not disabled: the button keeps focus while it loads.
  b.setAttribute("aria-disabled", "true"); b.innerHTML = h`Checking…<span class="sr-only">: ${variant}</span>`;
  b.closest(".ev")?.setAttribute("aria-busy", "true");
  profileLive.textContent = probeStatus(variant, "loading");
  const entry = { variant, checked_at: Date.now(), added: [] };
  try {
    const probe = readProbe(await post("/api/recon/handle-probe", { username: variant }), variant);
    if (probe) entry.probe = probe; else entry.error = { error: "The answer could not be read.", error_code: "bad_response" };
  } catch (err) { entry.error = { error: err.detail || err.message, error_code: err.status === 429 || err.code === "rate_limited" ? "rate_limited" : "request_failed" }; }
  simBusy.delete(variant);
  if (state.target !== target || !simOk()) return;
  state.collected.similar = { ...readSimilar(state.collected.similar, similarBase(state.target, state.type)), [variant]: entry };
  saveHistory();
  const ev = evidence(), now = ev.items.find((i) => i.key === it.key);
  const row = $$("#ledger .ev[data-row]").find((r) => r.dataset.row === it.key);
  if (now && row && patchRow($("#ledger"), now, document, { actions: true })) row.setAttribute("aria-busy", "false");
  else renderLedger({ keep: true });
  paintSummary(ev);
  profileLive.textContent = now ? `Checked the handle ${variant}. ${now.sim.summary}` : probeStatus(variant, "done");
}
// Adds one read profile to the case, or takes it out again. The rules are asked again here: a
// profile that does not line up cannot be added, whatever the page shows.
function simToggle(b, on) {
  const id = on ? b.dataset.simAdd : b.dataset.simRemove, variant = b.dataset.variant;
  if (!simOk()) return;
  const all = readSimilar(state.collected.similar, similarBase(state.target, state.type)), e = all[variant];
  const p = simRow(variant)?.sim.profiles.find((x) => x.id === id);
  if (!e?.probe || !p || (on && !p.lineup.canAdd)) return;
  const added = new Set(e.added); if (on) added.add(id); else added.delete(id);
  state.collected.similar = { ...all, [variant]: { ...e, added: [...added] } };
  saveHistory();
  // Where the button was on screen, so the page does not jump under the reader when rows are added above it.
  const top = b.getBoundingClientRect().top;
  renderLedger({ keep: true });
  if (state.live) { const s = summary(); log.resummarize(s.log, s.t.failed); renderHead(s.head); }
  const sec = $$("#ledger .tier").find((t) => t.dataset.tier === "similar");
  if (sec?.classList.contains("collapsed")) sec.querySelector(".tier-head").click();
  const next = $$(`[data-sim-${on ? "remove" : "add"}]`, sec || $("#ledger")).find((x) => (on ? x.dataset.simRemove : x.dataset.simAdd) === id) || sec?.querySelector(".tier-head");
  if (next) { next.focus({ preventScroll: true }); window.scrollBy(0, next.getBoundingClientRect().top - top); }
  profileLive.textContent = `${p.site} ${variant}: ${probeStatus(variant, on ? "added" : "removed")}`;
}
// "Check which exist": one click asks the server which of the offered handles have an account,
// on ten sites that say "no such account" reliably (POST /api/recon/handle-sweep). Existence
// only: nothing is read from a profile, and a hit is "an account exists", never "the same
// person". The server paces the requests and holds each visitor to an allowance; what it could
// not ask stays behind the toggle, unchecked. The answer is kept with the case.
async function simSweep(b) {
  if (!simOk() || sweepBusy || b.getAttribute("aria-disabled") === "true") return;
  const target = state.target, base = similarBase(state.target, state.type);
  const now = evidence(), asked = sweepList(now.items);
  // A common handle with no second anchor is not swept (sweepGate in similar.js): the button is not drawn, and a stray click asks nothing.
  if (!asked.length || now.similarGate?.locked) return;
  sweepBusy = true; sweepError = { target: "", text: "" };
  b.setAttribute("aria-disabled", "true"); b.textContent = "Checking…";
  profileLive.textContent = `Asking ten sites which of ${asked.length} similar handles have an account.`;
  let sweep = null, failed = "";
  try {
    sweep = sweepFromAnswer(await post("/api/recon/handle-sweep", { username: base, variants: asked }), asked, base);
    if (!sweep) failed = "the answer could not be read.";
  } catch (err) { failed = err.detail || err.message || "the request failed."; }
  sweepBusy = false;
  if (state.target !== target) return;
  if (sweep) { state.collected.similarSweep = sweep; saveHistory(); } else sweepError = { target, text: failed };
  renderLedger({ keep: true });
  const sec = $$("#ledger .tier").find((t) => t.dataset.tier === "similar");
  sec?.querySelector("[data-sim-sweep]")?.focus({ preventScroll: true });
  profileLive.textContent = sweep ? sweepStatus(evidence().items, sweep, evidence().similarGate) : `The check did not run: ${failed}`;
}
$("#ledger").addEventListener("click", (e) => {
  const all = e.target.closest("[data-sim-sweep]");
  if (all) return void simSweep(all);
  const check = e.target.closest("[data-sim-check]"), add = e.target.closest("[data-sim-add]"), rm = e.target.closest("[data-sim-remove]");
  if (check) simCheck(check);
  else if (add || rm) simToggle(add || rm, !!add);
});

// ---- history ------------------------------------------------------------------------
const HISTORY_KEY = "crawlr_history", HISTORY_MAX = 50;
export const getHistory = () => store.get(HISTORY_KEY, []);
// What is stored is always the cleaned form of the case (storedCase in evidence.js): guard-only
// text is gone and the record sources are in their checked shape, whoever calls this and when.
// A step parked or a note typed while a run is in flight saves the same form as the end of it.
function saveHistory() {
  const list = getHistory();
  const entry = { id: state.historyId || `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`, target: state.target, type: "INVESTIGATE", kind: state.type, timestamp: Date.now(), results: storedCase(state.collected), aiSummary: state.ai?.summary || null, ai: state.ai || null, deepDive: state.deepDive || null, notes: $("#notes").value, purpose: $("#purpose").value.trim(), v2: true };
  state.historyId = entry.id;
  const idx = list.findIndex((e) => e.id === entry.id);
  if (idx >= 0) { entry.timestamp = list[idx].timestamp; if (list[idx].imported) entry.imported = list[idx].imported; list[idx] = entry; } else list.unshift(entry);
  while (list.length > HISTORY_MAX) list.pop();
  // At most 30 checked thumbnails are stored with a case. When storage is full they are dropped
  // first, from older runs and then this one, before any run is dropped (see writeHistory).
  if (entry.results?.avatarHash) entry.results = { ...entry.results, avatarHash: boundAvatarHash(entry.results.avatarHash) };
  writeHistory(list, entry.id, (l) => store.set(HISTORY_KEY, l));
}
// Takes a saved case's id, or the entry itself (a case file that could not be stored).
export function loadHistory(idOrEntry) {
  const e = typeof idOrEntry === "string" ? getHistory().find((x) => x.id === idOrEntry) : idOrEntry;
  if (!e) return false;
  // The run held in memory belonged to the case that was on screen: it never vouches for this one.
  checker.reset(); linkRow = null; diffPick.clear(); guardMem.drop();
  // Opening a case runs nothing and changes no session mode. The case shows adult and dating site
  // rows only if it recorded that the mode was on for that run; otherwise any such row is dropped
  // here. That record never switches the mode on.
  const kind = e.kind || detect(e.target);
  // A case the minor guard stopped keeps why (collected.adultBlock, checked and bounded by
  // scrubCollected). It is shown as that run's record, and a case opened from this one by a pivot
  // inherits it. It does not suspend the handle for the session: running the case again checks again.
  const kept = readCasework(readDeep(scrubNames(scrubCollected(e.results || {}, e.target, kind), e.target)));
  const stored = kind === "username" && isBlocked(kept) ? readBlock(kept.adultBlock) : null;
  const storedMinor = stored ? { kind: "stored", via: ["age", "school", "birth", "soft"].includes(stored.kind) || stored.via === "content" ? "content" : "handle", origin: handleOf(e.target), reason: blockText(stored), block: stored } : null;
  Object.assign(state, { live: false, imported: !!e.imported, target: e.target, type: kind, adultMode: false, adultBlocked: "", minor: startAdult({ on: session.on("adult"), type: kind, target: e.target, suspended }).minor || storedMinor, nameInvalid: "", offers: [], collected: kept, ai: e.ai || (e.aiSummary ? normalizeAi({ summary: e.aiSummary }) : null), deepDive: e.deepDive ? normalizeAi(e.deepDive) : null, historyId: e.id, running: false, prev: null, aiBusy: false, ran: e.timestamp, view: "" });
  $("#targetInput").value = e.target;
  // Opening a saved name case puts its qualifiers back and fetches nothing.
  nameError(""); setQualifiers(state.collected.nameQualifiers);
  // A saved case of text with a space says again why it was not searched as typed.
  { const rf = kind === "username" ? notSearchable(e.target) : null; if (rf) { state.nameInvalid = rf.message; state.offers = caseSpellings(kind, e.target).length ? rf.offers.filter((o) => o.type !== "username") : rf.offers; nameError(rf.message); } }
  // A saved phone case puts its country back, so a re-run reads the number the same way.
  if (readRegion(state.collected.phoneRegion)) regionSelect.value = readRegion(state.collected.phoneRegion);
  renderSources(state.type);
  $("#runlog").hidden = true; $("#tabs").hidden = false; tabs.set("findings");
  renderHead(`${TYPE_LABEL[state.type]} · ${e.imported ? "opened from a case file · collected" : "from history ·"} ${new Date(e.timestamp).toLocaleString()}`);
  $("#notes").value = e.notes || ""; $("#purpose").value = e.purpose || ""; updateNotesMeta();
  renderLedger(); renderSourceCards(); renderAiPanel();
  return true;
}
export function clearCase() {
  cancel(); guardMem.drop(); checker.reset(); linkRow = null; nameError(""); setQualifiers(null); diffPick.clear();
  Object.assign(state, { nameInvalid: "", offers: [], live: false, imported: false, adultMode: false, adultBlocked: "", minor: null, target: "", type: "", collected: {}, ai: null, deepDive: null, historyId: null, prev: null, aiBusy: false, view: "" });
  $("#targetInput").value = ""; $("#mainHead").hidden = true; $("#runlog").hidden = true; $("#ledger").innerHTML = ""; $("#notices").innerHTML = ""; $("#bySource").hidden = true;
  $("#emptyState").hidden = false; $("#facts").innerHTML = `<p class="empty flat">Nothing yet.</p>`; $("#notes").value = ""; $("#purpose").value = ""; updateNotesMeta();
  renderSources(""); renderAiPanel(); $("#targetDetected").innerHTML = ""; $("#reportSection").hidden = true;
  $("#brief").hidden = true; $("#tabs").hidden = true; tabs.set("findings"); $("#bySourceEmpty").hidden = false;
  $("#caseBar").hidden = true; $("#verdict").innerHTML = ""; $("#identity").hidden = true; $("#identity").innerHTML = "";
  renderTimeline(); renderFootprint();
}

// ---- notes --------------------------------------------------------------------------
let notesTimer;
function updateNotesMeta() {
  $("#notesCount").textContent = `${fmtNum($("#notes").value.length)} chars`;
  casePrint($("#casePrint"), { purpose: $("#purpose").value, notes: $("#notes").value, ran: state.target ? state.ran : 0 });
}
function loadNotes() { $("#notes").value = ""; $("#purpose").value = ""; updateNotesMeta(); }
const noteSave = () => {
  updateNotesMeta(); $("#notesStatus").textContent = "Saving…";
  clearTimeout(notesTimer);
  notesTimer = setTimeout(() => { if (state.target) saveHistory(); $("#notesStatus").textContent = "Saved"; }, 600);
};
$("#notes").addEventListener("input", noteSave);
$("#purpose").addEventListener("input", noteSave);

// ---- export ------------------------------------------------------------------------------
export function exportCase() {
  if (!state.target) return;
  const purpose = $("#purpose").value.trim();
  // Built in evidence.js so the export rules (the adult section included) can be tested.
  const md = caseMarkdown({ collected: state.collected, target: state.target, type: state.type, ran: state.ran, tallyLine: tallyText(tally()), failed: failedSources(), purpose, ai: state.ai, deep: state.deepDive, notes: $("#notes").value, timeline: timeline().events });
  const name = `crawlr-${slug(state.target)}`;
  const done = (fn) => () => { fn(); closeModal(); };
  openModal({
    title: "Export case",
    body: `<p class="modal-p">Everything is built in your browser. Nothing is uploaded.</p>
      <ul class="export-list"><li><b>Print or PDF</b> opens the print dialog with a clean, light layout. Choose "Save as PDF" there.</li><li><b>HTML</b> is one self-contained page you can send or archive.</li><li><b>Markdown</b> has the ledger, facts, AI reports and notes.</li><li><b>Case file</b> is the raw data from every source as JSON, with your notes. Open it in CrawlR on another machine from History.</li></ul>`,
    actions: [
      { label: "Case file", onClick: done(() => download(`${name}.json`, JSON.stringify(buildCaseFile({ mode: "investigate", target: state.target, type: state.type, ran: state.ran, collected: state.collected, ai: state.ai, deep: state.deepDive, notes: $("#notes").value, purpose }), null, 2), "application/json")) },
      { label: "Markdown", onClick: done(() => download(`${name}.md`, md, "text/markdown")) },
      { label: "HTML", onClick: async () => { const html = await standaloneHtml(`CrawlR case: ${state.target}`, $("#main"), $("#aside")); download(`${name}.html`, html, "text/html"); closeModal(); } },
      { label: "Print or PDF", primary: true, onClick: () => { closeModal(); setTimeout(() => window.print(), 50); } },
    ],
  });
}
