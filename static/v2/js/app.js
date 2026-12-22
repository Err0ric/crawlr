// Entry point: navigation, landing, settings, history drawer, AI pill, theme, terms.
import { HOW_LEGEND, $, $$, h, raw, esc, store, toast, plural, looksLikeHeaders, refreshQuota, quota, aiLabel, KEYS, getKey, setKey, getProvider, setProvider, detect, readTarget, readAs, choices, choiceHtml, numberHint, reconType, TYPE_LABEL, INVESTIGATE_TYPES, RECON_TYPES, roving } from "./core.js";
import { openModal, closeModal, openDrawer, closeDrawer, openSheet, closeSheet } from "./ui.js";
import { run, cancel, renderSources, refreshModes, loadHistory, getHistory, clearCase, exportCase, trailFrom, modeRows, state } from "./investigate.js";
import * as recon from "./recon.js";
import * as tools from "./tools.js";
import "./imagemeta.js";
import { parseCaseFile, MAX_CASE_BYTES } from "./casefile.js";
import { groupHistory, lastRunDiff, diffText } from "./present.js";
import { buildEvidence, isFinding } from "./evidence.js";
import { buildFindings } from "./reconfindings.js";
import { scrubCollected } from "./adult.js";
import { scrubNames } from "./names.js";
import { paintBar } from "./modeui.js";
import { session } from "./modes.js";
import { loadRules } from "./minorscan.js";

// ---- theme ---------------------------------------------------------------------
// The stylesheet follows the system setting on its own. This only applies an explicit choice.
const THEME_KEY = "crawlr_theme";
function applyTheme() {
  const t = store.str(THEME_KEY, "");
  if (t === "light" || t === "dark") document.documentElement.dataset.theme = t; else delete document.documentElement.dataset.theme;
}
applyTheme();

// Password managers (Chrome, Safari/iCloud Keychain, 1Password, Bitwarden, LastPass) treat any
// text box mentioning "username" or "email" as a login field and pop up saved logins.
// iCloud Passwords ignores the opt-out attributes and reads the placeholder, label, id and name,
// so none of those may contain "user", "email", "login" or "account" on a CrawlR input.
// None of CrawlR's inputs are logins, so opt every one of them out, including ones added later.
const QUIET = { autocomplete: "off", "data-1p-ignore": "", "data-lpignore": "true", "data-bwignore": "", "data-form-type": "other" };
function quietAutofill(root) {
  for (const el of root.querySelectorAll?.("input:not([type=checkbox]):not([type=radio]):not([type=file]), textarea") || []) {
    if (el.dataset.quiet) continue;
    el.dataset.quiet = "1";
    for (const [k, v] of Object.entries(QUIET)) el.setAttribute(k, v);
    // A password-type box always triggers "save password"; mask API keys with CSS instead.
    if (el.type === "password") { el.type = "text"; el.classList.add("masked"); }
    // Browsers skip autofill on search boxes, which is what these are.
    if (el.tagName === "INPUT" && el.type === "text") el.type = "search";
  }
}
quietAutofill(document);
new MutationObserver((ms) => ms.forEach((m) => m.addedNodes.forEach((n) => n.nodeType === 1 && quietAutofill(n.parentNode || n)))).observe(document.body, { childList: true, subtree: true });


// ---- views ---------------------------------------------------------------------
const BENCHES = ["investigate", "recon"];
const TOOLS = ["headers", "dorks", "decoders", "imagemeta"];
const VIEWS = [...BENCHES, ...TOOLS];
const TITLES = { landing: "CrawlR: OSINT investigation in your browser", investigate: "Investigate · CrawlR", recon: "Recon · CrawlR", headers: "Email headers · CrawlR", dorks: "Search query builder · CrawlR", decoders: "Decoders · CrawlR", imagemeta: "Image metadata · CrawlR" };
const FOCUS = { landing: "#landingInput", headers: "#hdrInput", dorks: "#dkName", decoders: "#b64In", imagemeta: "#imgFile" };
let current = "";
function show(view, { focus = true } = {}) {
  current = view;
  $("#landing").hidden = view !== "landing";
  VIEWS.forEach((b) => ($(`#${b}`).hidden = view !== b));
  closeRail(); measureCasebar();
  $$("[data-mode]").forEach((a) => a.removeAttribute("aria-current"));
  $$(`[data-mode="${view}"]`).forEach((a) => a.setAttribute("aria-current", "page"));
  document.title = TITLES[view] || TITLES.landing;
  if (VIEWS.includes(view) && location.hash !== `#${view}`) history.replaceState(null, "", `${location.pathname}#${view}`);
  if (!focus) return;
  // Move focus to the natural starting point of the view (wide screens: the first field).
  // an empty workbench starts in its target field; one with a case open starts at the results
  const idleBench = BENCHES.includes(view) && !(view === "recon" ? recon.state.target : state.target);
  const sel = FOCUS[view] || (idleBench ? `#${view} .casebar .target` : "");
  setTimeout(() => { if ($("#overlays").children.length) return; (sel && $(sel)?.offsetParent ? $(sel) : $("#content")).focus({ preventScroll: true }); }, 50);
}
window.addEventListener("hashchange", () => { const v = location.hash.slice(1); if (VIEWS.includes(v)) show(v); });
document.addEventListener("click", (e) => { const g = e.target.closest("[data-goto]"); if (g) { e.preventDefault(); show(g.dataset.goto); } });
$("#brand").addEventListener("click", (e) => { e.preventDefault(); clearCase(); recon.clearCase(); syncIdle(); show("landing"); history.replaceState(null, "", location.pathname); });
$$("[data-mode]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); show(a.dataset.mode); }));
$(".skip").addEventListener("click", (e) => { e.preventDefault(); $("#content").focus(); });

// The Sources panel drops from the case bar (a sheet on phones). It is a plain disclosure:
// the button says whether it is open, Escape and a click outside close it.
const railBtn = () => $(".bench:not([hidden]) .sources-btn");
function openRail() {
  const rail = $(".bench:not([hidden]) .rail"); if (!rail) return;
  rail.hidden = false; rail.classList.add("open"); document.body.classList.add("rail-open");
  railBtn()?.setAttribute("aria-expanded", "true");
  (rail.querySelector("[data-toggle]") || rail.querySelector("button"))?.focus();
}
function closeRail({ refocus = false } = {}) {
  const open = $$(".rail.open");
  open.forEach((r) => { r.classList.remove("open"); r.hidden = true; });
  document.body.classList.remove("rail-open");
  $$(".sources-btn").forEach((b) => b.setAttribute("aria-expanded", "false"));
  if (refocus && open.length) railBtn()?.focus();
}
// Sticky things below the case bar (result tabs, the summary column) need its height.
// The mode strip under it is always sticky (the case bar itself scrolls away on a phone), so its
// height counts at every width.
function measureCasebar() {
  const c = $(".bench:not([hidden]) .casebar"), strip = $(".bench:not([hidden]) .modestrip");
  const own = c && getComputedStyle(c).position === "sticky" ? c.offsetHeight : 0;
  document.documentElement.style.setProperty("--casebar-own", `${own}px`);
  document.documentElement.style.setProperty("--casebar-h", `${own + (strip ? strip.offsetHeight : 0)}px`);
}
const casebarWatch = new ResizeObserver(measureCasebar);
$$(".casebar, .modestrip").forEach((c) => casebarWatch.observe(c));
window.addEventListener("resize", measureCasebar);
const syncIdle = () => {};   // kept for callers; the layout no longer depends on whether a case is open
$$(".sources-btn").forEach((b) => b.addEventListener("click", () => ($(".rail.open") ? closeRail({ refocus: true }) : openRail())));
document.addEventListener("click", (e) => {
  if (e.target.closest("[data-close-rail]")) { closeRail({ refocus: true }); return; }
  // A button of a dialog is already out of the page when this runs (the dialog closed first): a
  // click on it is not a click outside the sheet.
  if (!e.target.isConnected) return;
  if ($(".rail.open") && !e.target.closest(".rail, .sources-btn, #overlays")) closeRail();
});
// preventDefault matters: the target field is type=search, and browsers clear a search field on Escape.
document.addEventListener("keydown", (e) => { if (e.key === "Escape" && $(".rail.open") && !$("#overlays").children.length) { e.preventDefault(); closeRail({ refocus: true }); } });
document.addEventListener("crawlr:close-rail", () => closeRail());

$$("[data-how-legend]").forEach((el) => { el.innerHTML = HOW_LEGEND; });

// ---- landing -------------------------------------------------------------------
const detectBox = $("#landingDetect");
const WILL_RUN = {
  domain: "Runs in Recon: DNS, WHOIS, TLS, headers, subdomains and exposure. A port scan runs only if you switch Port scan on.",
  ip: "Runs in Recon: TLS, headers, network owner and exposure. A port scan runs only if you switch Port scan on.",
  asn: "Runs in Recon: registry, prefix and peering lookups.",
  username: "Runs in Investigate: Sherlock, Maigret, GitHub and platform checks.",
  email: "Runs in Investigate: Holehe, breaches, Gravatar and the email's domain.",
  hash: "Runs in Investigate: MalwareBazaar, CIRCL, OTX and ThreatFox.",
  phone: "Runs in Investigate: validity, country, line type and where the number range is assigned.",
  name: "Runs in Investigate: lists people with this name from Wikidata, GitHub, ORCID, OpenAlex and Bluesky as candidates to pick from.",
  headers: "Opens the email header analyzer.",
  multi: "One target at a time for now.",
};
// A handle shows the two session modes under the box, so they can be set before the run starts
// (the run reads them when it starts). The same switches as in the case bar: one state.
const landingModes = $("#landingModes");
function paintLanding() {
  const v = $("#landingInput").value, t = detect(v);
  // Text that reads two ways (a profile address, a name on a top-level domain the detector does
  // not list): this box is neither Investigate nor Recon, so it asks. Enter waits for the answer.
  const ch = choices(v), hint = numberHint(v);
  detectBox.classList.toggle("asks", !!ch?.blocking);
  detectBox.innerHTML = ch?.blocking ? choiceHtml(ch)
    : t ? h`<span class="pill ${INVESTIGATE_TYPES.includes(t) || RECON_TYPES.includes(t) ? "violet" : ""}">${TYPE_LABEL[t]}</span><span>${WILL_RUN[t] || ""}</span>${readAs(v) ? raw(h` <span class="read-as">${readAs(v)}</span>`) : ""}${hint ? raw(h` <span class="read-as">${hint}</span>`) : ""}${raw(choiceHtml(ch))}` : "";
  landingModes.hidden = t !== "username" || !!ch?.blocking;
  if (t === "username") paintBar(landingModes, modeRows("username", v, "l"));
}
$("#landingInput").addEventListener("input", paintLanding);
session.subscribe(paintLanding);
// type: set by a button that knows what its value is, so a suggested handle such as "maria.co"
// is searched as a username and not opened as a domain.
// opts: how the run was started (see run() in investigate.js). A pivot button passes it; a target
// that was typed does not.
function startInvestigate(v, type = "", opts = {}) { $("#targetInput").value = v; typeOverride = INVESTIGATE_TYPES.includes(type) && detect(v) !== type ? type : ""; onTargetInput(); show("investigate", { focus: false }); run(v, typeOverride || undefined, opts).then(syncIdle); syncIdle(); $("#content").focus({ preventScroll: true }); }
// opts.from "case": the button was on the Investigate case on screen, so the Recon case records
// the trail that led to it, and the lead is marked as followed there.
// opts.type: "domain" when the button knows its value is one (a lead from a website or an email
// field), so a name whose last label the detector does not list still opens in Recon.
function startRecon(v, opts = {}) { const type = reconType(v, opts.type); const trail = opts.from === "case" ? trailFrom(v, type, opts.via, { stays: true }) : null; show("recon", { focus: false }); recon.run(v, { ...(trail ? { trail } : {}), ...(opts.type ? { type: opts.type } : {}) }).then(syncIdle); syncIdle(); $("#content").focus({ preventScroll: true }); }
$("#landingForm").addEventListener("submit", (e) => {
  e.preventDefault();
  const typed = $("#landingInput").value.trim(); if (!typed) return;
  // One reading for every box (readTarget in core.js): a pasted URL runs as its host, an address
  // in angle brackets as the address, whichever box it was typed into.
  const { text: v, type: t, known } = readTarget(typed);
  // Two readings: the buttons under the box are the answer. Enter moves to the first one.
  if (choices(typed)?.blocking) { paintLanding(); detectBox.querySelector("[data-search-as]")?.focus(); return; }
  if (t === "headers") { show("headers"); tools.prefillHeaders(typed); return; }
  if (t === "multi") { toast("One target at a time for now."); return; }
  if (RECON_TYPES.includes(t)) startRecon(v, known ? { type: known } : {}); else startInvestigate(v);
});
// "Search Err0ric as one username", "Open example.com in Recon": what a case that was not searched
// offers instead. A new case of its own, typed by the button, not a pivot from the one on screen.
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-search-as]"); if (!b || !b.dataset.value) return;
  if (state.running || recon.state.running) { toast("A run is in progress. Cancel it or wait for it to finish."); return; }
  window.scrollTo({ top: 0, behavior: "smooth" });
  if (b.dataset.searchAs === "recon") startRecon(b.dataset.value, { type: b.dataset.searchType === "domain" ? "domain" : "" }); else startInvestigate(b.dataset.value, b.dataset.searchType || "");
});
// Pivot buttons in the investigation report ("Run in Investigate" / "Run in Recon").
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-pivot]"); if (!b) return;
  const v = b.dataset.value; if (!v) return;
  // Where the button was: a pivot from the Investigate case on screen carries that case's standing
  // with the minor guard into the new case (its handle, or what its profiles said). A Recon run started here is a pivot, so it never scans.
  const from = current === "investigate" ? "case" : "other";
  // via: what the pivot trail of the new case says about this hop (the lead, where it was found,
  // and the suggestion it came from, so the case it leaves can mark it as followed).
  const via = { label: b.dataset.via || "", source: b.dataset.viaSource || "", step: b.dataset.step || "", title: b.dataset.stepTitle || "" };
  const go = () => { window.scrollTo({ top: 0, behavior: "smooth" }); if (b.dataset.pivot === "recon") startRecon(v, { from, via, type: b.dataset.pivotType === "domain" ? "domain" : "" }); else startInvestigate(v, b.dataset.pivotType || "", { pivot: true, from, via }); };
  if (state.running || recon.state.running) {
    // A lead button asks before it ends a run in flight; other pivots just say why they wait.
    if (!b.dataset.confirmRun) { toast("A run is in progress. Cancel it or wait for it to finish."); return; }
    openModal({ title: "A run is in progress", body: h`<p class="modal-p">Cancel it and start a new case for <span class="mono">${v}</span>? What has been collected so far is kept in History as a partial run.</p>`,
      actions: [{ label: "Keep running", onClick: closeModal }, { label: "Cancel run and start", primary: true, onClick: async () => {
        closeModal(); cancel(); recon.cancel();
        for (let i = 0; i < 100 && (state.running || recon.state.running); i++) await new Promise((r) => setTimeout(r, 50));
        if (!state.running && !recon.state.running) go();
      } }] });
    return;
  }
  go();
});
// A step of a pivot trail opens the earlier case it names, from History. Nothing is run.
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-open-case]"); if (!b) return;
  if (state.running || recon.state.running) { toast("A run is in progress. Cancel it or wait for it to finish."); return; }
  const entry = getHistory().find((x) => x.id === b.dataset.openCase);
  if (!entry) { toast("That case is no longer in History."); return; }
  openEntry(entry); window.scrollTo({ top: 0 }); $("#content").focus({ preventScroll: true });
});
// Pasted email headers lose their newlines in a one-line input, so catch the paste itself.
["#landingInput", "#targetInput"].forEach((sel) => $(sel).addEventListener("paste", (e) => {
  const text = e.clipboardData?.getData("text") || "";
  if (!looksLikeHeaders(text)) return;
  e.preventDefault();
  show("headers"); tools.prefillHeaders(text); toast("Those look like email headers. Analyzing them here.");
}));
// An example never runs anything. On the landing page it opens the workbench its target belongs
// to (a domain opens Recon) with the box filled; in an empty workbench it fills the box in place.
function fillBox(sel, value) { const box = $(sel); box.value = value; box.dispatchEvent(new Event("input", { bubbles: true })); box.focus(); }
document.addEventListener("click", (e) => {
  const ex = e.target.closest("[data-example]");
  if (ex) { const mode = ex.dataset.exampleMode === "recon" ? "recon" : "investigate"; show(mode, { focus: false }); fillBox(mode === "recon" ? "#rTargetInput" : "#targetInput", ex.dataset.example); return; }
  const fill = e.target.closest("[data-fill]");
  if (fill) fillBox(fill.dataset.fill, fill.dataset.value);
});

// ---- case details on a phone -------------------------------------------------------------
// Under 760px the summary column (What we know, AI, Purpose, Notes) is a drawer opened from the
// case header. Widening the window puts it back in the page.
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-case-details]"); if (!b) return;
  const el = document.getElementById(b.dataset.caseDetails); if (el) openSheet({ title: "Case details", el });
});
window.matchMedia("(min-width: 761px)").addEventListener("change", (m) => { if (m.matches) closeSheet({ restore: false }); });

// ---- rail (target + sources + run) ----------------------------------------------
let typeOverride = "";
const syncType = roving($("#targetDetected"), "[role=radio]", (el) => el.click());
function onTargetInput() {
  const v = $("#targetInput").value.trim();
  const detected = detect(v);
  const t = typeOverride || detected;
  renderSources(INVESTIGATE_TYPES.includes(t) ? t : "");
  const box = $("#targetDetected");
  if (!v) { box.innerHTML = ""; return; }
  const hadFocus = box.contains(document.activeElement);
  const looksRecon = !typeOverride && RECON_TYPES.includes(detected);
  // Always offer the Investigate types so an ambiguous target ("john.dev") can be searched as a username.
  const lead = looksRecon ? `Looks like a ${TYPE_LABEL[detected].toLowerCase()}. Search it as:` : typeOverride ? "Treating as" : "Detected";
  // Picking a type by hand searches the text as typed, so the "read as" line is only for the detected one.
  const note = typeOverride ? "" : readAs(v);
  box.innerHTML = h`<span id="typeLead">${lead}</span>
    <span class="seg" role="radiogroup" aria-labelledby="typeLead">${raw(INVESTIGATE_TYPES.map((o) => h`<button type="button" role="radio" data-type="${o}" aria-checked="${o === t}">${TYPE_LABEL[o]}</button>`).join(""))}</span>
    ${looksRecon ? raw(h`<span>or run it in <a href="#recon" data-goto="recon" data-carry="1">Recon</a></span>`) : ""}
    ${note ? raw(h`<span class="read-as">${note}</span>`) : ""}
    ${!typeOverride && numberHint(v) ? raw(h`<span class="read-as">${numberHint(v)}</span>`) : ""}
    ${typeOverride ? "" : raw(choiceHtml(choices(v), choices(v)?.kind === "tld" ? "investigate" : ""))}`;
  syncType();
  if (hadFocus) (box.querySelector('[aria-checked="true"]') || box.querySelector("[role=radio]"))?.focus();
}
$("#targetInput").addEventListener("input", () => { typeOverride = ""; onTargetInput(); });
$("#targetInput").addEventListener("keydown", (e) => { if (e.key === "Enter" && !state.running) $("#runBtn").click(); });
$("#targetDetected").addEventListener("click", (e) => { const b = e.target.closest("[data-type]"); if (!b) return; typeOverride = b.dataset.type === detect($("#targetInput").value.trim()) ? "" : b.dataset.type; onTargetInput(); });
$("#runBtn").addEventListener("click", () => {
  if (state.running) { cancel(); return; }
  closeRail();
  const v = $("#targetInput").value.trim();
  // Any target can be typed in either workbench: a domain, IP or ASN typed here opens in Recon
  // unless the investigator chose to search it as a handle.
  const read = readTarget(v);
  // A profile address typed into Investigate is a search for the handle in it.
  const prof = !typeOverride && choices(v)?.kind === "profile" ? choices(v).options[0] : null;
  if (prof) { toast(`Searching ${prof.value}, the handle in that address.`); startInvestigate(prof.value); return; }
  if (v && !typeOverride && RECON_TYPES.includes(read.type)) { toast(`${TYPE_LABEL[read.type]}: opened in Recon.`); startRecon(read.text, read.known ? { type: read.known } : {}); return; }
  run(v, typeOverride || undefined);
});
// The same in the other direction: a username or email typed into Recon opens in Investigate.
$("#rRunBtn").addEventListener("click", (e) => {
  if (recon.state.running) return;
  const { text: v, type: t } = readTarget($("#rTargetInput").value);
  // A dotted name on a top-level domain the detector does not list, typed into Recon, is a domain.
  const dom = choices($("#rTargetInput").value)?.kind === "tld" ? choices($("#rTargetInput").value).options[1] : null;
  if (dom) { e.stopImmediatePropagation(); startRecon(dom.value, { type: "domain" }); return; }
  if (v && INVESTIGATE_TYPES.includes(t)) { e.stopImmediatePropagation(); toast(`${TYPE_LABEL[t]}: opened in Investigate.`); startInvestigate(v); }
}, true);
$("#clearBtn").addEventListener("click", () => { clearCase(); typeOverride = ""; syncIdle(); $("#targetInput").focus(); });
$("#rClearBtn").addEventListener("click", () => { syncIdle(); $("#rTargetInput").focus(); });
$("#exportBtn").addEventListener("click", exportCase);
// carry a domain/IP typed into Investigate over to Recon
document.addEventListener("click", (e) => { if (e.target.closest("[data-carry]")) { const v = $("#targetInput").value.trim(); $("#rTargetInput").value = v; $("#rTargetInput").dispatchEvent(new Event("input")); } });

// ---- AI pill + settings ----------------------------------------------------------------
function paintPill() {
  const { text, long, cls } = aiLabel();
  const pill = $("#aiPill"); pill.className = `pill ${cls}`; $("#aiPillText").textContent = text;
  pill.title = long; pill.setAttribute("aria-label", long);
}
quota.listeners.add(paintPill);
$("#aiPill").addEventListener("click", openSettings);
$("#settingsBtn").addEventListener("click", openSettings);
document.addEventListener("click", (e) => { if (e.target.closest("[data-open-settings]")) openSettings(); });

const radios = (name, label, options, value) => h`<span class="seg" role="radiogroup" aria-label="${label}">${raw(options.map(([v, text]) => h`<button type="button" role="radio" data-${name}="${v}" aria-checked="${v === value}">${text}</button>`).join(""))}</span>`;
function openSettings() {
  const prov = getProvider();
  const theme = store.str(THEME_KEY, "") || "system";
  const q = quota.state;
  const el = openDrawer({
    title: "Settings",
    body: h`
      <section>
        <h3 class="set-h">AI provider</h3>
        <p class="set-p">${q.house_ai ? `Without your own key, analysis uses the free tier: ${q.remaining?.analysis ?? 0} analyses and ${q.remaining?.deepdive ?? 0} Deep Dive left today. A cached answer or a repeat of the same result does not use a credit. Your own key removes the limits.` : "Add a Claude or Gemini key to turn on AI analysis and Deep Dive."} AI never runs on its own.</p>
        ${raw(radios("prov", "AI provider for your own key", [["anthropic", "Claude"], ["gemini", "Gemini"]], prov))}
      </section>
      <section>
        <h3 class="set-h">Your keys</h3>
        <p class="set-p">Stored only in this browser. A key is sent with a request to CrawlR's server, which passes it to that service and does not store it.</p>
        ${raw(KEYS.map((k) => h`
          <div class="keyrow">
            <div class="top"><label class="name" for="key-${k.id}">${k.label} key</label>${getKey(k.id) ? raw('<span class="tag ok">set</span>') : ""}<a href="${k.url}" target="_blank" rel="noopener noreferrer">${k.help}</a></div>
            <div class="inline-form"><input class="input mono" type="password" id="key-${k.id}" data-key="${k.id}" placeholder="${getKey(k.id) ? "••••••••••••" : k.placeholder}" autocomplete="off"><button class="btn btn-sm" type="button" data-clear="${k.id}" aria-label="Clear ${k.label} key" ${getKey(k.id) ? "" : "disabled"}>Clear</button></div>
          </div>`).join(""))}
      </section>
      <section>
        <h3 class="set-h">Appearance</h3>
        ${raw(radios("theme", "Color theme", [["system", "System"], ["dark", "Dark"], ["light", "Light"]], theme))}
      </section>
      <section>
        <h3 class="set-h">Your data</h3>
        <p class="set-p">Cases, notes and keys live in this browser's storage and nowhere else. CrawlR has no accounts. Clear saved cases from History.</p>
      </section>
      <section>
        <h3 class="set-h">Responsible use</h3>
        <p class="set-p">What CrawlR is for, what it must not be used for, and what it does and does not record.</p>
        <button class="btn btn-sm" type="button" data-open-use>Read the acceptable-use statement</button>
        <p class="set-p"><a href="/privacy">Privacy: what is kept and what leaves the server</a></p>
      </section>`,
  });
  roving(el, "[role=radio]", (b) => b.click());
  el.addEventListener("click", (e) => {
    const p = e.target.closest("[data-prov]"); if (p) { setProvider(p.dataset.prov); $$("[data-prov]", el).forEach((b) => { b.setAttribute("aria-checked", b === p); b.tabIndex = b === p ? 0 : -1; }); paintPill(); }
    const t = e.target.closest("[data-theme]"); if (t) { store.setStr(THEME_KEY, t.dataset.theme === "system" ? "" : t.dataset.theme); applyTheme(); $$("[data-theme]", el).forEach((b) => { b.setAttribute("aria-checked", b === t); b.tabIndex = b === t ? 0 : -1; }); }
    const c = e.target.closest("[data-clear]"); if (c) { setKey(c.dataset.clear, ""); toast(`${KEYS.find((k) => k.id === c.dataset.clear).label} key removed`); closeDrawer({ restore: false }); openSettings(); paintPill(); }
  });
  el.addEventListener("change", (e) => {
    const k = e.target.dataset.key; if (!k || !e.target.value.trim()) return;
    setKey(k, e.target.value); e.target.value = ""; e.target.placeholder = "••••••••••••";
    e.target.closest(".keyrow").querySelector("[data-clear]").disabled = false;
    toast(`${KEYS.find((x) => x.id === k).label} key saved`); paintPill();
  });
}

// ---- history drawer ---------------------------------------------------------------------
$("#historyBtn").addEventListener("click", openHistory);
const KIND = { INVESTIGATE: "Investigate", RECON: "Recon", email_headers: "Email headers" };
// The finding keys of one saved run, built by the code that draws the case, for "what changed".
function runKeys(e) {
  if (e.type === "RECON") return buildFindings(e.results || {}, e.target, reconType(e.target, e.kind)).items.map((i) => i.key);
  if (e.type !== "INVESTIGATE") return null;
  const kind = e.kind || detect(e.target);
  if (kind === "name") return null;       // candidates, not findings: nothing to compare
  return buildEvidence(scrubNames(scrubCollected(e.results || {}, e.target, kind), e.target), e.target, kind).items.filter(isFinding).map((i) => i.key);
}
const when = (ts) => new Date(ts).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
// One entry per target, with how many times it was run and what changed between the last two
// runs. Grouping is how History is shown: every saved run is still there, under its target.
function openHistory() {
  const list = getHistory();
  const groups = groupHistory(list);
  const marks = (e) => (e.imported ? h`<span>from a case file</span>` : "") + (e.v2 ? "" : h`<span>saved by the old interface</span>`);
  const drop = (e, what) => h`<button class="btn btn-ghost btn-icon" type="button" data-del="${e.id}" aria-label="Delete ${what}">✕</button>`;
  const el = openDrawer({
    title: "History",
    body: IMPORT_HTML + (list.length ? h`
      <p class="set-p">Kept in this browser only. One entry per target, newest first. Up to 50 runs.</p>
      <ul class="hist">${raw(groups.map((g) => {
        const diff = diffText(lastRunDiff(g, runKeys));
        return h`
        <li class="hist-group">
          <div class="hist-row">
            <button type="button" class="hist-open" data-id="${g.last.id}"><span class="t">${g.target}</span><span class="m"><span>${KIND[g.type] || String(g.type || "")}</span><span>${plural(g.count, "run")}</span><span>last ${when(g.last.timestamp)}</span>${raw(marks(g.count === 1 ? g.last : { imported: g.imported, v2: true }))}</span>${diff ? raw(h`<span class="d">${diff}</span>`) : ""}</button>
            ${g.count === 1 ? raw(drop(g.last, `case ${g.target}`)) : ""}
          </div>
          ${g.count > 1 ? raw(h`<details class="hist-runs"><summary>Show the ${g.count} runs</summary><button class="btn btn-sm hist-all" type="button" data-del-group="${g.key}">Delete all ${g.count} runs</button><ul>${raw(g.runs.map((e, i) => h`
            <li class="hist-row"><button type="button" class="hist-open" data-id="${e.id}"><span class="t">${when(e.timestamp)}</span><span class="m"><span>${i === 0 ? "latest run" : `run ${g.count - i} of ${g.count}`}</span>${raw(marks(e))}</span></button>${raw(drop(e, `the run of ${g.target} from ${when(e.timestamp)}`))}</li>`).join(""))}</ul></details>`) : ""}
        </li>`; }).join(""))}</ul>
      <button class="btn btn-sm hist-clear" type="button" id="histClear">Clear all history</button>`
      : `<p class="empty flat">No cases yet. History is kept in this browser only.</p>`),
  });
  el.querySelector("#histFile").addEventListener("change", (e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) importCase(f); });
  el.addEventListener("click", (e) => {
    if (e.target.id === "histImport") { el.querySelector("#histFile").click(); return; }
    const d = e.target.closest("[data-del]");
    if (d) { store.set("crawlr_history", getHistory().filter((x) => x.id !== d.dataset.del)); closeDrawer({ restore: false }); openHistory(); return; }
    const dg = e.target.closest("[data-del-group]");
    if (dg) {
      const g = groupHistory(getHistory()).find((x) => x.key === dg.dataset.delGroup); if (!g) return;
      const ids = new Set(g.runs.map((r) => r.id));
      openModal({ title: `Delete all ${g.count} runs?`, body: h`<p class="modal-p">Removes every saved run of <span class="mono">${g.target}</span> and its notes from this browser. This can't be undone.</p>`,
        actions: [{ label: "Keep", onClick: closeModal }, { label: `Delete ${g.count} runs`, primary: true, onClick: () => { store.set("crawlr_history", getHistory().filter((x) => !ids.has(x.id))); closeModal({ restore: false }); openHistory(); toast("Runs deleted"); } }] });
      return;
    }
    if (e.target.id === "histClear") { openModal({ title: "Clear all history?", body: `<p class="modal-p">Removes every saved case and its notes from this browser. This can't be undone.</p>`, actions: [{ label: "Keep", onClick: closeModal }, { label: "Clear all", primary: true, onClick: () => { store.del("crawlr_history"); closeModal({ restore: false }); toast("History cleared"); } }] }); return; }
    const r = e.target.closest(".hist-open");
    if (r) {
      if (state.running || recon.state.running) { toast("A run is in progress. Cancel it or wait for it to finish."); return; }
      closeDrawer({ restore: false });
      const entry = getHistory().find((x) => x.id === r.dataset.id);
      if (!entry) return;
      openEntry(entry);
    }
  });
}
function openEntry(entry) {
  if (entry.type === "RECON") { recon.loadHistory(entry); syncIdle(); show("recon", { focus: false }); }
  else if (entry.type === "INVESTIGATE") { loadHistory(entry); syncIdle(); show("investigate", { focus: false }); }
  else if (entry.type === "email_headers") { show("headers", { focus: false }); tools.loadHeaderHistory(entry); }
  $("#content").focus({ preventScroll: true });
}

// ---- case files ---------------------------------------------------------------------------
// A case exported on one machine opens on another. The file is read in the browser and is
// never uploaded. It is checked like any other outside data before it is shown.
const IMPORT_HTML = `<div class="hist-import">
    <button class="btn btn-sm" type="button" id="histImport">Open a case file</button>
    <input type="file" id="histFile" accept=".json,application/json" hidden aria-hidden="true" tabindex="-1">
    <p class="set-p">To move a case to another machine, export it as a case file and open the file here. It is read in this browser and never uploaded.</p>
  </div>`;
const importError = (msg) => openModal({ title: "Could not open that file", body: h`<p class="modal-p">${msg}</p>`, actions: [{ label: "Close", primary: true, onClick: closeModal }] });
async function importCase(file) {
  if (state.running || recon.state.running) { toast("A run is in progress. Cancel it or wait for it to finish."); return; }
  if (file.size > MAX_CASE_BYTES) { importError("That file is too large to be a CrawlR case (limit 3 MB)."); return; }
  let text = "";
  try { text = await file.text(); } catch { importError("The browser could not read that file."); return; }
  const res = parseCaseFile(text);
  if (!res.ok) { importError(res.error); return; }
  // Add it without touching the other cases. If storage is full the case still opens, unsaved.
  const saved = store.set("crawlr_history", [res.entry, ...getHistory()].slice(0, 50));
  closeDrawer({ restore: false });
  openEntry(res.entry);
  toast(saved ? `Opened ${res.entry.target}. It is now in History.` : "Opened, but not saved: this browser's storage is full. Delete a few cases from History to keep it.", 5000);
}

// ---- acceptable use -----------------------------------------------------------------------
// The same commitments as the first-run gate, in full, reachable at any time.
const USE_HTML = `<div class="terms">
  <p><b>CrawlR is for</b> security work on systems you own or are authorized to test, checking your own exposure, research, journalism, incident response and training exercises such as CTFs.</p>
  <p><b>Do not use it to</b> harass, stalk, dox or locate a private individual, to scan or probe systems without permission, or to try credentials found in breaches. CrawlR never logs in to anything, never triggers a password reset and never contacts a person.</p>
  <p><b>Passive by default.</b> Most sources ask third parties what they already know. The two active techniques (the port scan and profile scraping for Deep Dive) connect to the target's own systems, are labelled, and are off whenever the page loads. Each has its own switch: Port scan in Recon, Active techniques in Investigate. Once you switch one on it stays on for every case until you switch it off or reload, it is never saved, and it does not switch the other on.</p>
  <p><b>Adult and dating sites are opt-in.</b> They are checked only when you switch that on: whether the handle exists there and, on a click, which accounts there the handle's own link pages and bios point to, not for a handle that states an age under 18, not when a profile or page found for the handle suggests a minor, and only for lawful purposes. The switch is off when the page loads, and stays on until you switch it off or reload. It is never saved, and no picture or post from those sites is ever loaded.</p>
  <p><b>Leads, not proof.</b> Results come from third parties and can be wrong or out of date. "Linked" means a strong signal ties an account to the primary identity. "Matches" means a profile was read and nothing on it conflicts, which shows the handle is taken there, not who owns it. "Different person" means the name on the profile conflicts. "Unverified" means a tool reported it and nothing was read. A source that failed says nothing either way.</p>
  <p><b>What is kept.</b> Your cases, notes and keys stay in this browser. The server does not write the targets you look up to its logs and has no database. One random session cookie keeps the minor check tied to your own run. It identifies nothing about you and ends with the browser session. AI reports are only requested when you ask, and are sent to the provider you chose.</p>
  <p><b>Collect only what your purpose needs.</b> Public does not mean harmless: separate public facts can identify someone once combined. You are responsible for how you use what you find, under the law where you are and where the target is.</p>
  <p><b>A name is not a person.</b> A name search asks five public directories (Wikidata, GitHub, ORCID, OpenAlex and Bluesky) who shares the name and lists them as candidates. It never decides which one you mean, and nothing about a candidate is fetched until you click. CrawlR does not query people-search sites: those links, and the phone lookup links, only open for you to search by hand.</p>
</div>`;
function openUse() { openModal({ title: "Acceptable use", wide: true, body: USE_HTML, actions: [{ label: "Close", primary: true, onClick: closeModal }] }); }
document.addEventListener("click", (e) => { if (e.target.closest("[data-open-use]")) { closeDrawer({ restore: false }); openUse(); } });

// ---- terms ---------------------------------------------------------------------------------
// The gate cannot be dismissed with Escape, the backdrop or a close button: the only way
// through is to tick the box and continue.
const TERMS_KEY = "crawlr_terms_v3";
function termsIfNeeded() {
  // v3: adult sites and active techniques now stay on for the page session once switched on, where
  // the gate used to say "for a case" and "until you turn them on". Everyone sees it once more.
  // (v2: the gate gained the sentence about name searches.)
  if (store.get(TERMS_KEY)) return false;
  const el = openModal({
    title: "Before you start",
    required: true,
    focus: "#termsOk",
    body: `<div class="terms">
      <p>CrawlR queries public sources about the target you enter. Use it only for lawful purposes: your own accounts, authorized assessments, research, or investigations you're entitled to run.</p>
      <p>Results come from third parties and can be wrong. "Unverified" findings are leads to check, not facts. A profile that exists shows a handle is taken, not who owns it.</p>
      <p>Active techniques (the port scan in Recon, profile scraping for Deep Dive) connect to the target's own systems and may be logged there. Each has its own switch: off when the page loads, and on for every case once you switch it on, until you switch it off or reload. Only scan hosts you own or are authorized to test.</p>
      <p>Adult and dating sites are checked only when you switch that on: whether the handle exists there and, on a click, which accounts there the handle's own link pages and bios point to, not for a handle that states an age under 18, not when a profile or page found for the handle suggests a minor, and only for lawful purposes. The switch is off when the page loads, and stays on until you switch it off or reload.</p>
      <p>A name search asks public directories (Wikidata, GitHub, ORCID, OpenAlex and Bluesky) who shares a name and lists them as candidates. It does not tell you which of them is the person you mean.</p>
      <p>Your cases and notes stay in this browser. Don't collect more about a person than your purpose needs.</p>
      <p>The full acceptable-use statement is always under Settings.</p>
      <label class="terms-ok"><input type="checkbox" id="termsOk"> I understand and will use CrawlR responsibly.</label>
    </div>`,
    actions: [{ label: "Continue", primary: true, disabled: true, onClick: (m) => { if (!m.querySelector("#termsOk").checked) return; store.set(TERMS_KEY, Date.now()); closeModal({ restore: false }); show(current || "landing"); } }],
  });
  el.querySelector("#termsOk").addEventListener("change", (e) => { el.querySelector("[data-action]").disabled = !e.target.checked; });
  return true;
}

// ---- boot -------------------------------------------------------------------------------------
(async function boot() {
  // The minor guard's rules, the same file the server reads. Until they are in (and if they
  // cannot be loaded) the adult mode cannot be switched on: the guard fails closed.
  loadRules().then(refreshModes);
  renderSources("");
  const v = location.hash.slice(1);
  show(VIEWS.includes(v) ? v : "landing", { focus: false });
  const gated = termsIfNeeded();
  await refreshQuota();
  paintPill();
  if (!gated) show(current);
})();
