// Outside sources that fail or were removed: the Domain harvest card says which source did not
// answer and why, names a source that was taken off the list, and the Subdomains and Certificate
// history cards say when crt.sh could not be read. Run: node tests/js/sources.test.mjs
import fs from "node:fs";
globalThis.document = { querySelector: () => null, querySelectorAll: () => [], addEventListener() {}, createElement: () => ({ style: {}, setAttribute() {}, appendChild() {} }), documentElement: { dataset: {}, style: {} }, body: { appendChild() {} } };
globalThis.window = globalThis; globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
globalThis.location = { hash: "", origin: "http://localhost" }; globalThis.matchMedia = () => ({ matches: false, addEventListener() {} });
const { harvestCard } = await import("../../static/v2/js/renderers.js");
const { readEmailAccounts } = await import("../../static/v2/js/deep.js");

let wrong = 0;
const fail = (...a) => { wrong++; console.log("FAIL", ...a); };
// The shape tests/test_harvester.py asserts.
const answer = {
  domain: "example.com", hosts: ["www.example.com"], host_sources: { "www.example.com": ["Anubis"] }, emails: [], total_hosts: 1, total_emails: 0, total: 1,
  sources: {
    Anubis: { hosts: 1, emails: 0, ms: 300 },
    "crt.sh": { error: "The source took too long to answer.", error_code: "timeout", error_detail: "ReadTimeout", ms: 25000 },
    HackerTarget: { error: "Rate limited by the source. Try again in a few minutes.", error_code: "rate_limited", error_detail: "HTTPStatusError: HTTP 429", ms: 200 },
  },
  removed_sources: { "AlienVault OTX": "Removed in December 2026: its passive DNS lookup now needs an account key." },
};
const html = harvestCard(answer);
for (const part of ["2 of 3 sources did not answer", "<b>crt.sh</b> The source took too long to answer.", "<b>HackerTarget</b> Rate limited by the source.", "data-harvest-removed", "<b>AlienVault OTX</b> Removed in December 2026: its passive DNS lookup now needs an account key.", "Anubis 1", "crt.sh ✕"]) if (!html.includes(part)) fail("the harvest card does not say:", part);
if (/timed out/.test(html)) fail("a failure is still called 'timed out' whatever it was");
// Every source answered and nothing was removed: no extra lines.
const clean = harvestCard({ ...answer, sources: { Anubis: { hosts: 1 } }, removed_sources: {} });
if (/did not answer|data-harvest-removed/.test(clean)) fail("a clean answer shows a failure or removal line");
// An older saved case has neither field, and outside text is escaped.
if (/data-harvest-removed|did not answer/.test(harvestCard({ hosts: [], emails: [] }))) fail("an old case");
const odd = harvestCard({ hosts: [], emails: [], sources: { "<img src=x>": { error: "<script>1</script>" }, junk: "text" }, removed_sources: { "<b>x</b>": "<i>why</i>", n: 5 } });
if (/<img|<script|<i>why|<b>x<\/b>/.test(odd)) fail("the harvest card does not escape outside text");

// The Recon cards for a crt.sh failure.
const rec = fs.readFileSync(new URL("../../static/v2/js/recon.js", import.meta.url), "utf8");
for (const [what, re] of [
  ["Certificate history says the logs could not be read", /if \(!s\) return d\.ct_failed === true \? card\("Certificate history", tag\("failed", "bad"\)/],
  ["Subdomains says its list may be short", /d\.ct_failed === true \? h`<p class="card-lead" data-ct-failed>Certificate logs \(crt\.sh\) could not be read\./],
]) if (!re.test(rec)) fail(what);

// ---- a saved answer in which a lookup did not answer, and a Maigret run that missed sites -----
{
  const R = await import("../../static/v2/js/renderers.js");
  const cardOf = (key, data) => { for (const name of ["sourceCard", "renderSource", "cardFor"]) if (typeof R[name] === "function") return R[name](key, data); return null; };
  const src = { github_commits: { state: "ok", total: 1, seen: 1 }, github_users: { state: "none" }, openpgp: { state: "failed", error: "Could not connect to the source.", error_code: "unreachable" } };
  const base = { email: "test@example.com", accounts: [], keys: [], unattributed: null, sources: src };
  const saved = readEmailAccounts({ ...base, cached: true, cached_incomplete: true, cached_age: 200, cached_for: 400, retry_in: 0 });
  if (!saved?.saved || saved.saved.age !== 200 || saved.saved.kept_for !== 400 || saved.saved.retry_in !== 0) fail("the reader drops the saved-answer fields", JSON.stringify(saved?.saved));
  if (readEmailAccounts({ ...base, cached: true })?.saved || readEmailAccounts({ ...base, cached: false, cached_incomplete: true })?.saved) fail("a complete or fresh answer is called a saved incomplete one");
  if (readEmailAccounts({ ...base, cached: true, cached_incomplete: true, cached_age: "<b>", retry_in: -5 })?.saved?.age !== 0) fail("the saved-answer numbers are not read as numbers");
  const ren = fs.readFileSync(new URL("../../static/v2/js/renderers.js", import.meta.url), "utf8"), inv = fs.readFileSync(new URL("../../static/v2/js/investigate.js", import.meta.url), "utf8");
  for (const [what, re] of [
    ["the card says it is a saved answer and offers Try again", /data-saved-answer>This is a saved answer from [^\n]*?did not answer\. CrawlR keeps such an answer for ten minutes[^\n]*?<button type="button" class="btn btn-sm" data-retry-source="emailAccounts">Try again<\/button>/],
    ["the saved line is only shown with a lookup down", /const savedLine = r\.saved && down\.length \?/],
    ["the account card says how much of a run was not reached", /data-unreached>\$\{title\} could not reach about \$\{gap\}% of its sites this run\. Those are unknown, not "no account"\./],
  ]) if (!re.test(ren)) fail(what);
  for (const [what, re] of [
    ["Try again is one request, on a click, with fresh", /runSource\(`\$\{EMAIL_ACCOUNTS_SOURCE\} \(asked again\)`, "\/api\/recon\/email-accounts", \{ email: state\.target, fresh: true \}/],
    ["Try again does nothing without a saved answer or during a run", /if \(retrying \|\| state\.running \|\| state\.type !== "email" \|\| !state\.target \|\| !readEmailAccounts\(state\.collected\.emailAccounts\)\?\.saved\) return;/],
    ["a failed retry keeps the saved answer", /state\.collected\.emailAccounts = before;/],
  ]) if (!re.test(inv)) fail(what);
  // Every name the handler uses is imported or defined in the file (a missing import only shows on a click).
  const handler = inv.slice(inv.indexOf("async function retryEmailAccounts()"), inv.indexOf("async function runSpellings("));
  for (const name of ["readEmailAccounts", "sourceOutcome", "runSource", "renderLedger", "renderSourceCards", "saveHistory", "toast", "EMAIL_ACCOUNTS_SOURCE"]) {
    if (!handler.includes(name)) continue;
    if (!new RegExp(`import \\{[^}]*\\b${name}\\b[^}]*\\} from|function ${name}\\(|const ${name} =`).test(inv)) fail("the Try again handler uses a name the file does not have:", name);
  }
  if ((inv.match(/fresh: true/g) || []).length !== 1) fail("fresh is sent from more than one place");
}

// ---- a row found under another spelling than the one typed says so --------------------------
{
  await import("./rules.mjs");
  const L = await import("../../static/v2/js/links.js");
  const { buildEvidence } = await import("../../static/v2/js/evidence.js");
  if (L.askedAs("jdoe") !== "jdoe" || L.askedAs("<b>") || L.askedAs("a b") || L.askedAs(7) || L.askedAs("x".repeat(65)) || L.askedAs("")) fail("askedAs lets through something that is not a handle");
  if (L.askedAsText("jdoe") !== "found as jdoe, not as typed" || L.askedAsText(null) !== "") fail("the spelling line reads wrong");
  const rows = (asked) => buildEvidence({ sherlock: { username: "JDoe", total: 2, results: [
    { site: "Docker Hub", url: "https://hub.docker.com/u/jdoe/", confidence: "normal", ...(asked === undefined ? {} : { searched_as: asked }) },
    { site: "GitHub", url: "https://github.com/JDoe", confidence: "major_platform" }] } }, "JDoe", "username").items;
  const meta = (items, site) => String(items.find((i) => i.what === site)?.meta ?? "missing");
  if (!meta(rows("jdoe"), "Docker Hub").includes("found as jdoe, not as typed")) fail("the ledger row does not say which spelling was found", meta(rows("jdoe"), "Docker Hub"));
  if (/found as/.test(meta(rows("jdoe"), "GitHub")) || /found as/.test(meta(rows(undefined), "Docker Hub"))) fail("a row found as typed claims another spelling");
  if (/found as|<img/.test(meta(rows("<img src=x>"), "Docker Hub"))) fail("a spelling that is not a handle is shown");
  const ren = fs.readFileSync(new URL("../../static/v2/js/renderers.js", import.meta.url), "utf8");
  if (!/askedAsText\(r\.searched_as\) \? raw\(h` <span class="muted small" data-asked-as>\$\{askedAsText\(r\.searched_as\)\}<\/span>`\)/.test(ren)) fail("the account card does not show the spelling, escaped");
  // Drawn, not read from the source: the span is a tag on the page and the spelling is text in it.
  { const R = await import("../../static/v2/js/renderers.js"); const html = String(R.sourceCards.sherlock({ username: "JDoe", total: 1, results: [{ site: "Docker Hub", url: "https://hub.docker.com/u/jdoe/", confidence: "normal", searched_as: "jdoe" }] }) ?? ""); if ((!html.includes('<span class="muted small" data-asked-as>found as jdoe, not as typed</span>') || html.includes("&lt;span"))) fail("the spelling span is drawn as text, not as a tag"); }
  { const R = await import("../../static/v2/js/renderers.js"); const many = Array.from({ length: 12 }, (_, i) => ({ site: `Site ${i}`, url: `https://s${i}.example/u/JDoe`, confidence: "normal" })); const html = String(R.sourceCards.sherlock({ username: "JDoe", total: 13, results: [...many, { site: "Docker Hub", url: "https://hub.docker.com/u/jdoe/", confidence: "normal", searched_as: "jdoe" }] }, {}));
    if (!/data-asked-as>found as jdoe, not as typed</.test(html)) fail("a row found under another spelling is past the card's first rows and not shown");
    if (html.indexOf("Docker Hub") > html.indexOf("Site 0")) fail("the row found under another spelling is not listed first"); }
}

console.log(wrong ? `${wrong} failed` : "outside sources: the harvest card and the crt.sh failure lines pass");
if (wrong) process.exit(1);
