// Spellings of a name, or of text with a space, as handles (variants.js): the generator, the
// stored checks, what a row says, the rows of a case, what a case file may bring back, and that
// the page only ever starts the light probe on its own. No browser, no network.
import "./rules.mjs";
import fs from "node:fs";
globalThis.location = { origin: "https://crawlr.lol" };
globalThis.document = { addEventListener() {} };
const J = "../../static/v2/js/";
const V = await import(J + "variants.js");
const { handleUsable, notSearchable } = await import(J + "core.js");
const { buildEvidence, ledgerTiers, isFinding, caseMarkdown } = await import(J + "evidence.js");
const { nameCase, nameBrief } = await import(J + "names.js");
const { parseCaseFile, buildCaseFile } = await import(J + "casefile.js");

let bad = 0, n = 0;
const ok = (cond, name) => { n++; if (!cond) { bad++; console.log("FAIL", name); } };
const eq = (a, b, name) => { n++; if (JSON.stringify(a) !== JSON.stringify(b)) { bad++; console.log("FAIL", name, "\n   got ", JSON.stringify(a), "\n   want", JSON.stringify(b)); } };
const read = (p) => fs.readFileSync(new URL(p, import.meta.url), "utf8");
const fx = JSON.parse(read("../fixtures/handle_variants.json"));
const names = JSON.parse(read("./fixtures/names.json"));

// ---- 1. the generator: the shared fixture -----------------------------------------------------
for (const c of [...fx.names, ...fx.texts]) {
  const got = V.spellings(c.in);
  eq(got.map((x) => x.value), c.spellings, `spellings of ${JSON.stringify(c.in)}`);
  ok(got.length <= V.MAX_SPELLINGS && got.every((x) => handleUsable(x.value) && !notSearchable(x.value) && Object.hasOwn(V.SPELLING_WORD, x.pattern)), `every spelling of ${JSON.stringify(c.in)} is a searchable handle with a known pattern`);
}
ok(fx.names.length >= 8 && fx.texts.length >= 6, "the fixture covers names and other text");
eq(V.spellings("Err 0ric").map((x) => x.value), ["err0ric", "err.0ric", "err_0ric", "err-0ric", "e0ric", "err0"], "joined, dot, underscore, hyphen, first letter + last word, capped at six");
eq([V.spellings("err0ric"), V.spellings(""), V.spellings("   "), V.spellings("! ?")], [[], [], [], []], "one word, or no letters, has no spellings");

// ---- 2. which handles a case checks on its own ------------------------------------------------
{
  const server = [{ value: "janed", pattern: "givenf" }, { value: "doejane", pattern: "familygiven" }, { value: "jane-doe", pattern: "given-family" }, { value: "janedoe", pattern: "givenfamily" }, { value: "jane.doe", pattern: "given.family" },
    { value: "jane_doe", pattern: "given_family" }, { value: "jdoe", pattern: "gfamily" }, { value: "doe.jane", pattern: "family.given" }, { value: "bad handle", pattern: "givenfamily" }, { value: "x", pattern: "nonsense" }, null, "janedoe"];
  eq(V.pickHandles(server).map((x) => x.value), fx.names.find((c) => c.in === "Jane Doe").spellings, "a name's picks are the page's six, in the page's order, whatever order the answer has");
  eq(V.pickHandles(null), [], "no answer, no picks");
  eq(V.caseSpellings("name", "Jane Doe", server).length, 6, "a name case checks its picks");
  eq(V.caseSpellings("username", "Err 0ric").map((x) => x.value)[0], "err0ric", "text with a space typed as a username checks its spellings");
  eq([V.caseSpellings("username", "err0ric"), V.caseSpellings("username", "err0ric!"), V.caseSpellings("email", "a b@example.com"), V.caseSpellings("phone", "202 555 0100"), V.caseSpellings("hash", "a b")], [[], [], [], [], []], "a usable handle, a handle with odd characters and every other type check nothing");
}

// ---- 3. the stored checks: bounded, and nothing of a profile ----------------------------------
const spell = V.spellings("Err 0ric");
{
  const raw = {
    err0ric: { variant: "err0ric", checked_at: 5, sources: { GitHub: "found", Reddit: "not_found", X: "blocked", Discord: "taken", Evil: "found", Bluesky: "weird" }, profiles: [{ site: "GitHub", name: "Somebody", bio: "text", thumb: "data:image/png;base64,AAAA" }], probe: { profiles: [{ name: "x" }] } },
    "err.0ric": { checked_at: -1, error: { error: "  rate   limited ".repeat(40), error_code: "rate_limited", extra: 1 } },
    err_0ric: { sources: { GitHub: "not_found" } }, "err-0ric": "nope", e0ric: { sources: {} }, zzz: { sources: { GitHub: "found" } }, __proto__: { sources: { GitHub: "found" } },
  };
  const got = V.readSpellingChecks(raw, spell);
  eq(Object.keys(got), ["err0ric", "err.0ric", "err_0ric"], "only the handles this case checks, and only entries that read");
  eq(got.err0ric, { variant: "err0ric", checked_at: 5, sources: { GitHub: "found", X: "blocked", Reddit: "not_found", Discord: "taken" } }, "known sites and states only: no profile, name, bio or picture is kept");
  ok(got["err.0ric"].error.error.length <= 200 && got["err.0ric"].error.error_code === "rate_limited" && got["err.0ric"].checked_at === 0 && Object.keys(got["err.0ric"].error).length === 2, "a failed check keeps a clipped sentence and a code");
  eq([V.readSpellingChecks(null, spell), V.readSpellingChecks([], spell), V.readSpellingChecks(raw, [])], [{}, {}, {}], "anything else reads as no checks");
  const probe = { username: "err0ric", sources: { GitHub: "found", Reddit: "not_found", Discord: "taken" }, profiles: [{ site: "GitHub", state: "found", name: "Somebody", bio: "hello" }] };
  eq(V.checkFromProbe(probe, "err0ric", 7), { variant: "err0ric", checked_at: 7, sources: { GitHub: "found", Reddit: "not_found", Discord: "taken" } }, "a probe answer is stored as states only");
  eq(V.checkFromProbe({ sources: { GitHub: "found" }, profiles: [] }, "err0ric", 7).sources, { GitHub: "unknown" }, "a 'found' with no profile behind it is unknown, not found");
  eq([V.checkFromProbe(null, "err0ric"), V.checkFromProbe(probe, "err 0ric"), V.checkFromProbe({ sources: {} }, "err0ric")], [null, null, null], "an answer that cannot be read is no check");
  eq(V.checkFailed("err0ric", { status: 429, detail: "Slow down." }, 9), { variant: "err0ric", checked_at: 9, error: { error: "Slow down.", error_code: "rate_limited" } }, "a refused request is a failed check, said as that");
}

// ---- 4. what a row says: exists, none, unknown and failed are four states ----------------------
{
  const L = (sources) => V.checkLine({ variant: "x", sources });
  const a = L({ GitHub: "found", Reddit: "not_found", Discord: "taken", X: "blocked" });
  ok(a.state === "exists" && a.text === "An account with this handle exists on GitHub and Discord. 1 site could not be checked, so that one is unknown, not absent.", "exists, with the site that could not be checked said");
  ok(L({ GitHub: "found" }).text === "An account with this handle exists on GitHub.", "one site");
  const b = L({ GitHub: "not_found", Reddit: "not_found", X: "blocked", TikTok: "rate_limited", Facebook: "not_asked" });
  ok(b.state === "none" && b.text === "No account with this handle on the 2 sites that answered. 2 sites could not be checked, so those are unknown, not absent.", "not found is about the sites that answered, and a blocked site is not one of them");
  ok(L({ GitHub: "not_found" }).text === "No account with this handle on the 1 site that answered.", "a clean negative");
  const c = L({ GitHub: "blocked", X: "failed", Reddit: "unknown" });
  ok(c.state === "unknown" && /unknown/.test(c.text) && !/No account/.test(c.text), "every site down is unknown, never 'not found'");
  const d = V.checkLine({ variant: "x", error: { error: "Too many requests.", error_code: "rate_limited" } });
  ok(d.state === "failed" && d.text === "Could not be checked: Too many requests.", "a failed check is failed");
  eq(V.checkLine(undefined), { state: "", text: "" }, "an unchecked spelling says nothing");
  ok(V.checkLog("err0ric", { sources: { GitHub: "found" } }) === "Handle check · err0ric · exists on GitHub" && /no account found$/.test(V.checkLog("x", { sources: { GitHub: "not_found" } })) && /could not tell$/.test(V.checkLog("x", { sources: { GitHub: "blocked" } })) && /failed$/.test(V.checkLog("x", { error: { error: "e" } })), "the run log row, one per spelling");
  const sum = V.checksSummary(spell, { err0ric: { sources: { GitHub: "found" } }, "err.0ric": { sources: { GitHub: "not_found" } }, err_0ric: { sources: { GitHub: "not_found" } }, "err-0ric": { error: { error: "e" } } });
  ok(sum === "4 spellings checked on GitHub, the major platforms and Bluesky: 1 exists on at least one site, 2 were not found, 1 could not be checked. An account that exists is not shown to be this person's. The full search of a spelling starts with the button on its row.", "the group's first line counts the three outcomes apart and says whose the account is not");
  eq(V.checksSummary(spell, {}), "", "nothing checked, nothing said");
}

// ---- 5. text with a space, typed as a username: a case of spellings ---------------------------
{
  const checks = { err0ric: { variant: "err0ric", checked_at: 5, sources: { GitHub: "found", Reddit: "not_found" } }, "err.0ric": { variant: "err.0ric", checked_at: 5, sources: { GitHub: "not_found" } } };
  const e0 = buildEvidence({}, "Err 0ric", "username"), e1 = buildEvidence({ handleChecks: checks }, "Err 0ric", "username");
  const rows = (e) => e.items.filter((i) => i.tier === "handles");
  eq(rows(e0).map((i) => i.what), spell.map((x) => x.value), "the spellings are the rows of the case, before anything is checked");
  ok(rows(e0).every((i) => i.action.label === "Full search" && i.action.pivot === "investigate" && i.action.type === "username" && i.action.value === i.what && i.url === "" && i.link_kind === "none" && !i.check), "each row's button is the full search of that spelling, and a row links nowhere");
  ok(rows(e1)[0].check === "exists" && rows(e1)[0].meta === "first and last word joined · An account with this handle exists on GitHub." && rows(e1)[1].check === "none" && !rows(e1)[2].check, "a checked row says what the check found");
  ok(e1.items.every((i) => i.tier === "handles") && !e1.items.some(isFinding) && e1.facts.length === 0, "an account that exists is not a finding, not a fact and not a profile of this case");
  ok(!JSON.stringify(e1).includes("github.com"), "no profile address is built from a spelling");
  const t0 = ledgerTiers("Err 0ric", "username", {}), t1 = ledgerTiers("Err 0ric", "username", { handleChecks: checks });
  ok(t0.length === 1 && t0[0].id === "handles" && t0[0].title === "Spellings to try" && /Nothing has been checked/.test(t0[0].blurb) && t0[0].open, "one group, and it says nothing was checked while that is true");
  ok(/^2 spellings checked/.test(t1[0].blurb) && !/Nothing has been checked/.test(t1[0].blurb) && t1[0].checked === true, "and what was checked once it was");
  ok(ledgerTiers("err0ric", "username", {}).length > 4 && !ledgerTiers("err0ric", "username", {}).some((t) => t.id === "handles"), "an ordinary username case has its own groups and no spellings");
  ok(!buildEvidence({ handleChecks: { err0ric: checks.err0ric } }, "err0ric", "username").items.some((i) => i.check || i.tier === "handles"), "checks stored with a case that has no spellings are not shown");
  const md = caseMarkdown({ collected: { handleChecks: checks }, target: "Err 0ric", type: "username" });
  ok(/## Spellings to try \(6\)/.test(md) && /_2 spellings checked/.test(md) && /err0ric · first and last word joined · An account with this handle exists on GitHub\./.test(md), "the export carries the group, its first line and each row's answer");
}

// ---- 6. a name case: the handles built from the name carry their checks ------------------------
{
  const k = structuredClone(names.cases.find((c) => c.type === "name" && nameCase(c.collected, c.target).handles.length >= 3));
  ok(!!k, "the recorded name cases include one with handles");
  const hs = nameCase(k.collected, k.target).handles, picks = V.pickHandles(hs);
  ok(picks.length >= 1 && picks.length <= 6, "its picks");
  const before = buildEvidence(k.collected, k.target, "name").items.filter((i) => i.tier === "handles");
  k.collected.handleChecks = { [picks[0].value]: { variant: picks[0].value, checked_at: 3, sources: { GitHub: "found" } }, notapick: { sources: { GitHub: "found" } } };
  const after = buildEvidence(k.collected, k.target, "name").items.filter((i) => i.tier === "handles");
  eq(after.map((i) => i.what), before.map((i) => i.what), "the same rows, in the same order");
  const row = after.find((i) => i.what === picks[0].value);
  ok(row.check === "exists" && row.meta.endsWith("An account with this handle exists on GitHub.") && row.action.label === "Investigate this" && row.action.value === row.what, "the checked one says so and keeps its full-search button");
  ok(after.filter((i) => i.check).length === 1, "an entry for a handle the case does not check is ignored");
  const tier = ledgerTiers(k.target, "name", k.collected).find((t) => t.id === "handles");
  ok(/^1 spelling checked/.test(tier.blurb) && tier.checked === true, "the group's first line stops saying nothing was checked");
  ok(/Nothing has been checked/.test(ledgerTiers(k.target, "name", {}).find((t) => t.id === "handles").blurb), "and still says it for a case with no checks");
  ok(!nameBrief(k.collected, k.target).some((r) => /Nothing has been checked/.test(r.text)), "the brief does not say nothing was checked either");
}

// ---- 7. a case file: only what this case would check, in the bounded shape --------------------
{
  const hostile = { err0ric: { sources: { GitHub: "found", Evil: "found" }, profiles: [{ name: "<img src=x>" }], checked_at: 1 }, other: { sources: { GitHub: "found" } }, "err.0ric": { error: { error: "<b>x</b>", error_code: "e" } } };
  const f = parseCaseFile(JSON.stringify({ ...buildCaseFile({ mode: "investigate", target: "Err 0ric", type: "username", ran: 1700000000000, collected: {} }), collected: { handleChecks: hostile } }));
  ok(f.ok, "a case of spellings opens from a file");
  eq(Object.keys(f.entry.results.handleChecks), ["err0ric", "err.0ric"], "only this case's spellings are kept");
  eq(f.entry.results.handleChecks.err0ric, { variant: "err0ric", checked_at: 1, sources: { GitHub: "found" } }, "in the bounded shape");
  const g = parseCaseFile(JSON.stringify({ ...buildCaseFile({ mode: "investigate", target: "samexample", type: "username", ran: 1700000000000, collected: { github: { found: false } } }), collected: { github: { found: false }, handleChecks: hostile } }));
  ok(g.ok && !("handleChecks" in g.entry.results), "a case with no spellings keeps none from a file");
}

// ---- 8. the page: six light checks on their own, the full search on a click -------------------
{
  const inv = read(J + "investigate.js"), ev = read(J + "evidence.js");
  const fn = inv.slice(inv.indexOf("async function runSpellings("), inv.indexOf("async function runSource("));
  ok(fn.length > 200 && /list\.slice\(0, 6\)/.test(fn) && (fn.match(/\/api\/recon\/[a-z-]+/g) || []).join() === "/api/recon/handle-probe", "runSpellings asks the light probe and nothing else, for at most six handles");
  ok(!/sherlock|maigret|adult/i.test(fn), "it never starts Sherlock, Maigret or the adult pass");
  ok(/await Promise\.all\(\[one\(\), one\(\)\]\)/.test(fn), "two at a time");
  ok(/state\.cancelled/.test(fn) && /state\.controller\?\.signal/.test(fn), "and it stops when the run is cancelled");
  ok((inv.match(/runSpellings\(/g) || []).length === 3, "it is started in two places: a name case and text with a space");
  ok(/if \(spelled\.length\) await runSpellings\(spelled\);/.test(inv) && /await runSpellings\(caseSpellings\(type, target, c\.nameResult\.handles\)\)/.test(inv), "with the case's own spellings");
  ok(/refused\.offers\.filter\(\(o\) => o\.type !== "username"\)/.test(inv), "the single joined-handle button gives way to the rows");
  ok(/"handleChecks", \.\.\.CASEWORK_KEYS/.test(inv), "the checks are not counted as a source answer");
  ok(/label: "Full search", pivot: "investigate"/.test(ev), "the full search is the row's button");
}

// The case's head line counts the spellings that could not be checked apart from the rest.
{
  const src = fs.readFileSync(new URL("../../static/v2/js/investigate.js", import.meta.url), "utf8");
  ok(/bad = spelled\.filter\(\(i\) => i\.check === "failed" \|\| i\.check === "unknown"\)\.length/.test(src) && /\$\{bad \? ` · \$\{bad\} could not be checked` : ""\}/.test(src), "the head line says how many spellings could not be checked");
}

console.log(bad ? `${bad} of ${n} failed` : `all ${n} spelling checks pass`);
if (bad) process.exit(1);
