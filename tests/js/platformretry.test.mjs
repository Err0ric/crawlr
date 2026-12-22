// A profile read on an earlier run and blocked on this one, and one platform asked again.
import "./rules.mjs";
globalThis.location = { origin: "https://crawlr.lol" };
globalThis.document = { addEventListener() {} };
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
const J = "../../static/v2/js/";
const { carryEarlierReads, carrySource, EARLIER_MAX_DAYS, linkHubPages, markLastRead, ownRuns, mergePlatformRetry } = await import(J + "deep.js");
const { buildEvidence, isFinding, storedCase } = await import(J + "evidence.js");
const { evSrc } = await import(J + "workbench.js");
let bad = 0, n = 0;
const ok = (c, name) => { n++; if (!c) { bad++; console.log("FAIL", name); } };
const H = "samexample", TS = Date.parse("2026-12-19T10:00:00Z");
Date.now = () => TS + 2 * 86400000;     // a fixed "today": a reading is kept for a limited time
const found = { platform: "Instagram", url: "https://www.instagram.com/samexample/", state: "found", found: true, evidence: "profile page names @samexample", display_name: "Sam Example", bio: "Illustrator. linktr.ee/samexample", links: [] };
const wall = { platform: "Instagram", url: "https://www.instagram.com/samexample/", state: "blocked", found: null, evidence: "login wall", display_name: "" };
const x = { platform: "X (Twitter)", url: "https://x.com/samexample", state: "found", found: true, evidence: "profile page links to itself", display_name: "Sam" };
const before = { username: H, results: [found, x] }, now = { username: H, results: [wall, x] };

const kept = carryEarlierReads(now, before, TS), ig = kept.results[0];
ok(ig.state === "found" && ig.earlier_at === TS && ig.now_state === "blocked" && ig.now_evidence === "login wall" && ig.bio === found.bio && kept.results[1] === x && now.results[0] === wall, "a profile the last run read and this run was blocked from keeps the earlier reading, marked, and nothing else changes");
ok(carryEarlierReads({ results: [{ ...wall, state: "not_found" }] }, before, TS).results[0].state === "not_found", "a no such account on this run is never overridden");
ok(carryEarlierReads({ results: [{ ...wall, state: "unknown" }] }, before, TS).results[0].now_state === "unknown" && carryEarlierReads(now, { results: [{ ...found, url: "https://www.instagram.com/other/" }] }, TS) === now && carryEarlierReads(now, { results: [wall] }, TS) === now && carryEarlierReads(now, null, TS) === now && carryEarlierReads(now, before, NaN) === now && carryEarlierReads(null, before, TS) === null, "only the same address, read before, with a known time, is carried");
const twice = carryEarlierReads(now, kept, TS + 86400000);
ok(twice.results[0].earlier_at === TS, "carried again on a later run, the reading keeps the day it was really read");

const evNow = buildEvidence({ platformCheck: now }, H, "username"), evKept = buildEvidence({ platformCheck: kept }, H, "username");
const r0 = evNow.items.find((i) => i.key === "acct:instagram"), r1 = evKept.items.find((i) => i.key === "acct:instagram");
ok(r0 && r0.tier === "unverified" && /Blocked by site \(login wall\)/.test(r0.meta) && r0.pcRetry === "Instagram", "a row the site blocked stays unverified, says so, and can ask the site again");
ok(r1 && isFinding(r1) && r1.tier !== "unverified" && r1.tier === buildEvidence({ platformCheck: before }, H, "username").items.find((i) => i.key === "acct:instagram").tier && /^read on 2026-12-19, and the site blocked the check on this run, so this is the earlier reading · /.test(r1.meta) && r1.pcRetry === "Instagram" && r1.earlier.day === "2026-12-19", "with the earlier reading kept the row is a finding again, and its first words say when it was read and that the site blocked this run");
ok(!evKept.items.find((i) => i.key === "acct:x").pcRetry && !evKept.items.find((i) => i.key === "acct:x").earlier, "a row the site answered offers nothing and says nothing more");
const st = storedCase({ platformCheck: kept }).platformCheck.results[0];
ok(st.earlier_at === TS && st.now_state === "blocked", "the mark is stored with the case");
ok(/data-pc-retry="acct:instagram"[^>]*>Try again/.test(evSrc({ ...r1, pcRetryOn: true })) && !/data-pc-retry/.test(evSrc(r1)) && /aria-disabled="true"/.test(evSrc({ ...r1, pcRetryOn: true, pcBusy: true })), "the button is drawn only where the page can ask, and is disabled while asking");

// asked again
const T2 = TS + 5000;
const good = mergePlatformRetry(kept, { results: [{ ...found, bio: "New bio" }] }, T2).results[0];
ok(good.state === "found" && !good.earlier_at && !good.now_state && good.bio === "New bio" && good.retried_at === T2, "a retry that reads the profile replaces the earlier reading with today's");
const still = mergePlatformRetry(kept, { results: [wall] }, T2).results[0];
ok(still.state === "found" && still.earlier_at === TS && still.now_state === "blocked" && still.bio === found.bio, "a retry that is blocked again keeps the earlier reading");
ok(mergePlatformRetry(now, { results: [found] }, T2).results[0].state === "found" && mergePlatformRetry(now, { results: [{ ...wall, state: "not_found" }] }, T2).results[0].state === "not_found" && mergePlatformRetry(kept, { results: [{ ...wall, state: "not_found" }] }, T2).results[0].state === "not_found", "any real answer replaces the row, a no such account included");
ok(mergePlatformRetry(now, { results: [{ ...found, platform: "TikTok" }] }, T2) === now && mergePlatformRetry(now, null, T2) === now && mergePlatformRetry(now, { results: [] }, T2) === now && mergePlatformRetry(null, { results: [found] }, T2) === null, "an answer for another platform, or none, changes nothing");

// how long, from where, and against what a reading is kept
const DAY = 86400000;
ok(carryEarlierReads(now, before, TS, TS + EARLIER_MAX_DAYS * DAY).results[0].state === "found" && carryEarlierReads(now, before, TS, TS + EARLIER_MAX_DAYS * DAY + 1) === now && carryEarlierReads(now, kept, TS + 40 * DAY, TS + 41 * DAY) === now, "a reading is kept for a limited time after the day it was read, however many runs carried it");
const echo = { ...wall, state: "unknown", echoes: true };
ok(carryEarlierReads({ results: [echo] }, before, TS).results[0] === echo && mergePlatformRetry(kept, { results: [echo] }, T2).results[0].state === "unknown", "where the site names any handle it is asked about, an earlier found is not brought back");
ok(carryEarlierReads(now, { results: [{ ...found, retried_at: TS + DAY }] }, TS).results[0].earlier_at === TS + DAY, "a reading made by asking again is dated the day it was asked again");
const run = (o) => ({ type: "INVESTIGATE", v2: true, target: H, ...o }), file = run({ imported: TS, id: "file" }), mine = run({ id: "mine", target: "SamExample" });
ok(carrySource([file, run({ target: "other" }), { ...mine, v2: false }, mine], H) === mine && carrySource([file], H) === null && carrySource(null, H) === null, "a reading comes only from a run of this target made in this browser, never from an opened case file");
const fact = (pc) => buildEvidence({ github: { found: true, username: H, profile_url: `https://github.com/${H}`, name: "Sam Example", bio: "linktr.ee/samexample" }, platformCheck: pc }, H, "username").facts.map((f) => `${f.source} ${JSON.stringify(f.how || "")}`).join("\n");
ok(/Instagram \(read 2026-12-19\)/.test(fact(kept)) && !/\(read /.test(fact(before)), "a fact that rests on an earlier reading names the day beside its source");
const li = (o) => buildEvidence({ platformCheck: { results: [{ platform: "LinkedIn", url: `https://www.linkedin.com/in/${H}`, state: "blocked", evidence: "x", ...o }] } }, H, "username").items.find((i) => i.key === "acct:linkedin");
ok(li({}).pcRetry === "LinkedIn" && li({ asked: false }) && !li({ asked: false }).pcRetry, "a site the check never asks is listed without a Try again");

// a page the site calls unavailable: the row stays only with another sign that the account exists
const { rowCertainty } = await import(J + "present.js");
const goneRow = { platform: "Instagram", url: found.url, state: "not_found", found: false, evidence: "Instagram's page-not-available page", display_name: "" }, gone = { results: [goneRow] };
const igOf = (c) => buildEvidence(c, H, "username"), igRow = (c) => igOf(c).items.find((i) => i.key === "acct:instagram");
const GH = { found: true, username: H, profile_url: `https://github.com/${H}`, name: "Sam Example", bio: "dev" };
const old1 = run({ timestamp: TS - 3 * DAY, results: { platformCheck: { results: [found] } } }), missed = run({ timestamp: TS, results: { platformCheck: gone } });
const day = markLastRead(gone, ownRuns([missed, old1], H));
ok(day.results[0].state === "not_found" && day.results[0].last_read_at === TS - 3 * DAY && !day.results[0].bio && !day.results[0].display_name, "not found stays not found: only the day an earlier run read it is added, also past a run that missed it");
ok(markLastRead(gone, ownRuns([missed, { ...old1, imported: 1 }], H)) === gone && markLastRead(gone, ownRuns([{ ...old1, timestamp: TS - 60 * DAY }], H)) === gone && markLastRead(gone, []) === gone && markLastRead(null, []) === null, "a day from an opened case file, or from long ago, is not used");
const seen = igRow({ github: GH, platformCheck: day });
ok(seen && seen.tier === "unverified" && /^read on 2026-12-16 · The site says this page is not available/.test(seen.meta) && seen.pcRetry === "Instagram" && rowCertainty(seen).word === "Page unavailable" && rowCertainty(seen).line === "dashed" && !igOf({ github: GH, platformCheck: day }).facts.some((f) => /Instagram/.test(f.source)), "a page a recent run read keeps its row, unverified and dashed, with Try again, and gives no fact");
ok(!igRow({ github: GH, platformCheck: gone }), "with no other sign of the account there is no row");
for (const [name, gh] of [["written in the bio", { ...GH, bio: `ig: instagram.com/${H}` }], ["as the website", { ...GH, blog: `https://instagram.com/${H}/` }]]) {
  const own = igRow({ github: gh, platformCheck: gone });
  ok(own && own.tier === "linked" && /^linked from this person's own GitHub profile · The site says/.test(own.meta) && own.url === found.url && rowCertainty(own).line === "dashed", `an address the person's own profile links to is Linked and still says the page was not read (${name})`);
}
ok(!igRow({ github: { ...GH, bio: `instagram.com/${H}.other and instagram.com/${H}2` }, platformCheck: gone }), "a longer handle in the bio is another account");
ok(!igRow({ github: GH, profiles: { profiles: [{ source: "keybase", site: "Keybase", handle: H, url: `https://keybase.io/${H}`, state: "found", display_name: "Bob Marsh", bio: "", links: [found.url], accounts: [] }], sources: {} }, platformCheck: gone }), "a link on a different person's profile keeps no row");
ok(mergePlatformRetry(kept, { results: [goneRow] }, T2).results[0].last_read_at === TS && mergePlatformRetry({ results: day.results }, { results: [goneRow] }, T2).results[0].last_read_at === TS - 3 * DAY && !mergePlatformRetry({ results: [wall] }, { results: [goneRow] }, T2).results[0].last_read_at, "asking again and getting the same answer keeps the day it was last read");

// the link pages read again for other links: those under the handle, then those a bio named
const lpage = (source, site, handle, url) => ({ source, site, handle, url, state: "found", display_name: "Sam", bio: "", links: ["https://example.net/a"], accounts: [] });
const own = lpage("linktree", "Linktree", H, `https://linktr.ee/${H}`), named = lpage("beacons", "Beacons", "sam.draws", "https://beacons.ai/sam.draws");
const pages = linkHubPages({ profiles: { profiles: [own], sources: {} }, linkPages: { pages: [{ url: named.url, source: "beacons", site: "Beacons", handle: "sam.draws", state: "found", profile: named }, { url: "https://linktr.ee/gone", source: "linktree", site: "Linktree", handle: "gone", state: "not_found" }] } });
ok(pages.length === 2 && /linktr\.ee\/samexample/.test(pages[0]) && /beacons\.ai\/sam\.draws/.test(pages[1]) && linkHubPages({}).length === 0 && linkHubPages(null).length === 0, "a link page a bio named is read again too, and one that was not found is not");

console.log(bad ? `${bad} of ${n} platform retry checks failed` : `${n}/${n} platform retry checks passed`);
process.exit(bad ? 1 : 0);
