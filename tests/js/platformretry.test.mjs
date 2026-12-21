// A profile read on an earlier run and blocked on this one, and one platform asked again.
import "./rules.mjs";
globalThis.location = { origin: "https://crawlr.lol" };
globalThis.document = { addEventListener() {} };
globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
const J = "../../static/v2/js/";
const { carryEarlierReads, mergePlatformRetry } = await import(J + "deep.js");
const { buildEvidence, isFinding, storedCase } = await import(J + "evidence.js");
const { evSrc } = await import(J + "workbench.js");
let bad = 0, n = 0;
const ok = (c, name) => { n++; if (!c) { bad++; console.log("FAIL", name); } };
const H = "samexample", TS = Date.parse("2026-12-19T10:00:00Z");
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

console.log(bad ? `${bad} of ${n} platform retry checks failed` : `${n}/${n} platform retry checks passed`);
process.exit(bad ? 1 : 0);
