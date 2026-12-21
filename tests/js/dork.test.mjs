// The Dorks tool's query. Run: node tests/js/dork.test.mjs
import fs from "node:fs";
const { dorkQuery } = await import("../../static/v2/js/dork.js");

let wrong = 0;
const cases = [
  // A handle on its own: one plain word stays bare, anything else is one exact phrase.
  [{ handle: "Err0ric" }, "Err0ric"],
  [{ handle: "jane.doe_1-x" }, "jane.doe_1-x"],
  [{ handle: "Jane Doe" }, '"Jane Doe"'],
  [{ handle: "  Jane   Doe  " }, '"Jane Doe"'],
  [{ handle: "@Err0ric" }, "Err0ric"],
  [{ handle: "@Jane Doe" }, '"Jane Doe"'],
  [{ handle: "jane+doe" }, '"jane+doe"'],
  [{ handle: "jane:doe" }, '"jane:doe"'],
  [{ handle: "-jane" }, '"-jane"'],                       // a leading minus would exclude the word
  [{ handle: "site:example.com" }, '"site:example.com"'],  // never an operator
  [{ handle: "jane OR doe" }, '"jane OR doe"'],
  [{ handle: 'ja"ne do"e' }, '"jane doe"'],
  [{ handle: "“Jane Doe”" }, '"Jane Doe"'],
  // With a name it was always quoted, and still is.
  [{ name: "Jane Doe", handle: "jdoe" }, '("jdoe" OR "Jane Doe")'],
  [{ name: "Jane Doe", handle: "Jane D" }, '("Jane D" OR "Jane Doe")'],
  [{ name: "Jane Doe" }, '"Jane Doe"'],
  // The other fields, unchanged.
  [{ handle: "jdoe", location: "Portland, OR", employer: "Acme Corp", email: "jane@example.com" }, 'jdoe "Portland, OR" "Acme Corp" "jane@example.com"'],
  [{ handle: "Jane Doe", keywords: "resume" }, '"Jane Doe" "resume"'],
  [{ handle: "jdoe", keywords: "resume, conference talk ,, podcast" }, 'jdoe ("resume" OR "conference talk" OR "podcast")'],
  [{ handle: "jdoe", sites: ["github.com"] }, "jdoe site:github.com"],
  [{ handle: "Jane Doe", sites: ["github.com", "filetype:pdf"] }, '"Jane Doe" (site:github.com OR filetype:pdf)'],
  // Nothing to search.
  [{}, ""], [{ handle: "   " }, ""], [{ handle: "@" }, ""], [{ handle: '""' }, ""], [{ keywords: " , " }, ""], [undefined, ""],
];
for (const [fields, want] of cases) {
  const got = dorkQuery(fields);
  if (got !== want) { wrong++; console.log("FAIL", JSON.stringify(fields), "->", got, "expected", want); }
}
// Quotes always pair, whatever is typed.
for (const typed of ['a"b"c d', '"', 'x " y', "“a b"]) {
  const n = (dorkQuery({ handle: typed, name: typed, keywords: typed }).match(/"/g) || []).length;
  if (n % 2) { wrong++; console.log("FAIL unbalanced quotes for", typed); }
}
// Searches for one handle on the sites that turn a server away, and on link-in-bio hosts.
{
  const { handleDorks, HOSTILE_SITES, LINK_PAGE_HOSTS } = await import("../../static/v2/js/dork.js");
  const check = (cond, name) => { if (!cond) { wrong++; console.log("FAIL", name); } };
  const all = handleDorks("@samexample");
  check(all.map((d) => d.id).join() === "site:LinkedIn,site:Instagram,site:Facebook,site:X,link-pages", "one search per site, then the link pages");
  check(all[0].query === '"samexample" site:linkedin.com/in' && all[3].query === '"samexample" (site:x.com OR site:twitter.com)' && all[4].query === `"samexample" (${LINK_PAGE_HOSTS.map((h) => `site:${h}`).join(" OR ")})`, "the handle is an exact phrase and the hosts are joined with OR");
  check(handleDorks("sam", { sites: ["X", "Nowhere"], linkPages: false }).map((d) => d.id).join() === "site:X" && handleDorks("", {}).length === 0 && handleDorks('"', {}).length === 0 && handleDorks(null).length === 0, "only the sites asked for, and nothing for an empty handle");
  check(handleDorks('sam" OR site:evil.example "x').every((d) => (d.query.match(/"/g) || []).length === 2 && d.query.startsWith('"sam OR site:evil.example x" ')), "a quote in the handle cannot end the phrase");
  check(Object.keys(HOSTILE_SITES).join() === "LinkedIn,Instagram,Facebook,X" && LINK_PAGE_HOSTS.includes("linktr.ee") && !LINK_PAGE_HOSTS.includes("bento.me") && !LINK_PAGE_HOSTS.some((h) => /allmylinks|onlyfans|fansly/.test(h)) && all.every((d) => !/https?:/.test(d.query)), "bento.me is gone, no adult hub is searched in an ordinary case, and a search is text, never an address");
}
// The page builds its query here and nowhere else.
const tools = fs.readFileSync(new URL("../../static/v2/js/tools.js", import.meta.url), "utf8");
if (!/const query = dorkQuery\(\{ name: v\("#dkName"\), handle: v\("#dkHandle"\)/.test(tools) || /parts\.push\(user\)/.test(tools)) { wrong++; console.log("FAIL the Dorks tool does not use dorkQuery"); }

console.log(wrong ? `${wrong} failed` : `dork query: ${cases.length} cases pass`);
if (wrong) process.exit(1);
