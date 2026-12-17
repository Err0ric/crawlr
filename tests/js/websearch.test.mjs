// The web search panel of a name case (static/v2/js/websearch.js) and its link kind.
// Run: node tests/js/websearch.test.mjs
import fs from "node:fs";
globalThis.location = { origin: "https://crawlr.lol" };
const W = await import("../../static/v2/js/websearch.js");
const L = await import("../../static/v2/js/links.js");
const N = await import("../../static/v2/js/names.js");
const read = (p) => fs.readFileSync(new URL(p, import.meta.url), "utf8");
let n = 0, bad = 0;
const ok = (cond, name, extra = "") => { n++; if (!cond) { bad++; console.log("FAIL", name, extra); } };

const NAME = "Sam Example";
const row = (url, title = "", snippet = "", broker = false) => ({ url, host: "ignored.example", title, snippet, broker });
const answer = (results, more = {}) => ({ name: NAME, sent: [], state: results.length ? "ok" : "none", results, source: "Brave Search", requests: 1, ...more });
const good = answer([
  row("https://www.widgets.example/staff/sam-example", "Sam Example - Staff", "Sam Example leads the tools team."),
  row("https://github.com/samexample", "samexample (Sam Example)", "12 repositories"),
  row("https://www.truepeoplesearch.com/find/person/abc123", "Sam Example, Springfield", "must not be shown", true),
  row("https://samexample.example/", "", "The personal site of Sam Example."),
]);

// ---- the link kind ------------------------------------------------------------------------
{
  ok(L.LINK_KINDS.includes("web_result"), "web_result is a link kind");
  const l = L.webResultLink("https://www.widgets.example/staff/sam-example#bio");
  ok(l && l.url === "https://www.widgets.example/staff/sam-example" && l.link_kind === "web_result" && l.host === "widgets.example", "a page becomes a web_result link, without its fragment");
  ok(L.webResultLink("https://samexample.example/")?.url === "https://samexample.example/", "a homepage is a page here: a person's own site is one");
  ok(L.webResultLink("https://video.example/watch?v=abc123", { secrets: [NAME] })?.url === "https://video.example/watch?v=abc123", "a query that does not carry the name stays");
  for (const u of ["https://search.example/?q=Sam+Example", "https://search.example/find?name=sam%20example", "https://search.example/?q=SAM%20EXAMPLE&x=1"])
    ok(L.webResultLink(u, { secrets: [NAME] }) === null, "a result whose query carries the name is dropped", u);
  for (const u of ["http://example.com/a", "https://203.0.113.9/a", "https://[2001:db8::1]/a", "https://u:p@example.com/a", "https://u@example.com/a", "https://example.com:8443/a", "javascript:alert(1)", "data:text/html,x", "//example.com/a", "example.com/a", "https://localhost/a", "https://exa mple.com/a", `https://example.com/${"a".repeat(600)}`, "", null, 7, {}, ["https://example.com/a"]])
    ok(L.webResultLink(u) === null, "not a page", JSON.stringify(u)?.slice(0, 60));
}

// ---- the reader ---------------------------------------------------------------------------
{
  const r = W.readWeb(good, NAME);
  ok(r && !r.failed && r.results.length === 4 && r.results.every((x) => Object.keys(x).join() === "url,link_kind,host,title,snippet,broker" && x.link_kind === "web_result"), "a good answer is read, six fields a row");
  ok(r.results[0].host === "widgets.example" && r.results[1].host === "github.com", "the host is read from the address, not taken from the answer");
  ok(r.results[2].broker && r.results[2].snippet === "", "a people-search row carries no snippet even when the answer sends one");
  for (const junk of [null, 7, "x", [], {}, { results: [] }, { state: "maybe", results: [] }]) ok(W.readWeb(junk, NAME) === null, "not an answer", JSON.stringify(junk));
  ok(W.readWeb(answer([]), NAME).results.length === 0 && !W.readWeb(answer([]), NAME).failed, "none is an answer, and is not failed");

  const hostile = W.readWeb(answer([
    row("javascript:alert(1)", "x"), row("http://plain.example/a", "x"), row("https://203.0.113.9/a", "x"), row("https://u:p@a.example/", "x"),
    row("https://search.example/?q=sam+example", "x"), null, "text", { url: 7 },
    row("https://ok.example/page", "<img src=x onerror=alert(1)>", "<script>alert(1)</script>"),
    row("https://ok.example/page", "a repeat"),
  ], { state: "ok" }), NAME);
  ok(hostile.results.length === 1 && hostile.results[0].url === "https://ok.example/page", "an answer cannot put any other link on the page", JSON.stringify(hostile.results.map((x) => x.url)));
  ok(W.readWeb(answer(Array.from({ length: 60 }, (_, i) => row(`https://ok.example/p${i}`, "t"))), NAME).results.length === W.WEB_MAX_ROWS, "rows are capped");
  ok(W.readWeb(answer([row("https://ok.example/a", "t".repeat(900), "s".repeat(900))]), NAME).results[0].title.length === 160 && W.readWeb(answer([row("https://ok.example/a", "t", "s".repeat(900))]), NAME).results[0].snippet.length === 320, "title and snippet are capped");
  ok(JSON.stringify(W.readWeb(answer([row("https://ok.example/a", "t")], { sent: ["keyword", "location", "evil", 7] }), NAME).sent) === '["location","keyword"]', "only the three details can be named as sent");

  const failed = W.readWeb({ name: NAME, state: "failed", results: [row("https://ok.example/a", "t")], error: "Brave Search rejected the key. Check it in Settings.", error_code: "auth" }, NAME);
  ok(failed.failed && failed.auth && failed.results.length === 0 && /rejected the key/.test(failed.error), "a failed search carries its reason and no rows");
  ok(W.readWeb({ state: "failed" }, NAME).failed && W.readWeb({ state: "failed" }, NAME).error, "failed without a reason is still failed, with words");
}

// ---- the panel ----------------------------------------------------------------------------
{
  const panel = (o) => W.webPanel({ name: NAME, hasKey: true, ...o });
  ok(W.webPanel({ name: "" }) === "", "no name, no panel");
  const noKey = W.webPanel({ name: NAME, hasKey: false });
  ok(/data-open-settings/.test(noKey) && !/data-web-search/.test(noKey) && /your own Brave Search API key/.test(noKey), "without a key it offers Settings and no search");
  const idle = panel({ phase: "idle" });
  ok(/data-web-search/.test(idle) && /1 request on your key/.test(idle) && /go to Brave/.test(idle) && />Search the web</.test(idle), "idle: the button, the cost and where the name goes");
  ok(/disabled/.test(panel({ phase: "busy" })) && !/data-web-search/.test(panel({ phase: "busy" })), "busy: no second click");
  ok(!/data-web-search/.test(panel({ phase: "idle", used: W.WEB_CAP })) && /Reload it/.test(panel({ phase: "idle", used: W.WEB_CAP })), "the page stops at its cap");

  const done = panel({ phase: "done", result: W.readWeb(good, NAME) });
  ok((done.match(/data-web-row/g) || []).length === 4 && (done.match(/data-link-kind="web_result"/g) || []).length === 4, "four rows, each a web_result link");
  ok(/href="https:\/\/www\.widgets\.example\/staff\/sam-example"/.test(done) && /rel="noopener noreferrer nofollow"/.test(done), "a row links to the page, in a new tab, with no referrer");
  ok(/Sam Example leads the tools team\./.test(done) && !/must not be shown/.test(done) && done.includes(W.WEB_BROKER), "a snippet is shown, a people-search snippet is not");
  ok(/>samexample\.example</.test(done), "a row with no title is named by its host");
  ok((done.match(/data-pivot="investigate"/g) || []).length === 1 && /data-value="samexample"/.test(done) && /data-confirm-run="1"/.test(done), "a result that is a profile page offers its handle, on a click, and only that one");
  ok(done.includes(W.WEB_NOT_THEIRS) && done.includes(W.WEB_NOT_KEPT) && done.includes(W.WEB_NARROW) && />Search again</.test(done), "the caveats, the nudge to narrow, and search again");
  ok(!/<img|<script|onerror=|style=/.test(done), "no picture, no script, no inline style");
  ok(/4 pages for the exact name, in the order/.test(done), "the count and what was asked");

  const also = panel({ phase: "done", result: W.readWeb(good, NAME), known: ["github:samexample", "github:someone-else"] });
  ok((also.match(new RegExp(W.WEB_ALSO, "g")) || []).length === 1 && !done.includes(W.WEB_ALSO), "a result that is the page of a candidate account says so, and only that one");
  ok(/const known = nameCase\(state\.collected, state\.target\)\.people\.filter\(\(r\) => r\.kind === "account" && r\.profile !== "gone"\)/.test(read("../../static/v2/js/investigate.js")), "the page passes the accounts the directories returned");
  const narrowed = panel({ phase: "done", result: W.readWeb({ ...good, sent: ["location", "keyword"] }, NAME) });
  ok(/for the exact name with your location and keyword/.test(narrowed) && !narrowed.includes(W.WEB_NARROW), "it says which details went, and stops nudging");
  const none = panel({ phase: "done", result: W.readWeb(answer([], { sent: ["employer"] }), NAME) });
  ok(/listed no page for the exact name with your employer or school/.test(none) && /not the whole web/.test(none) && /Clear a detail/.test(none) && !/notice err/.test(none), "none is said as none, and is not an error");
  const failed = panel({ phase: "done", result: W.readWeb({ state: "failed", error: "Could not connect to the source.", error_code: "unreachable" }, NAME) });
  ok(/notice err/.test(failed) && /Not searched: Could not connect/.test(failed) && /says nothing about this name/.test(failed) && /data-web-search/.test(failed), "failed is said as unknown, with another try");
  const auth = panel({ phase: "done", result: W.readWeb({ state: "failed", error: "Brave Search rejected the key. Check it in Settings.", error_code: "auth" }, NAME) });
  ok(/data-open-settings/.test(auth) && !/data-web-search/.test(auth), "a rejected key points at Settings");

  const evil = panel({ phase: "done", result: W.readWeb(answer([row("https://ok.example/page", '<img src=x onerror=alert(1)>"', "<script>alert(1)</script>")]), NAME) });
  ok(!/<img|<script/.test(evil) && /&lt;img/.test(evil) && /&lt;script&gt;/.test(evil), "text from a result is written as text");
}

// ---- how it is wired ----------------------------------------------------------------------
{
  const inv = read("../../static/v2/js/investigate.js"), src = read("../../static/v2/js/websearch.js");
  ok(/const web = \{ name: "", phase: "idle", result: null, used: 0 \};/.test(inv) && !/state\.collected\.web\b|collected\.webSearch/.test(inv), "the rows live outside the case, so they are not saved, exported or given to the AI");
  ok(/post\("\/api\/recon\/web-search", \{ name, \.\.\.qualifiers\(\) \}, \{ "X-Brave-Key": key \}\)/.test(inv), "the key goes in a header, the name and details in the body");
  ok(/if \(e\.target\.closest\("\[data-web-search\]"\)\) runWebSearch\(\);/.test(inv) && (inv.match(/runWebSearch\(\)/g) || []).length === 2, "the search runs on a click and nowhere else");
  ok(/webHtml\(\) \+ socialHtml\(\)/.test(inv), "the panel is drawn with the name case's notices");
  ok(!/innerHTML|fetch\(|localStorage|sessionStorage/.test(src), "the panel file is pure: no DOM, no request, no storage");
  ok(!src.includes(String.fromCharCode(0x2014)) && !read("../../modules/web_search.py").includes(String.fromCharCode(0x2014)), "no em dash");
  ok(N.QUALIFIER_HINT === "Optional. They rank the people found. They leave CrawlR only when you run the web search or open a search link." && read("../../static/v2/index.html").includes(`id="qualHint">${N.QUALIFIER_HINT}<`), "the hint under the details says when they leave CrawlR");
  ok(read("../../static/v2/js/core.js").includes('id: "brave"'), "the key is the Brave Search key in Settings");
}

console.log(bad ? `${bad} of ${n} web search checks failed` : `all ${n} web search checks pass`);
if (bad) process.exit(1);
