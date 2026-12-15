// The social site search panel of a name case (static/v2/js/social.js).
// Run: node tests/js/social.test.mjs
import fs from "node:fs";
globalThis.location = { origin: "https://crawlr.lol" };
const S = await import("../../static/v2/js/social.js");
const read = (p) => fs.readFileSync(new URL(p, import.meta.url), "utf8");
let n = 0, bad = 0;
const ok = (cond, name, extra = "") => { n++; if (!cond) { bad++; console.log("FAIL", name, extra); } };

const row = (site, handle, url, title = "") => ({ site, handle, url, title });
const sitesOk = (over = {}) => Object.fromEntries(S.SOCIAL_SITES.map((s) => [s, over[s] || { state: "none" }]));
const answer = (profiles, over) => ({ name: "Sam Example", profiles, sites: sitesOk(over), source: "Brave Search", requests: 6 });
const good = answer([
  row("Instagram", "sam.example", "https://www.instagram.com/sam.example/", "Sam Example (@sam.example)"),
  row("X", "sam_ex", "https://x.com/sam_ex", "Sam Example / X"),
  row("LinkedIn", "sam-example-1a2b3c", "https://www.linkedin.com/in/sam-example-1a2b3c/", "Sam Example | LinkedIn"),
], { Instagram: { state: "ok", count: 1 }, X: { state: "ok", count: 1 }, LinkedIn: { state: "ok", count: 1 }, Reddit: { state: "failed", error: "Could not connect to the source.", error_code: "unreachable" } });

// ---- the reader ---------------------------------------------------------------------------
{
  const r = S.readSocial(good);
  ok(r && !r.failed && r.profiles.length === 3 && r.profiles.every((p) => Object.keys(p).join() === "site,handle,url,title"), "a good answer is read, four fields a row");
  ok(r.sites.Reddit.state === "failed" && r.sites.TikTok.state === "none" && r.sites.Instagram.state === "ok", "found, none and failed stay apart");
  for (const junk of [null, 7, "x", [], {}, { profiles: [] }, { sites: [] }]) ok(S.readSocial(junk) === null, "not an answer", JSON.stringify(junk));

  // An answer cannot put any other link on the page.
  const hostile = S.readSocial(answer([
    row("Instagram", "sam.example", "https://evil.example/sam.example"),
    row("Instagram", "sam.example", "javascript:alert(1)"),
    row("Instagram", "p", "https://www.instagram.com/p/abc/"),
    row("Instagram", "other", "https://www.instagram.com/sam.example/"),          // handle is not the address's
    row("X", "sam_ex", "https://www.instagram.com/sam_ex/"),                       // site is not the address's
    row("Instagram", "sam.example", "https://www.instagram.com/sam.example/?next=https://evil.example"),
    row("Instagram", "sam.example", "http://www.instagram.com/sam.example/"),
    row("Facebook", "sam", "https://www.facebook.com/sam"),
    row("Instagram", "ok_one", "https://www.instagram.com/ok_one/", '<img src=x onerror=1>  two\nlines ' + "x".repeat(300)),
    row("Instagram", "OK_ONE", "https://www.instagram.com/OK_ONE/"),
    { site: "Instagram" }, null, "x",
  ], { Instagram: { state: "ok" }, X: { state: "ok" } }));
  ok(hostile.profiles.length === 1 && hostile.profiles[0].handle === "ok_one", "only a profile address on the site it names is kept", JSON.stringify(hostile.profiles.map((p) => p.url)));
  ok(hostile.profiles[0].title.length === 120 && !/\n/.test(hostile.profiles[0].title), "a title is one line, cut to 120");
  ok(hostile.sites.X.state === "none", "a site that says ok with no usable row is 'none'");

  const mixed = S.readSocial(answer([row("TikTok", "sam.ex", "https://www.tiktok.com/@sam.ex")], { TikTok: { state: "failed", error: "x" } }));
  ok(mixed.profiles.length === 0 && mixed.sites.TikTok.state === "failed", "a row for a site that failed is not shown");
  const partial = S.readSocial({ profiles: [], sites: { Instagram: { state: "none" }, X: { state: "weird" } } });
  ok(partial.sites.X.state === "unasked" && partial.sites.Reddit.state === "unasked" && partial.sites.Instagram.state === "none", "a site the answer does not speak of is unasked, not empty");
  ok(S.readSocial({ profiles: [], sites: { __proto__: { Instagram: { state: "none" } } } }) === null, "inherited keys are not sites");

  const failed = S.readSocial({ name: "x", profiles: good.profiles, sites: {}, error: "Brave Search rejected the key. Check it in Settings.", error_code: "auth" });
  ok(failed.failed && failed.auth && failed.profiles.length === 0, "a failed answer carries no rows");
}

// ---- the summary ----------------------------------------------------------------------------
{
  const s = S.socialSummary(S.readSocial(good));
  ok(s === '3 profile pages on Instagram, X and LinkedIn. TikTok and YouTube answered and had no profile page with this name. Reddit could not be asked, so that one is unknown, not "nobody there".', "the summary keeps the three states apart", s);
  ok(S.socialSummary(S.readSocial(answer([]))) === "Instagram, X, TikTok, YouTube, Reddit and LinkedIn answered and had no profile page with this name.", "nothing found, everywhere");
  ok(S.socialSummary(null) === "" && S.socialSummary({ failed: true }) === "", "no summary for no answer");
}

// ---- the panel ------------------------------------------------------------------------------
{
  const P = (o) => S.socialPanel({ name: "Sam Example", ...o });
  ok(S.socialPanel({ name: "" }) === "", "no name, no panel");
  const noKey = P({ hasKey: false });
  ok(/needs your own Brave Search API key/.test(noKey) && /data-open-settings/.test(noKey) && !/data-social-search/.test(noKey), "without a key it offers Settings and no search");
  const idle = P({ hasKey: true });
  ok(/data-social-search>Search social sites</.test(idle) && /One search is 6 requests on your key, and the name goes to Brave\./.test(idle), "idle: the button, and what a click costs and sends");
  ok(/disabled>Searching/.test(P({ hasKey: true, phase: "busy" })) && !/data-social-search/.test(P({ hasKey: true, phase: "busy" })), "busy: no second click");
  ok(!/data-social-search/.test(P({ hasKey: true, used: S.SOCIAL_CAP })) && /10 searches made from this page/.test(P({ hasKey: true, used: S.SOCIAL_CAP })), "the page stops at its cap");

  const done = P({ hasKey: true, phase: "done", result: S.readSocial(good), used: 1 });
  ok((done.match(/data-social-row/g) || []).length === 3, "one row a profile");
  ok(/<a href="https:\/\/www\.instagram\.com\/sam\.example\/" target="_blank" rel="noopener noreferrer nofollow" class="lk lk-unverified" data-link-kind="templated_unverified" title="unverified URL">sam\.example/.test(done), "a row links to the profile page, marked as not opened by CrawlR", done.slice(0, 600));
  ok(/data-pivot="investigate" data-value="sam_ex" data-pivot-type="username"[^>]*data-confirm-run="1"/.test(done), "a row can be investigated as a handle, on a click");
  ok(done.includes(S.SOCIAL_NOT_THEIRS) && done.includes(S.SOCIAL_NOT_KEPT) && /CrawlR has not opened them/.test(done), "the panel says what the rows are not");
  ok(/class="notice err"/.test(done) && /Reddit could not be asked/.test(done), "a site that could not be asked marks the panel");
  ok(!/<img|src=|thumbnail|snippet/i.test(done), "no picture of any kind");
  const hostile = P({ hasKey: true, phase: "done", result: S.readSocial(answer([row("Instagram", "ok_one", "https://www.instagram.com/ok_one/", '<img src=x onerror=1>"')], { Instagram: { state: "ok" } })) });
  ok(!/<img/.test(hostile) && /&lt;img src=x onerror=1&gt;&quot;/.test(hostile), "a title is text");
  const bad1 = P({ hasKey: true, phase: "done", result: S.readSocial({ profiles: [], sites: {}, error: "Brave Search rejected the key. Check it in Settings.", error_code: "auth" }) });
  ok(/Not searched: Brave Search rejected the key\. Check it in Settings\. That says nothing about this name\./.test(bad1) && /data-open-settings/.test(bad1) && !/data-social-row/.test(bad1), "a rejected key is 'not searched', with a way to Settings");
  const none = P({ hasKey: true, phase: "done", result: S.readSocial(answer([])) });
  ok(!/social-rows/.test(none) && !none.includes(S.SOCIAL_NOT_THEIRS) && none.includes(S.SOCIAL_NOT_KEPT) && /Search again/.test(none), "nothing found: said, with no empty list");
}

// ---- how investigate.js uses it -------------------------------------------------------------
{
  const inv = read("../../static/v2/js/investigate.js"), core = read("../../static/v2/js/core.js"), soc = read("../../static/v2/js/social.js");
  ok(/post\("\/api\/recon\/social-search", \{ name \}, \{ "X-Brave-Key": key \}\)/.test(inv) && (inv.match(/\/api\/recon\/social-search/g) || []).length === 1, "one request, with the key in a header, from one place");
  ok(/if \(e\.target\.closest\("\[data-social-search\]"\)\) runSocialSearch\(\);/.test(inv) && (inv.match(/runSocialSearch\(/g) || []).length === 2, "it runs on a click and from nowhere else");
  ok(/!key \|\| state\.running \|\| social\.phase === "busy" \|\| social\.used >= SOCIAL_CAP\) return;/.test(inv), "no key, a run in progress, a search in flight or the cap: nothing is sent");
  // The rows live outside the case: nothing writes them into what is saved, exported or sent to AI.
  ok(!/collected\.social|collected\[["']social|socialSearch/.test(inv) && !/social/.test(read("../../static/v2/js/casefile.js")) && !/social\.js|socialPanel|readSocial/.test(read("../../static/v2/js/evidence.js") + read("../../static/v2/js/report.js")), "the rows are never part of the case");
  ok(/state\.target !== name \|\| state\.type !== "name"/.test(inv), "an answer for a case that is no longer on screen is dropped");
  ok(/id: "brave",\s+label: "Brave Search", store: "cs_brave_key"/.test(core), "the key is one of the Settings keys");
  ok(!/innerHTML|fetch\(|localStorage|document\./.test(soc), "social.js is pure");
  ok(!soc.includes(String.fromCharCode(0x2014)), "no long dash in the copy");
}

console.log(bad ? `${bad} of ${n} social search checks failed` : `all ${n} social search checks pass`);
process.exit(bad ? 1 : 0);
