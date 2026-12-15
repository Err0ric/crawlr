// A domain that does not exist: one notice says so, names the checks that were skipped and the
// name lookups that failed for that reason, and leaves every other failure in the failed list.
// Run: node tests/js/absent.test.mjs
import fs from "node:fs";
globalThis.document = { querySelector: () => null, querySelectorAll: () => [], addEventListener() {}, createElement: () => ({ style: {}, setAttribute() {}, appendChild() {} }), documentElement: { dataset: {}, style: {} }, body: { appendChild() {} } };
globalThis.window = globalThis; globalThis.localStorage = { getItem: () => null, setItem() {}, removeItem() {} };
globalThis.location = { hash: "", origin: "http://localhost" }; globalThis.matchMedia = () => ({ matches: false, addEventListener() {} });
const { sourceTally, sourceOutcome, sourceHasResults } = await import("../../static/v2/js/core.js");
const { absentDomain, absentNotice, failedNotice } = await import("../../static/v2/js/workbench.js");

let wrong = 0;
const fail = (...a) => { wrong++; console.log("FAIL", ...a); };
const NAMES = { dns: "DNS records", whois: "WHOIS", email_posture: "Email security", dns_depth: "DNS hardening", ssl: "TLS certificate", headers: "Security headers", subdomains: "Subdomains", wayback: "Wayback Machine" };
const NOTE = "This domain does not resolve. Two public resolvers say the name does not exist.";
const lookupFailed = { found: false, error: "A name lookup failed. Check the spelling, or try again: DNS may be having trouble.", error_code: "dns", error_detail: "" };
const skipped = { domain: "gone.example", skipped: true, skip_reason: "nxdomain", resolves: false, note: NOTE };
// What the server returns for a name that does not exist (the shapes tests/test_does_not_resolve.py asserts).
const gone = {
  dns: { domain: "gone.example", total: 0, records: {}, states: { A: "nxdomain" }, resolves: false, note: NOTE, failed_types: [], cloudflare_proxied: false },
  whois: { domain: "gone.example", found: false, error: "No WHOIS record. The domain is not registered, or its registry does not publish one.", error_code: "not_found", error_detail: "" },
  email_posture: skipped, dns_depth: skipped, ssl: lookupFailed, headers: lookupFailed,
  subdomains: { error: "Rate limited by the source. Try again in a few minutes.", error_code: "rate_limited", error_detail: "" },
  wayback: { found: false },
};
const rows = sourceTally(gone, NAMES).rows, state = Object.fromEntries(rows.map((r) => [r.key, r.state]));
// Three states end to end: an answer, a skipped check and a failure are never merged.
if (state.dns !== "none" || state.whois !== "none") fail("DNS and WHOIS answered: neither is a failure", JSON.stringify(state));
if (state.email_posture !== "skipped" || state.dns_depth !== "skipped") fail("the checks with nothing to grade are skipped", JSON.stringify(state));
if (state.ssl !== "failed" || state.headers !== "failed" || state.subdomains !== "failed") fail("a failed source stays failed", JSON.stringify(state));
if (sourceOutcome(gone.dns).state !== "ok" || sourceHasResults(gone.dns) || sourceHasResults(skipped)) fail("the DNS answer is an empty answer");

const a = absentDomain(gone, rows);
const keys = (rs) => rs.map((r) => r.key).join(",");
if (!a || keys(a.skipped) !== "email_posture,dns_depth" || keys(a.lookups) !== "ssl,headers" || keys(a.failed) !== "subdomains") fail("absentDomain", JSON.stringify(a));
const html = absentNotice("gone.example", a);
for (const part of ["<strong>gone.example does not resolve.</strong>", "Two public resolvers", "an answer about the name, not a failed lookup", "Skipped, with nothing to grade:</b> Email security, DNS hardening", "Could not look the name up, as expected:</b> TLS certificate, Security headers"]) if (!html.includes(part)) fail("the notice does not say:", part);
if (/Subdomains|WHOIS/.test(html)) fail("the notice names a source it should not");
// The rate limited source is still listed as failed, and the name lookups are not listed twice.
const rest = failedNotice(a.failed);
if (!rest.includes("1 source could not be checked") || !rest.includes("Subdomains") || /TLS certificate|Security headers/.test(rest)) fail("failedNotice", rest);

// Not absent: a name that resolves, a name the resolvers disagree on, and a DNS source that failed.
const there = { ...gone, dns: { ...gone.dns, resolves: true, total: 2, records: { A: ["192.0.2.1"] }, note: undefined }, email_posture: { found: true, grade: "A" }, dns_depth: { found: true } };
if (absentDomain(there, sourceTally(there, NAMES).rows) !== null) fail("a name that resolves got the notice");
for (const dns of [{ ...gone.dns, resolves: null }, { total: 0, records: {}, resolves: null, error: "No DNS resolver answered.", error_code: "dns" }, null, "resolves: false"]) {
  const c = { dns, ssl: lookupFailed };
  if (absentDomain(c, sourceTally(c, NAMES).rows) !== null) fail("called absent without two resolvers saying so", JSON.stringify(dns));
}
if (absentDomain(null, []) !== null || absentDomain({}, null) !== null || absentNotice("x", null) !== "") fail("empty input");
// The target is outside text: escaped.
if (absentNotice('<img src=x onerror=1>', { skipped: [], lookups: [], failed: [] }).includes("<img")) fail("the notice does not escape the target");
if (/<ul>/.test(absentNotice("gone.example", { skipped: [], lookups: [], failed: [] }))) fail("an empty list is drawn");

// The page: the notice is drawn, the failed list is what is left, and the cards say which answer it is.
const rec = fs.readFileSync(new URL("../../static/v2/js/recon.js", import.meta.url), "utf8");
for (const [what, re] of [
  ["the notice is drawn", /absentNotice\(state\.target, absent\)/],
  ["the failed list is what is left", /const failed = absent \? absent\.failed : failedSources\(\);/],
  ["the DNS card says does not resolve", /if \(d\.resolves === false\) return card\("DNS records", tag\("does not resolve", "warn"\)/],
  ["the DNS card names the types that did not answer", /unknown, not absent/],
  ["the WHOIS card is not a failed card for no record", /whois: \(d\) => d\.error_code === "not_found" \? card\("WHOIS", tag\("no record"\)/],
  ["the run log gives the reason", /skipped: the domain does not resolve/],
]) if (!re.test(rec)) fail(what);

console.log(wrong ? `${wrong} failed` : "a domain that does not exist: the notice, the three states and the cards pass");
if (wrong) process.exit(1);
