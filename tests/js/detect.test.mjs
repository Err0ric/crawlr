globalThis.location = { origin: "https://crawlr.lol" };
const { detect, normalizeTarget, readTarget, readAs, reconType, notSearchable, handleUsable, handleOf, baseAddress, emailUsable, emailProblem, profileAddress, choices, choiceHtml, numberHint, ipScope, ipProblem, notPublic } = await import("../../static/v2/js/core.js");
const cases = { "word.word": "username", "john.smith": "username", "jdoe": "username", "example.com": "domain", "sub.example.co.uk": "domain",
  "crawlr.lol": "domain", "john.dev": "domain", "a@b.com": "email", "8.8.8.8": "ip", "AS15169": "asn", "44d88612fea8a8f36de82e1278abb02f": "hash",
  "+1 253 555 0100": "phone", "Jane Doe": "name", "first.last.name": "domain", "user.name.here": "username",
  // A name of two or more words is a name in any script, with hyphens, apostrophes, periods or a middle dot.
  "José García": "name", "Jean-Luc Picard": "name", "O'Brien Smith": "name", "J. R. R. Tolkien": "name", "王 伟": "name", "Лев Толстой": "name", "Gil·les Martí": "name", "john smith2": "name",
  // And nothing else is taken for one: a single word, a dotted handle, an address, a number.
  "Madonna": "username", "José": "username", "李小龙": "username", "john.smith jones": "username", "jose@example.com": "email", "josé.garcía": "username", "253 555 0100": "phone",
  "d41d8cd98f00b204e9800998ecf8427e": "hash", "José, García": "multi", "www.example.com now": "username", "-x y": "username",
  // A phone number as people write it: with or without a +, spaces, dashes, dots, parentheses, a leading 00, an extension, vanity letters.
  "+12024561111": "phone", "(202) 456-1111": "phone", "202-456-1111": "phone", "202.456.1111": "phone", "2024561111": "phone", "1-202-456-1111": "phone", "+44 20 7946 0958": "phone",
  "0044 20 7946 0958": "phone", "+44 (0)20 7946 0958": "phone", "07400 123456": "phone", "+49 1512 3456789": "phone", "1-800-FLOWERS": "phone", "800-GO-FEDEX": "phone", "+1 202 456 1111 ext. 22": "phone",
  // And what a phone number must not take: a hash, an address, an ASN, a date, a year range, a decimal, an all-digit handle.
  "12345678901234567890123456789012": "hash", "192.168.100.200": "ip", "as64496": "asn", "2024-01-15": "username", "15/01/2024": "username", "01.15.2024": "username", "2020-2021": "username",
  "3.14159265": "username", "12345678": "username", "20240115": "username", "9876543210123": "username", "1800flowers": "username", "404-not-found": "username", "007": "username" };
let bad = 0;
for (const [k, v] of Object.entries(cases)) { const got = detect(k); if (got !== v) { bad++; console.log("FAIL", k, "->", got, "expected", v); } }
console.log(bad ? `${bad} failed` : `all ${Object.keys(cases).length} pass`);
if (bad) process.exit(1);

// One reading of a typed target. tests/fixtures/target_text.json is asserted by this suite and by
// tests/test_normalize.py, so the page and the server make the same thing of every input.
{
  const fs = await import("node:fs");
  const { cases: shared } = JSON.parse(fs.readFileSync(new URL("../fixtures/target_text.json", import.meta.url), "utf8"));
  let wrong = 0;
  for (const c of shared) {
    const got = normalizeTarget(c.in);
    for (const k of ["kind", "value", "display", "explicit"]) if (got[k] !== c[k]) { wrong++; console.log("FAIL normalizeTarget", JSON.stringify(c.in), k, "->", JSON.stringify(got[k]), "expected", JSON.stringify(c[k])); }
  }
  if (shared.length < 100) { wrong++; console.log("FAIL the shared fixture is short:", shared.length); }
  // What each box runs for a target as people paste it: [typed, type, text that runs, known].
  const reads = [
    ["https://example.com", "domain", "example.com", "domain"], ["http://example.com/", "domain", "example.com", "domain"], ["example.com/", "domain", "example.com", ""],
    ["https://www.example.com/path?x=1#f", "domain", "www.example.com", "domain"], ["example.com:443", "domain", "example.com", ""], ["example.com.", "domain", "example.com", ""],
    ["example.com?x=1", "domain", "example.com", ""], ["//example.com", "domain", "example.com", "domain"], ["EXAMPLE.COM", "domain", "example.com", ""],
    ["https://user:pw@example.com/", "domain", "example.com", "domain"],
    // An internationalized name runs in its ASCII form. Without a scheme it is a domain only on a listed top-level domain.
    ["bücher.com", "domain", "xn--bcher-kva.com", "domain"], ["josé.com", "domain", "xn--jos-dma.com", "domain"], ["https://bücher.example/", "domain", "xn--bcher-kva.example", "domain"],
    ["bücher.example", "domain", "xn--bcher-kva.example", "domain"], ["xn--bcher-kva.com", "domain", "xn--bcher-kva.com", ""],
    // A scheme says the host is a host, whatever its last label is. Without one, "word.word" stays a handle.
    ["https://example.photography", "domain", "example.photography", "domain"], ["example.photography", "username", "example.photography", ""],
    ["https://john.smith", "domain", "john.smith", "domain"], ["john.smith", "username", "john.smith", ""], ["john.smith/", "username", "john.smith/", ""],
    // IP addresses: both families, with or without brackets, a port, a prefix length or a scheme.
    ["192.0.2.1", "ip", "192.0.2.1", ""], ["192.0.2.1:8080", "ip", "192.0.2.1", ""], ["192.0.2.1/24", "ip", "192.0.2.1", ""], ["http://192.0.2.1/", "ip", "192.0.2.1", ""],
    ["2001:db8::1", "ip", "2001:db8::1", ""], ["[2001:db8::1]", "ip", "2001:db8::1", ""], ["[2001:DB8::1]:443", "ip", "2001:db8::1", ""], ["::1", "ip", "::1", ""],
    ["http://[2001:db8::1]/", "ip", "2001:db8::1", ""], ["999.1.1.1", "username", "999.1.1.1", ""], ["2001:db8::g", "username", "2001:db8::g", ""],
    ["AS13335", "asn", "AS13335", ""], ["as 13335", "asn", "AS13335", ""], ["as13335", "asn", "AS13335", ""], ["13335", "username", "13335", ""],
    // Addresses: the wrapping comes off, the domain is lower case, the local part is kept as typed.
    ["<test@example.com>", "email", "test@example.com", ""], ["Test User <test@example.com>", "email", "test@example.com", ""], ["mailto:test@example.com", "email", "test@example.com", ""],
    ["Test@EXAMPLE.COM", "email", "Test@example.com", ""], ["test+tag@example.com", "email", "test+tag@example.com", ""], ["test@bücher.com", "email", "test@xn--bcher-kva.com", ""],
    ["test@", "username", "test@", ""], ["test@example", "username", "test@example", ""], ["test @example.com", "username", "test @example.com", ""],
    // Everything else is left exactly as typed.
    ["  Err0ric  ", "username", "Err0ric", ""], ["@Err0ric", "username", "@Err0ric", ""], ["Jane Doe", "name", "Jane Doe", ""], ["+1 202 555 0100", "phone", "+1 202 555 0100", ""],
    ["202.555.0100", "phone", "202.555.0100", ""], ["Doe, Jane", "multi", "Doe, Jane", ""], ["", "", "", ""],
  ];
  for (const [typed, type, text, known] of reads) {
    const r = readTarget(typed);
    if (r.type !== type || r.text !== text || r.known !== known) { wrong++; console.log("FAIL readTarget", JSON.stringify(typed), "->", JSON.stringify(r), "expected", type, text, known); }
    if (detect(typed) !== type) { wrong++; console.log("FAIL detect disagrees with readTarget for", JSON.stringify(typed)); }
  }
  // Reading is stable: what a box runs reads back as itself, so a re-run or a History entry is not changed again.
  for (const [typed] of reads) {
    const once = readTarget(typed), twice = readTarget(once.text);
    if (twice.text !== once.text || (twice.type !== once.type && !once.known)) { wrong++; console.log("FAIL not stable", JSON.stringify(typed), JSON.stringify(once), JSON.stringify(twice)); }
  }
  // A host that is a domain only because it was typed with a scheme keeps its type through reconType.
  const viaScheme = readTarget("https://example.photography/x");
  if (reconType(viaScheme.text, viaScheme.known) !== "domain" || reconType("example.photography") !== "username") { wrong++; console.log("FAIL reconType with a known domain"); }
  // The line under the box: only when the text that runs is not the text as typed.
  const notes = [["https://example.com/x", "Read as example.com"], ["bücher.com", "Read as xn--bcher-kva.com (bücher.com)"], ["<test@example.com>", "Read as test@example.com"],
    ["[2001:db8::1]:443", "Read as 2001:db8::1"], ["as 13335", "Read as AS13335"], ["example.com", ""], ["  example.com ", ""], ["Err0ric", ""], ["Jane Doe", ""], ["", ""]];
  for (const [typed, want] of notes) if (readAs(typed) !== want) { wrong++; console.log("FAIL readAs", JSON.stringify(typed), "->", JSON.stringify(readAs(typed)), "expected", JSON.stringify(want)); }
  console.log(wrong ? `${wrong} failed` : `one reading of a target: ${shared.length} shared cases, ${reads.length} boxes, ${notes.length} notes pass`);
  if (wrong) process.exit(1);
}

// Text no username source can search. tests/fixtures/handle_text.json is asserted by this suite and
// by tests/test_handle_text.py: the page searches exactly what the server takes, and says why for the rest.
{
  const fs = await import("node:fs");
  const { cases: handles } = JSON.parse(fs.readFileSync(new URL("../fixtures/handle_text.json", import.meta.url), "utf8"));
  let wrong = 0;
  const fail = (...a) => { wrong++; console.log("FAIL", ...a); };
  for (const c of handles) {
    const got = notSearchable(c.in);
    if (handleUsable(handleOf(c.in)) !== c.usable) fail("handleUsable", JSON.stringify(c.in));
    if (c.usable) { if (got !== null) fail("a usable handle is refused", JSON.stringify(c.in), JSON.stringify(got)); continue; }
    if (!got) { fail("nothing is said for", JSON.stringify(c.in)); continue; }
    if (!got.message.includes(c.says)) fail("message", JSON.stringify(c.in), "->", got.message, "expected to say", c.says);
    const offers = JSON.stringify(got.offers.map((o) => [o.to, o.type, o.value]));
    if (offers !== JSON.stringify(c.offers)) fail("offers", JSON.stringify(c.in), "->", offers, "expected", JSON.stringify(c.offers));
    for (const o of got.offers) {
      // An offer is something that will run: a handle the server takes, a name, or a domain. Never the text that was refused.
      if (o.type === "username" && o.value === handleOf(c.in)) fail("the refused text is offered back", JSON.stringify(c.in));
      if (o.type === "username" && (!handleUsable(o.value) || notSearchable(o.value))) fail("an offered handle is not usable", o.value);
      if (o.type === "domain" && (o.to !== "recon" || readTarget(o.value).type !== "domain")) fail("an offered domain does not read as one", o.value);
      if (!o.label || /\u2014/.test(o.label)) fail("label", JSON.stringify(o));
    }
    if (got.offers.length > 3) fail("more than three offers", JSON.stringify(c.in));
  }
  // The detector's other types never reach this rule: it is only asked about a username case.
  for (const t of ["", "  ", "@"]) if (notSearchable(t) !== null) fail("empty text is not a refusal", JSON.stringify(t));
  // A tagged address and the mailbox it delivers to.
  const bases = [["test+tag@example.com", "test@example.com"], ["test+@example.com", "test@example.com"], ["a+b+c@example.com", "a@example.com"], ["test@example.com", ""], ["+tag@example.com", ""], ["test+tag", ""], ["", ""]];
  for (const [typed, want] of bases) if (baseAddress(typed) !== want) fail("baseAddress", typed, "->", baseAddress(typed), "expected", want);
  // The page: one rule for the handle, the sentence under the box and in the case, the old grey line gone,
  // and an offer is a button that starts a new case on a click.
  const inv = fs.readFileSync(new URL("../../static/v2/js/investigate.js", import.meta.url), "utf8"), app = fs.readFileSync(new URL("../../static/v2/js/app.js", import.meta.url), "utf8");
  if (/Username tools skipped/.test(inv)) fail("the grey run log line is still the only answer");
  if (/\[A-Za-z0-9\._-\]\{1,64\}/.test(inv)) fail("investigate.js has its own copy of the handle rule");
  if (!/const refused = isUser \? notSearchable\(target\) : null;/.test(inv) || !/nameError\(refused\.message\)/.test(inv)) fail("the run does not ask notSearchable");
  if (!/data-search-as="\$\{o\.to\}" data-value="\$\{o\.value\}" data-search-type="\$\{o\.type\}"/.test(inv)) fail("offers are not buttons");
  if (!/closest\("\[data-search-as\]"\)/.test(app)) fail("app.js does not handle an offer");
  console.log(wrong ? `${wrong} failed` : `text no source can search: ${handles.length} shared cases, ${bases.length} tagged addresses pass`);
  if (wrong) process.exit(1);
}

// An address the email sources take. tests/fixtures/email_text.json is asserted by this suite and by
// tests/test_email_text.py, so the page reads as an email exactly what the server accepts.
{
  const fs = await import("node:fs");
  const { cases: mails } = JSON.parse(fs.readFileSync(new URL("../fixtures/email_text.json", import.meta.url), "utf8"));
  let wrong = 0;
  const fail = (...a) => { wrong++; console.log("FAIL", ...a); };
  for (const c of mails) {
    const r = readTarget(c.in);
    if ((r.type === "email") !== c.ok) fail("email reading", JSON.stringify(c.in).slice(0, 60), "->", r.type, "server says", c.ok);
    if (c.ok && (r.text !== c.value || !emailUsable(r.text) || emailProblem(c.in))) fail("the address that runs", JSON.stringify(c.in).slice(0, 60), "->", r.text, "expected", c.value);
    // Text shaped like an address that the server refuses is never dropped quietly: it has a reason.
    if (!c.ok && /^[^\s@]+@[^\s@]+$/.test(c.in) && !emailProblem(c.in)) fail("no reason for", JSON.stringify(c.in).slice(0, 60));
    // ("@name" is how a handle is written, so a leading @ alone does not make text an address.)
    if (!c.ok && r.type === "username" && c.in.replace(/^@+/, "").includes("@") && !notSearchable(c.in)) fail("a refused address would be searched as a username", JSON.stringify(c.in).slice(0, 60));
  }
  const why = [["a..b@example.com", "two dots in a row"], ["-test@example.com", "starts with a hyphen"], ["josé@example.com", "(é)"], ["test@example", "not a domain with a dot"], ["test@-example.com", "not a valid domain"], ["x".repeat(65) + "@example.com", "This has 65."], ["test@example.com", ""], ["Err0ric", ""]];
  for (const [typed, part] of why) { const got = emailProblem(typed); if (part ? !got.includes(part) : got !== "") fail("emailProblem", typed.slice(0, 30), "->", got); }
  if (!/no email source takes it\. It has two dots in a row\.$/.test(notSearchable("a..b@example.com").message)) fail("the reason is not in the sentence under the box");
  console.log(wrong ? `${wrong} failed` : `email addresses: ${mails.length} shared cases, ${why.length} reasons pass`);
  if (wrong) process.exit(1);
}

// Text that reads two ways: a profile address, a name on a top-level domain the detector does not
// list, and "www.". The Investigate reading is always first, the Recon reading second.
{
  const fs = await import("node:fs");
  let wrong = 0;
  const fail = (...a) => { wrong++; console.log("FAIL", ...a); };
  // [typed, site, handle, host] or [typed, null]
  const profiles = [
    ["https://github.com/somebody", "GitHub", "somebody", "github.com"], ["github.com/somebody/", "GitHub", "somebody", "github.com"], ["http://www.github.com/Some-Body", "GitHub", "Some-Body", "github.com"],
    ["https://x.com/err0ric", "X", "err0ric", "x.com"], ["twitter.com/Err0ric", "X", "Err0ric", "twitter.com"], ["https://mobile.twitter.com/err0ric", "X", "err0ric", "twitter.com"],
    ["https://www.instagram.com/err0ric/", "Instagram", "err0ric", "instagram.com"], ["https://www.reddit.com/user/Err0ric", "Reddit", "Err0ric", "reddit.com"], ["old.reddit.com/u/Err0ric/", "Reddit", "Err0ric", "reddit.com"],
    ["https://www.linkedin.com/in/some-body", "LinkedIn", "some-body", "linkedin.com"], ["https://www.tiktok.com/@err0ric", "TikTok", "err0ric", "tiktok.com"], ["https://www.youtube.com/@err0ric", "YouTube", "err0ric", "youtube.com"],
    ["youtube.com/@err0ric/videos", "YouTube", "err0ric", "youtube.com"], ["https://www.twitch.tv/err0ric", "Twitch", "err0ric", "twitch.tv"], ["https://github.com/somebody?tab=repositories#x", "GitHub", "somebody", "github.com"],
    ["https://infosec.exchange/@err0ric", "a Mastodon-style site", "err0ric", "infosec.exchange"], ["https://mastodon.social/users/err0ric", "a Mastodon-style site", "err0ric", "mastodon.social"], ["https://social.example/@err0ric", "a Mastodon-style site", "err0ric", "social.example"],
    // Not the address of a profile: a repository, a post, a page of the site, a community, a channel id.
    ["https://github.com/somebody/repo", null], ["https://github.com/settings", null], ["https://github.com/", null], ["github.com", null], ["https://x.com/home", null], ["https://x.com/err0ric/status/1", null],
    ["https://www.instagram.com/p/abc123/", null], ["https://www.reddit.com/r/osint", null], ["https://www.linkedin.com/company/example", null], ["https://www.tiktok.com/err0ric", null],
    ["https://www.youtube.com/watch?v=abc", null], ["https://www.youtube.com/channel/UCabc", null], ["https://www.twitch.tv/directory", null], ["https://example.com/somebody", null],
    // Not something to read a handle from at all.
    ["https://github.com/some%20body", null], ["https://github.com/-somebody", null], ["https://user:pw@github.com/somebody", null], ["https://github.com:8443/somebody", null], ["ftp://github.com/somebody", null],
    ["https://github.com/some body", null], ["somebody@github.com", null], ["Err0ric", null], ["", null], ["social.notlisted/@err0ric", null], ["https://infosec.exchange/@err0ric@other.example", null], ["https://infosec.exchange/@err0ric/123", null],
  ];
  for (const [typed, site, handle, host] of profiles) {
    const got = profileAddress(typed), ch = choices(typed);
    if (!site) { if (got !== null || ch?.kind === "profile") fail("read as a profile address", JSON.stringify(typed), JSON.stringify(got)); continue; }
    if (!got || got.site !== site || got.handle !== handle || got.host !== host) { fail("profileAddress", JSON.stringify(typed), "->", JSON.stringify(got)); continue; }
    const want = JSON.stringify([["investigate", "username", handle, `Search ${handle} as a username`], ["recon", "domain", host, `Open ${host} in Recon`]]);
    if (!ch || ch.kind !== "profile" || !ch.blocking || JSON.stringify(ch.options.map((o) => [o.to, o.type, o.value, o.label])) !== want || ch.question !== `This is the address of a profile on ${site}.`) fail("choices for", typed, JSON.stringify(ch));
    // The Recon button says its value is a domain, so a host on an unlisted top-level domain still opens as one.
    if (!handleUsable(handle) || notSearchable(handle) || reconType(host, "domain") !== "domain") fail("an offered reading would not run", typed);
  }
  // [typed, kind, blocking, [[to, type, value]]] or [typed, null]
  const two = [
    ["john.smith", "tld", true, [["investigate", "username", "john.smith"], ["recon", "domain", "john.smith"]]],
    ["Example.Photography", "tld", true, [["investigate", "username", "Example.Photography"], ["recon", "domain", "example.photography"]]],
    ["sub.example.photography", "tld", true, [["investigate", "username", "sub.example.photography"], ["recon", "domain", "sub.example.photography"]]],
    ["www.crawlr.lol", "www", false, [["recon", "domain", "crawlr.lol"]]], ["https://www.example.com/x", "www", false, [["recon", "domain", "example.com"]]],
    // One reading only: a listed top-level domain, a scheme, a plain handle, and everything that is not host-shaped.
    ["crawlr.lol", null], ["https://example.photography", null], ["Err0ric", null], ["999.1.1.1", null], ["john.smith/x", null], ["john_smith.x", null], ["test@example.com", null], ["Jane Doe", null], ["192.0.2.1", null], ["www.com", null], ["", null],
  ];
  for (const [typed, kind, blocking, opts] of two) {
    const ch = choices(typed);
    if (!kind) { if (ch) fail("a second reading for", JSON.stringify(typed), JSON.stringify(ch)); continue; }
    if (!ch || ch.kind !== kind || ch.blocking !== blocking || JSON.stringify(ch.options.map((o) => [o.to, o.type, o.value])) !== JSON.stringify(opts)) fail("choices", JSON.stringify(typed), "->", JSON.stringify(ch));
  }
  if (choices("john.smith").question !== "Domain or username?") fail("the question");
  // The line under a box: escaped, one button per reading, and the reading the box runs anyway left out.
  const html = choiceHtml(choices("john.smith")), one = choiceHtml(choices("john.smith"), "investigate");
  if ((html.match(/data-search-as=/g) || []).length !== 2 || !/data-search-as="investigate" data-value="john\.smith" data-search-type="username"/.test(html) || !/data-search-as="recon" data-value="john\.smith" data-search-type="domain"/.test(html)) fail("choiceHtml", html);
  if ((one.match(/data-search-as=/g) || []).length !== 1 || /data-search-as="investigate"/.test(one)) fail("choiceHtml skip", one);
  if (choiceHtml(null) !== "" || choiceHtml(choices("www.crawlr.lol"), "recon") !== "") fail("choiceHtml with nothing to offer");
  if (/<script|onerror/.test(choiceHtml({ question: "<script>x</script>", options: [{ to: "recon", type: "domain", value: '"><img onerror=x>', label: "<b>" }] }).replace(/&lt;script|onerror=x&gt;/g, ""))) fail("choiceHtml does not escape");
  // Numbers and dots that are no IP address.
  if (numberHint("a..b@example.com") !== "Not a usable email address. It has two dots in a row." || numberHint("test@example.com") || numberHint("@Err0ric")) fail("the hint for an address no source takes");
  for (const [typed, has] of [["999.1.1.1", true], ["1.2.3", true], ["1.2.3.4.5", true], ["192.0.2.1", true], ["8.8.8.8", false], ["13335", false], ["1.2.x", false], ["", false]]) if (!!numberHint(typed) !== has) fail("numberHint", typed);
  // The page: the landing box asks and waits, Investigate runs the handle, Recon runs the domain.
  const app = fs.readFileSync(new URL("../../static/v2/js/app.js", import.meta.url), "utf8"), rec = fs.readFileSync(new URL("../../static/v2/js/recon.js", import.meta.url), "utf8");
  if (!/if \(choices\(typed\)\?\.blocking\) \{ paintLanding\(\); detectBox\.querySelector\("\[data-search-as\]"\)\?\.focus\(\); return; \}/.test(app)) fail("the landing box does not wait for the answer");
  if (!/detectBox\.innerHTML = ch\?\.blocking \? choiceHtml\(ch\)/.test(app)) fail("the landing box does not ask");
  if (!/const prof = !typeOverride && choices\(v\)\?\.kind === "profile" \? choices\(v\)\.options\[0\] : null;/.test(app) || !/if \(prof\) \{ toast\([^)]*\); startInvestigate\(prof\.value\); return; \}/.test(app)) fail("a profile address typed into Investigate does not search the handle");
  if (!/if \(dom\) \{ e\.stopImmediatePropagation\(\); startRecon\(dom\.value, \{ type: "domain" \}\); return; \}/.test(app)) fail("an unlisted top-level domain typed into Recon does not run as a domain");
  if (!/choiceHtml\(ch, ch\?\.kind === "www" \? "" : "recon"\)/.test(rec)) fail("the Recon box does not show the other reading");
  console.log(wrong ? `${wrong} failed` : `two readings: ${profiles.length} addresses, ${two.length} texts pass`);
  if (wrong) process.exit(1);
}

// Private and reserved addresses. tests/fixtures/ip_scope.json is built from the server's rule and
// asserted by tests/test_ip_scope.py too: the page refuses exactly the addresses the server refuses.
{
  const fs = await import("node:fs");
  const { cases: ips } = JSON.parse(fs.readFileSync(new URL("../fixtures/ip_scope.json", import.meta.url), "utf8"));
  let wrong = 0;
  const fail = (...a) => { wrong++; console.log("FAIL", ...a); };
  for (const c of ips) {
    const r = readTarget(c.in), ip = r.type === "ip" ? r.text : "";
    if (ip !== c.ip) fail("read as an address", c.in, "->", ip, "expected", c.ip);
    if ((ip ? ipScope(ip) : "") !== c.scope) fail("ipScope", c.in, "->", ipScope(ip), "server says", c.scope);
    const want = c.scope ? `This is ${c.scope}. CrawlR only looks up public addresses, so nothing was asked.` : "";
    if (ipProblem(c.in) !== want) fail("ipProblem", c.in, "->", ipProblem(c.in));
    // The line under the box says it while typing, in the future tense.
    if (c.scope && numberHint(c.in) !== `This is ${c.scope}. CrawlR only looks up public addresses, so it will not be searched.`) fail("the hint under the box", c.in, numberHint(c.in));
    if (!c.scope && c.ip && numberHint(c.in)) fail("a public address got a hint", c.in);
  }
  if (ipScope("example.com") || ipScope("") || ipScope("999.1.1.1") || ipScope(null) || notPublic("x") !== "This is x. CrawlR only looks up public addresses, so nothing was asked.") fail("text that is no address");
  // The page: a Recon run stops before anything is sent, and the box keeps the sentence.
  const rec = fs.readFileSync(new URL("../../static/v2/js/recon.js", import.meta.url), "utf8");
  const stop = rec.indexOf("const closed = ipProblem(target);"), first = rec.indexOf("Object.assign(state, { target, type, collected: {}");
  if (stop < 0 || first < 0 || stop > first || !/if \(closed\) \{[^}]*toast\(`Not searched\. \$\{closed\}`, 7000\); return; \}/.test(rec)) fail("a Recon run on a private address is not stopped before it starts");
  if (!/id="rNotPublic">\$\{ipProblem\(/.test(rec)) fail("the Recon box does not keep the sentence");
  console.log(wrong ? `${wrong} failed` : `private and reserved addresses: ${ips.length} shared cases pass`);
  if (wrong) process.exit(1);
}

// Password managers read an input's placeholder, label, id and name. None may look like a login.
{
  const fs = await import("node:fs");
  const html = fs.readFileSync(new URL("../../static/v2/index.html", import.meta.url), "utf8");
  const bad = /user|e-?mail|login|account|passw/i;
  const inputs = [...html.matchAll(/<(?:input|textarea|select)\b[^>]*>/g)].map((m) => m[0]).filter((t) => !/type="(checkbox|radio|file|hidden)"/.test(t));
  const attr = (t, a) => (t.match(new RegExp(`\\b${a}="([^"]*)"`)) || [])[1] || "";
  const hits = [];
  for (const t of inputs) {
    const id = attr(t, "id");
    const label = (html.match(new RegExp(`<label[^>]*for="${id}"[^>]*>([^<]*)</label>`)) || [])[1] || "";
    for (const [k, v] of [["id", id], ["name", attr(t, "name")], ["placeholder", attr(t, "placeholder").replace(/\S+@\S+/g, "")], ["aria-label", attr(t, "aria-label")], ["label", label]]) if (bad.test(v)) hits.push(`${id || t.slice(0, 40)} ${k}: ${v}`);
    if (/type="(text|password)"/.test(t)) hits.push(`${id} is type text or password, not search`);
  }
  if (hits.length) { console.error("FAIL inputs that look like a login to a password manager:\n  " + hits.join("\n  ")); process.exit(1); }
  console.log(`no input looks like a login (${inputs.length} checked)`);
}
