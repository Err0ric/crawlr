# Search audit

Every search entry point, run against one input matrix, with the root cause of each failure. Sections 1 to 3 are the audit as it was made, before any fix. The "Status" columns and the table below are kept up to date as the fixes land.

## Progress

| Root cause | State | PR |
|---|---|---|
| R3 no shared normalizer | **fixed** | PR 1 |
| R5 no IDN handling | **fixed** on the server and for typed URLs; a bare IDN on an unlisted TLD still waits for R4 | PR 1 |
| R6 IPv6 unknown to the page | **fixed** | PR 1 |
| R8 malformed network input read as a phone number or a handle | **fixed** (`192.0.2.1/24`, `as 13335`); a bare number such as `13335` is still a handle, on purpose | PR 1 |
| R10 email text not cleaned | **fixed** (brackets, `mailto:`, display name, domain case, IDN domain); the plus-address notice came with PR 2 | PR 1, PR 2 |
| R1 silent nothing for an unusable handle | **fixed** | PR 2 |
| R2 names never try handles | **fixed** | PR 3 |
| R4 TLD list as a gate | **fixed** | PR 4 |
| R9 "does not exist" is not a state | **fixed** | PR 5 |
| R7 private and reserved addresses | **fixed** | PR 6 |
| R12 and R13 outside sources, WHOIS delay | **fixed** | PR 7 |
| R14 cached failure not labelled | **fixed** | PR 9 |
| R15 resolver budget | **partly**: a starved Maigret run now says it failed. The starvation itself is not fixed | PR 9 |
| R11 dork quoting | **fixed** | PR 8 |
| R16 letter case changes Sherlock's answer on a few sites | **fixed** for the lower-case-only site found so far (Docker Hub) | Sherlock case PR |

| Item | Value |
|---|---|
| Audited | 2026-12-14, `main` at `bb3685c` |
| Local | `uvicorn main:app` on Python 3.11, no `.env` (no keys of any kind) |
| Production | crawlr.lol, asset fingerprint `b03270397a07`, the same build as local |
| Targets used | `Err0ric`, `crawlr.lol`, `darkwire.tech`, `example.com`, `test@example.com`, reserved names under `.example`, documentation addresses (`192.0.2.1`, `2001:db8::1`), the fictional number `+1 202 555 0100`, the EICAR hash |
| Baseline | `pytest -q`: 3331 passed |

## How it was tested, and what was not

| Layer | Method |
|---|---|
| Target detection | Every input of the matrix through `detect()` and `reconType()` in `static/v2/js/core.js`, in Node |
| Input validation | Every input through `core/validate.py` (`username`, `person_name`, `host`, `email`, `http_url`) |
| Routes and outside sources | POST requests to the local server with the bodies the page sends, responses and the server log kept |
| Production | 26 of the same requests against crawlr.lol, read only |
| What the page does | Read from `app.js`, `investigate.js`, `recon.js` and `tools.js` |

Not done:

- The page was not clicked through in a browser. The responsible-use gate has to be accepted first, and that is the owner's call. The "UI" column below is what the code does with the detector's answer and the route's response.
- AI endpoints were not called (no key locally; production's free allowance was left alone).
- Hunter, Shodan and NumLookup need a visitor's key and were not called.
- Railway logs were not read.
- Sherlock, Maigret and Holehe were each run two or three times only, to stay polite to the sites they ask.

There is one interface. `/v2` and `/classic` both answer 308 to `/`; the classic UI was removed. Every finding applies to that one page.

## 1. Entry points

### Where a target is typed

| Box | Code | What it does with the text |
|---|---|---|
| Landing box | `app.js` `#landingForm` | `trim()`, `detect()`. Domain, IP or ASN go to Recon, headers to Headers, anything else to Investigate |
| Investigate box | `app.js` `#runBtn`, `investigate.js` `run()` | `trim()`, `detect()` unless a type is picked by hand. Domain, IP or ASN are handed to Recon |
| Recon box | `app.js` `#rRunBtn`, `recon.js` `run()` | `trim()`, strips `http(s)://` and everything after the first `/`, then `reconType()`. Investigate types are handed to Investigate |
| Headers | `tools.js` `runHeaders()` | `trim()`, POST |
| Dorks, Decoders, Image | `tools.js`, `imagemeta.js` | In the browser only |

The three boxes normalize differently. Only the Recon box strips a scheme and a path, and it does that after the other two boxes have already decided what the text is.

### Modes, routes and outside sources

| Mode | Input type | Route | Validator | Outside sources |
|---|---|---|---|---|
| Investigate | username | `POST /api/recon/sherlock` | `username` | Sherlock CLI, 450+ sites |
| | | `POST /api/recon/maigret` | `username` | Maigret CLI, top 500 sites |
| | | `POST /api/recon/github` | `username` | GitHub API (optional server token) |
| | | `POST /api/recon/platform-check` | `username` | Instagram, X, Threads, TikTok, Facebook, LinkedIn, Reddit, Discord |
| | | `POST /api/recon/profiles` | `username` | 25 open profile APIs, 8 of them Mastodon instances |
| | | follow-ups on a click: `enrich`, `github-deep`, `github-activity`, `avatar-hash`, `verify-links`, `handle-probe`, `profile-archive`, `archive-diff`, `commit-emails`, `post-activity`, `scrape-profiles` | `username` or URL checks | GitHub, Bluesky, Internet Archive, GitLab, Codeberg, Gitea.com, Hacker News, Lobsters, the profile pages themselves |
| | | opt-in: `adult-check`, and Sherlock and Maigret with `nsfw` | `username` plus the minor guard | Named adult and dating sites |
| Investigate | email | `POST /api/recon/holehe` | `email` | Holehe CLI, 121 sites |
| | | `POST /api/recon/hibp` | `email` | XposedOrNot |
| | | `POST /api/recon/gravatar` | `email` | Gravatar |
| | | `POST /api/recon/email-accounts` | `email` | GitHub commit and user search, keys.openpgp.org |
| | | `POST /api/recon/harvester` (not for free mail) | `host` | crt.sh, CertSpotter, HackerTarget, RapidDNS, urlscan, AlienVault OTX, Anubis, Wayback |
| | | `POST /api/recon/hunter` | `host` | Hunter.io, visitor's key |
| Investigate | name | `POST /api/recon/name-search` | `person_name` | Wikidata, GitHub, ORCID, OpenAlex, Bluesky |
| Investigate | phone | `POST /api/phone/lookup` | `phone`, `phone_region` | libphonenumber (offline), Local Calling Guide, NumLookup with a visitor's key |
| Investigate | hash | `POST /api/hash/hash` | length and hex | CIRCL, AlienVault OTX, MalwareBazaar and ThreatFox (server key) |
| Recon | domain | `POST /api/infra/dns`, `whois`, `subdomains`, `email-posture`, `dns-depth`, `wayback`, `takeover`, `lookalikes` | `host(allow_ip=False)` | Public resolvers, WHOIS servers, crt.sh, Internet Archive |
| | domain or IP | `POST /api/infra/ssl`, `headers`, `wellknown`, `techfingerprint`, `asn`, `portscan` | `host` | The target itself through `core/netguard.py`, bgp.he.net, RIPE stat, ARIN RDAP |
| | domain or IP | `POST /api/infra/redirects` | `http_url` | The target itself |
| | domain or IP | `POST /api/recon/internetdb` or `shodan` | `host` | Shodan InternetDB, Shodan with a visitor's key |
| | domain | `POST /api/recon/harvester`, `tracker-ids`, `doc-metadata` | `host` | The eight passive sources, the target's home page, Internet Archive |
| Recon | ASN | `POST /api/infra/asn-detail` | integer of 1 or more | RIPE stat, ARIN RDAP |
| Headers | raw headers | `POST /api/email/analyze` | length | An IP geolocation lookup per hop |
| AI, on a click | a finished case | `POST /api/analyze/*`, `/api/infra/summarize` | request model | House Gemini key or the visitor's Claude or Gemini key |
| Dorks | name, handle, email, place, employer, keywords | none | none | Opens Google, Bing or DuckDuckGo in a new tab |
| Decoders | text, coordinates, VIN | none | pattern in the page | NHTSA vPIC for a VIN, straight from the browser |
| Image | a file | none | none | None |

## 2. Results

Status: **works**, **partial** (runs, but some of it is wrong or missing), **broken** (nothing useful happens, or the result is wrong). "R" numbers point at section 3.

### Usernames (Investigate)

| Input | Detected as | Server | What the page does | Status |
|---|---|---|---|---|
| `Err0ric` | username | 200 everywhere. Sherlock 21 local and 18 production, Maigret 16 and 18, GitHub found, 4 profile sources, platform check 3 found local and 2 production | Full case | works |
| `err0ric`, `ERR0RIC` | username | 200, sent as typed | Full case. The 11 against 21 of the first run was the local DNS outage (R15). Rerun twice each with DNS stable: 21 and 21 for `Err0ric`, 19 and 21 for `err0ric`. Three sites answer differently by case (R16) | **fixed in the Sherlock case PR**: `Err0ric` now also finds Docker Hub, 22 accounts in one live run |
| `  Err0ric  ` | username | 200, trimmed on both sides | Full case | works |
| `@Err0ric` | username | 200, the `@` is taken off on both sides | Full case | works |
| `err.0ric`, `err_0ric`, `err-0ric` | username | 200 | Full case (GitHub: not found, as expected) | works |
| `12345` | username | 200 | Full case. Ten or eleven digits are read as a phone number instead | works |
| `Err 0ric` (two words, one with a digit) | username | 400 on every username route | No request is sent. One grey run log line, "Username tools skipped", and an empty case | **fixed in PR 2**: "Not searched" with the reason under the box and in the case, and, since PR 3, its six spellings checked on their own (live: 4.5 s, two of the six exist) with a "Full search" button on each row |
| `érr0ric`, `ёрик`, `李小龙` | username | 400 | Same as above: nothing is asked, one grey line | **fixed in PR 2**: "Not searched" with the reason under the box and in the case. The odd characters are named; a name search is offered when the text is letters only |
| 65 characters or more | username | 400 | Same as above | **fixed in PR 2**: "Not searched" with the reason under the box and in the case ("at most 64 characters. This has 65.") |
| 64 letters that are all a to f | hash | n/a | Looked up as a SHA-256 | partial (edge case) |
| `err0ric!`, `err0ric#1234` | username | 400 | Same as `Err 0ric` | **fixed in PR 2**: "Not searched" with the reason under the box and in the case, and `err0ric` is offered |

### Names (Investigate)

| Input | Detected as | Server | What the page does | Status |
|---|---|---|---|---|
| `Eric Henderson` | name | 200, 30 candidates, all five directories `ok`, 8 handles suggested | Candidates and "handles to try". No handle is searched until one is clicked | **fixed in PR 3**: up to six spellings of the name are checked on their own by the light probe, and each row says whether an account exists. The full search of one is its button |
| `eric  henderson ` | name | 200, same answer | Same | **fixed in PR 3**, as above |
| `John Q Public` (three words) | name | 200, 11 candidates, 11 handles suggested | Same | **fixed in PR 3**: the six picks are joined, dot, underscore, hyphen, initial plus family name, and all words joined |
| Two words that are an alias, not a legal name | name | 200 with no or few candidates | "Nothing found". The obvious joined handle is never tried | **fixed in PR 3**: the joined handle is the first spelling checked, and the row says where it exists |
| `Err0ric Henderson` | username | 400 | Nothing asked, one grey line | **fixed in PR 2**: "Not searched" with the reason under the box and in the case, with the joined handle offered. **PR 3** replaced that one button: the six spellings are rows of the case, checked on their own |
| `Henderson, Eric` | multi | n/a | A toast, "One target at a time for now" | **broken** (R3) |
| `Test User <test@example.com>` | name | 400 | "Not searched" under the box | **fixed in PR 1**: read as the address |

### Domains (Recon)

| Input | Landing and Investigate boxes | Recon box | Server (`host`) | Status |
|---|---|---|---|---|
| `crawlr.lol`, `darkwire.tech`, `example.com` | domain | domain | 200, every source answered | works |
| `CRAWLR.LOL` | domain | domain, shown as typed | lower-cased | works |
| `www.crawlr.lol`, `www.darkwire.tech` | domain | domain | 200. The `www` host is searched as its own target; nothing offers the parent domain | **fixed in PR 4**: still searched as typed, with "Open crawlr.lol instead" under the box |
| `http://crawlr.lol`, `https://crawlr.lol` | **username**, nothing runs | domain | accepted | **fixed in PR 1** (was broken in two of three boxes, R3) |
| `crawlr.lol/`, `https://www.crawlr.lol/path?x=1#f` | **username**, nothing runs | domain | accepted | **fixed in PR 1** (was broken in two of three boxes, R3) |
| `crawlr.lol:443`, `https://crawlr.lol:443/x` | **username**, nothing runs | **username**, "runs in Investigate" | accepted | **fixed in PR 1** (was broken, R3) |
| `crawlr.lol.` (trailing dot) | **username**, nothing runs | **username** | accepted | **fixed in PR 1** (was broken, R3) |
| `crawlr.lol?x=1`, `//crawlr.lol` | **username**, nothing runs | username, or empty and silent | first accepted, second 400 | **fixed in PR 1** (was broken, R3) |
| `bücher.example`, `bücher.com` (IDN) | **username**, nothing runs | **username** | 400 "Enter a valid domain name" | **fixed in PR 1** for the server, for `bücher.com` and for any IDN typed with a scheme. Since PR 4 a bare `bücher.example` is a domain too (letters outside ASCII cannot be a handle). Before PR 4 it was still a username on the page (R4) |
| `xn--bcher-kva.com` | domain | domain | accepted | works |
| `xn--bcher-kva.example`, `example.photography` (TLD not on the page's list) | **username**: Sherlock and Maigret are run on the domain as if it were a handle | **username** | accepted | **fixed in PR 4**: "Domain or username?" with a button for each reading; the landing box waits for the answer, the Investigate box searches the handle and the Recon box opens the domain. Since PR 1 a scheme in front (`https://example.photography`) opens it as a domain |
| `does-not-exist.example` (through the API) | n/a | n/a | DNS: 200, no records, no error. WHOIS: "Something went wrong with this source". Email security: `found`, "spoofable: yes". DNS hardening: two findings. TLS, headers, ASN, InternetDB, redirects, tech: "A name lookup failed" | **fixed in PR 5**: one notice, "does-not-exist.example does not resolve". DNS card "does not resolve", WHOIS card "no record", Email security and DNS hardening skipped with that reason, and the name lookups that failed for that reason named in the notice instead of the failed list |

### Emails (Investigate)

| Input | Detected as | Server | Result | Status |
|---|---|---|---|---|
| `test@example.com` | email | 200 | Breaches 217, Holehe 13, Gravatar not found, GitHub and OpenPGP answered | works |
| `TEST@EXAMPLE.COM` | email | 200, sent as typed | Same answers. Each module lower-cases for itself or relies on the source | works. Since PR 1 the domain is lower-cased once, for every source |
| ` test@example.com ` | email | trimmed | Same | works |
| `test+tag@example.com` | email | 200 | Searched literally: 0 breaches where the base address has 217, and nothing offers the base address | **fixed in PR 2**: still searched as typed, and a notice on the case offers the address without the tag |
| `<test@example.com>`, `mailto:test@example.com` | email | 400 on every route | Every source fails with "Enter a valid email address" | **fixed in PR 1** (was broken, R10) |
| `test@`, `test@@example.com`, `test@example`, `test @example.com` | **username** | 400 | Nothing asked, one grey line about username tools | **fixed in PR 2**: "Not searched" with the reason under the box and in the case: "looks like an email address, but not a complete one", with the part before the @ offered as a username and a real domain offered for Recon |
| `test@bücher.example` | email | 400 | Every source fails | **fixed in PR 1** (was broken, R5) |

### IPs and ASNs (Recon)

| Input | Detected as | Server | Result | Status |
|---|---|---|---|---|
| Public IPv4 (the address of crawlr.lol) | ip | 200 | ASN, InternetDB, redirects and tech answered. TLS and headers: "The TLS handshake failed", correct for a shared edge address | works |
| `2001:db8::1`, `::1`, `[2001:db8::1]` | **username**, nothing runs | `host` accepts all three. `redirects` answers 400 for the bare form and works with brackets. `[2001:db8::1]:443` is a 400 | The page cannot start an IPv6 case at all | **fixed in PR 1** (was broken, R6). A zone such as `%eth0` is refused |
| `10.0.0.1`, `192.168.1.1`, `127.0.0.1`, `192.0.2.1` | ip | TLS, headers, redirects: "CrawlR only connects to public internet hosts" (good). ASN: `found`, with an AS number and the org "10.0.0.1 - bgp.he.net", which is a page title. InternetDB: answered with ports for `10.0.0.1` | Half the cards refused, the other half showed data that is not about the visitor's network | **fixed in PR 6**: refused once, before a run starts, with one sentence naming the kind of address ("This is a private network address. CrawlR only looks up public addresses, so nothing was asked."). The server answers 400 with the same sentence on every route that takes an address |
| `999.1.1.1`, `1.2.3` | **username** | 400 from the IP routes; the username routes take it | Correction to the first audit: these are made of handle characters, so they are searched as a username, not dropped. **PR 4** says so under the box ("Not an IP address ... It will be searched as a username"). Before that the page did not say that the text was not a valid IP address (PR 4, with the "Domain or username?" prompt) | open (R4) |
| `192.0.2.1:8080` | **username** | accepted, port dropped | Nothing runs | **fixed in PR 1** (was broken, R3) |
| `192.0.2.1/24` | **phone** on the landing box, ip in the Recon box | accepted, prefix dropped silently | A CIDR is read as a phone number | **fixed in PR 1**: read as the address, and the line under the box says so. A prefix is not a target of its own |
| `http://192.0.2.1/` | **username** on the landing box, ip in the Recon box | accepted | Same split as a domain URL | **fixed in PR 1** (was broken in two boxes, R3) |
| `AS13335`, `as13335` | asn | 200 | Full ASN detail | works |
| `as 13335`, `13335` | username | n/a | Searched as a handle | `as 13335` **fixed in PR 1**. A bare `13335` stays a handle |

### Other modes

| Mode | Case | Result | Status |
|---|---|---|---|
| Hash | EICAR MD5 | CIRCL and OTX answered, recognised as the test file. MalwareBazaar and ThreatFox are reported as failed (no server key), on local and production | works; two sources need `ABUSECH_AUTH_KEY` |
| Phone | `+1 202 555 0100` | Offline plan answered, one finding | works |
| Headers | A six-line sample | Verdict, hops and authentication results | works |
| Headers | Short or empty text | 400 "Headers too short", shown in the result area | works |
| Dorks | Name and handle | Query built; a handle with a space was not quoted when it was the only field | **fixed in PR 8**: a handle that is not one plain word is searched as an exact phrase |
| Decoders | Base64, URL, hash, coordinates, VIN | In the browser. VIN asks NHTSA; the CSP allows that host | not exercised (no browser run), code read only |
| AI | all | Not called | not tested |

## 3. Root causes

| ID | Root cause | Where |
|---|---|---|
| R1 | **A username the validator refuses is dropped without a message.** `investigate.js` checks the handle against the server's pattern (`handleOk`) and, when it fails, sends nothing: one grey "Username tools skipped" row in the run log and an empty case. No sentence under the box, no suggestion. Anything the detector cannot place lands here, because "username" is its fallback: a handle with a space, a non-Latin handle, a malformed email, a malformed IP | `core.js` `detect()`, `investigate.js` `run()` |
| R2 | **A multi-word name only asks the five name directories.** They index legal names. The handle variants the server already builds (`handles` in the name search answer: joined, dot, underscore, hyphen, initial plus family name) are listed for a click and never searched. Two words that are an online alias find nothing, and the joined handle that would have matched is not tried | `investigate.js` `run()` name branch, `modules/name_search.py`, `names.js` |
| R3 | **There is no shared normalizer.** `detect()` sees the raw text. Only the Recon box strips a scheme and a path, with its own regex, and it misses a port, a trailing dot, a query without a slash and `//host`. The server's `validate.host` handles nearly all of these, but the page never gets that far. A comma anywhere means "multi", which is a toast and nothing else | `core.js`, `app.js`, `recon.js` `run()`, `core/validate.py` `host()` |
| R4 | **A dotted name is a domain only if its last label is on a fixed list of about 190 TLDs.** Anything else (`.example`, `.photography`, most newer TLDs) is a username, and the username tools then run on it. The list exists so that `john.smith` is not read as a domain, but the cost is silent wrong results, and there is no "did you mean the domain?" prompt. A `www.` host is not offered as its parent | `core.js` `TLDS`, `isDomain()` |
| R5 | **No IDN handling.** A Unicode domain fails the page's ASCII pattern and the server's `HOSTNAME_RE`. Nothing converts it to its `xn--` form. The same for the domain part of an email | `core.js` `RE.domain`, `core/validate.py` `host()`, `email()` |
| R6 | **IPv6 is unknown to the page.** `RE.ip` is IPv4 only. The server accepts IPv6 in `host()`, but `http_url()` builds `https://2001:db8::1`, which does not parse, and `host()` reads `[v6]:port` as invalid | `core.js` `RE.ip`, `core/validate.py` `host()`, `http_url()` |
| R7 | **Private and reserved addresses are not refused in one place.** Sources that connect go through `core/netguard.py` and refuse clearly. Sources that ask a third party about the address (bgp.he.net, InternetDB) do not check, and return whatever that site says about `10.0.0.1`. The ASN module also takes the org name from a page title when the page has no AS record | `modules/asn_lookup.py`, `modules/internetdb.py`, the routes in `recon_infra.py` and `recon.py` |
| R8 | **Detection order lets the phone and username rules take malformed network input.** `192.0.2.1/24` matches the phone pattern (digits in groups). `as 13335` and `13335` fall to username | `core.js` `detect()`, `looksLikePhone()` |
| R9 | **"Does not exist" is not a state.** `run_dns` catches every exception and returns an empty list, so NXDOMAIN, a timeout and "no records of this type" all look the same. Email security and DNS hardening then grade a domain that is not there. WHOIS reports "Whois command returned no output" as an unknown error. The page shows a mix of "nothing found" and "name lookup failed" and never says that the domain is not registered or does not resolve | `modules/dns_lookup.py`, `email_posture.py`, `dns_depth.py`, `whois_lookup.py` |
| R10 | **Email text is validated but not cleaned.** Angle brackets, `mailto:` and a display name are refused instead of being stripped. Case is left to each module. A plus-address is searched literally with no offer to search the base address as well | `core/validate.py` `email()`, `core.js` `RE.email` |
| R11 | Dork builder: a handle that is the only field is not quoted, so two words are searched loosely | `tools.js` `buildDork()` |
| R12 | **Outside sources that fail every time.** AlienVault OTX and Anubis timed out in all four passive discovery runs, local and production. crt.sh failed in about half its calls (three HTTP errors and one timeout locally, a timeout in production). In production the Subdomains answer then came back with `ct_summary: null` and no certificate history, and the failure is only recorded inside the wildcard block. The harvester's timed-out tasks are never awaited, so the server logs "Task exception was never retrieved" for each | `modules/harvester.py`, `modules/crtsh.py`, `modules/subdomain_enum.py` |
| R13 | **WHOIS takes about 10.5 seconds for every domain**, on local and production, for domains that answer. Not yet traced: either the first attempt fails and the retry pause runs every time, or the library follows a slow referral | `modules/whois_lookup.py` |
| R14 | **A transient failure is cached.** `email-accounts` keeps a failed answer for 10 minutes, so one DNS blip makes the source fail for the next ten minutes whatever is typed. By design, but the card does not say the answer is a cached failure | `modules/email_accounts.py` |
| R15 | **A full run can exhaust the local resolver.** A Sherlock run, a Maigret run and a subdomain check in the same minute made every lookup on the test machine fail for about 75 seconds ("A name lookup failed"), which then failed XposedOrNot, Gravatar, GitHub, keys.openpgp.org and all four hash sources at once. Seen locally only; likely the LAN resolver's own rate limit. Production was not seen to do this, but the tools share one process and one resolver there too | `modules/sherlock.py`, `modules/maigret_mod.py`, `core/dnspool.py` |

| R16 | **Letter case changes Sherlock's answer on a few sites.** The handle is sent as typed. With DNS stable, two runs per spelling: OpenStreetMap and VirusTotal reported the account only for `Err0ric`, and Docker Hub only for `err0ric` (its names are lower case). Envato Forum and Twitch flickered between runs of the same spelling, which is noise, not case. Most sites do not care, so one sweep is right; the few that want one spelling need it per site. **Fixed:** the sweep keeps the handle as typed (lower-casing it would lose OpenStreetMap and VirusTotal), and a handle with a capital gets one more short run, lower case, against `LOWER_CASE_SITES` only. A row found that way carries `searched_as`. The list holds one site, on evidence; the page does not show `searched_as` yet (PR 3 uses the same field for name variants) | `modules/sherlock.py` |

### Outside sources, as seen

| Source | Local | Production | Note |
|---|---|---|---|
| Sherlock, Maigret, Holehe | ok | ok | Holehe exits with code 1 after a complete run; harmless, logged as a warning |
| GitHub, profile sources, name directories | ok | ok | |
| Platform check | Instagram read, Facebook unknown | Instagram and Facebook "blocked" (login wall) | Expected from a datacenter address, and labelled as blocked |
| XposedOrNot, Gravatar, keys.openpgp.org | ok | ok | Failed locally only during R15 |
| crt.sh | failed about half the time | timed out | R12. Still unreliable: it is a free service. **PR 7** shows the failure on the Subdomains, Certificate history and Domain harvest cards |
| CertSpotter, HackerTarget, RapidDNS, urlscan, Wayback | ok | ok | CertSpotter timed out once |
| AlienVault OTX, Anubis (passive discovery) | timed out every run | timed out every run | R12, **fixed in PR 7**. Neither was timing out. OTX passive DNS now answers 403 "Authentication required" without an account key: removed. Anubis moved to the host its README documents (`anubisdb.com`): the address was updated and it answers |
| WHOIS | ok, slow | ok, slow | R13 |
| bgp.he.net, RIPE stat, ARIN RDAP | ok | ok | R7 for private addresses |
| InternetDB | ok | ok | R7 |
| MalwareBazaar, ThreatFox | failed, no key | failed, no key | Expected; needs `ABUSECH_AUTH_KEY` on the server |
| House Gemini key | not configured | present (`/api/quota` reports it) | AI not called |
| Hunter, Shodan, NumLookup | not called | not called | Need a visitor's key |

### Production against local

Same build, same behaviour on all 26 requests: the same 400s, the same empty DNS answer for a domain that does not exist, the same slow WHOIS, the same three passive sources timing out. The differences are the ones an outside site decides: Instagram and Facebook block the production address, and crt.sh timed out there where it answered once locally.

## 4. Fix plan

One PR per root cause, in this order. Each one updates the tables above.

| PR | Fixes | What changes | Tests |
|---|---|---|---|
| 1, **done** | R3, R5, R6, R8, R10 | **One normalizer**, written twice from one fixture file as the phone cleaner already is: `core/normalize.py` and `normalizeTarget()` in `core.js`, with `tests/fixtures/target_text.json` asserted by both suites. It returns a kind, a cleaned value and, when the text cannot be used, a sentence. It trims, strips `mailto:`, angle brackets, a scheme, credentials, a port, a path, a query, a fragment and a trailing dot, lower-cases hosts and email domains, converts an IDN to its `xn--` form (and keeps the Unicode form for display), reads IPv4 and IPv6 with or without brackets, and reads `AS 13335`. All three boxes call it before `detect()`, and `validate.host`, `email` and `http_url` are built on it | The whole matrix of section 2 as fixture pairs, on both sides |
| 2, **done** | R1 | **No silent nothing.** When the cleaned text is no usable target, the sentence from the normalizer goes under the box and the case says "Not searched", as name and phone cases already do. When it could be something else, it offers that: "Search `Err0ric` as one handle", "Search this as a name", "Open the domain in Recon" | Route tests for each 400, JS tests for each message |
| 3, **done** | R2 | **Names also try handles.** A name case runs the directory search as now, then checks the variants the server already builds (joined, dot, underscore, hyphen, initial plus family name, capped at 6) through the existing light probe (`handle-probe`: GitHub, the platform check, Bluesky), one at a time with a pause, and shows which variant matched. Sherlock and Maigret stay a click on a matched variant, never automatic. Two words with a digit (`Err 0ric`) get the same treatment as a handle with a space. Adult and dating sites are never part of it. To decide: whether this runs automatically or behind one "Try these handles" button | Unit tests for the variant generator over the matrix, route tests on recorded answers |
| 4, **done** | R4 | **Dotted names.** Keep the TLD list as a hint, not a gate: a dotted name whose last label is not on the list gets a choice under the box ("Domain or username?") instead of a silent username run. A `www.` host offers its parent domain | `detect.test.mjs` cases |
| 5, **done** | R9 | **A domain that does not exist says so.** `run_dns` returns a state per record type (`found`, `none`, `nxdomain`, `failed`). When the name is NXDOMAIN from two resolvers, Recon shows one notice, "This domain does not resolve", and the checks that would only grade an absent domain are skipped with that reason. WHOIS maps "no output" and "no match" to "not registered or not published", not an unknown error | Recorded resolver answers |
| 6, **done** | R7 | **Private and reserved addresses** are refused once, in the normalizer's answer, with one sentence ("This is a private address; CrawlR only looks up public ones"), before any third party is asked. The ASN module stops reading an org name out of a page title | Unit tests per range, v4 and v6 |
| 7, **done** for R12 and R13 | R12, R13, R14, R15 | **Outside sources.** Check the OTX and Anubis endpoints against their documentation and fix or retire them (retiring a source needs your OK). Await the harvester's cancelled tasks. Show a crt.sh failure on the Subdomains and Certificate history cards. Trace the 10 second WHOIS. One retry with backoff on a connection or DNS error for the single-request sources (XposedOrNot, Gravatar, InternetDB, RIPE). A cached failure says it is one and offers "Try again". Look at whether the username tools need their own resolver budget | Recorded responses, no live calls |
| 8, **done** | R11 | Quote a multi-word handle in the dork builder | `tools` unit test |

Decisions (owner, 2026-12-14):

1. PR 3 is a hybrid: the light existence checks for up to 6 handle variants run automatically for a name; the full Sherlock sweep of a variant is a button.
2. PR 4 shows a "Domain or username?" prompt for a TLD that is not on the list.
3. PR 7 may retire OTX or Anubis if the public endpoint is really gone, after checking that it is not rate limiting or a new sign-in requirement. Any free replacement is named here first, and the removal is said on the card or in the changelog.
4. The responsible-use gate may be accepted in a local browser for click-throughs. Never on production.
5. R16: the case difference is real, so case is normalized per site, with a test (`tests/test_sherlock_case.py`).

Known limits of PR 1:

- A profile URL (`https://github.com/somebody`) was read as its host and opened Recon on the site. **PR 4** offers both readings: "Search somebody as a username" and "Open github.com in Recon".
- An emoji domain is spelled by browsers and refused by the server's stricter IDNA rules, so it gets a 400 with a sentence. No such name is in the shared fixture.
- Clicked through in a local browser: the landing box with a URL that has a port, a path and a query (Recon ran on the host), and the "Read as" line in all three boxes.

Known limits of PR 2:

- The message is the page's own sentence for each kind of refusal, not the server's one sentence for all of them: the page refuses before any request, by the same rule (`tests/fixtures/handle_text.json` is asserted by both suites).
- An email address the page accepted and the server refused (two dots in a row) showed as every source failing. **PR 4** put the email rule in a shared fixture (`tests/fixtures/email_text.json`): the page now reads as an email exactly what the server takes, and says which rule the rest breaks.
- Clicked through in a local browser: `Err 0ric`, half an address, a handle with a tag, a non-Latin handle, the offer button, and the tagged-address notice.

Known limits of PR 3:

- The check is the light probe only (GitHub, the platform check, Bluesky). A site that blocks a server is "could not be checked" on the row, never "not found". From a home connection several of the platforms block, so a row often says both.
- Only whether an account exists is kept. No name, bio or picture from the probe is stored for a spelling: an account that exists is not shown to be this person's.
- Six probes start with the case. The probe route allows 10 a minute for one visitor, so a second case of spellings inside the same minute shows some rows as "could not be checked: rate limited". Nothing is queued or retried.
- A name with a suffix or a middle initial is spelled by the server's patterns, which the page's own generator does not reproduce exactly. The page only spells text that is not a name; `tests/fixtures/handle_variants.json` holds the names both sides agree on.
- There is no switch for the checks in the Sources panel. Switching Name search off also switches them off for a name.
- Clicked through in a local browser: `Err 0ric` live (six checks, rows, buttons), and a name case with the two requests stubbed to an invented name, so that no real person's name was searched.

Known limits of PR 4:

- Every dotted name whose ending is not on the page's list gets the question, `john.smith` included. There is no full list of top-level domains in the page, so it cannot tell a real ending from a surname. The Investigate box does not wait: it searches the handle and offers the domain beside it.
- Profile addresses are read for GitHub, X, Instagram, Reddit, LinkedIn, TikTok, YouTube (`/@name`), Twitch, and any host with `/@name` or `/users/name` (Mastodon style). A YouTube channel id, a post, a repository or a company page is not a profile address and opens as the site.
- A handle read from an address is searched as typed in the address. For a Mastodon-style address the instance is not part of the search.
- `josé.garcía` (letters outside ASCII in the ending too) stays text and gets the "Not searched" sentence.
- Clicked through in a local browser: the landing box (profile address, `john.smith`, `www.`, numbers, a bad address, Enter waiting on the buttons), the Investigate box (a profile address runs the handle) and the Recon box (`crawlr.test` runs as a domain).

Known limits of PR 5:

- The sources that connect to the name (TLS, HTTP headers, redirects and the like) are still asked, and still show "A name lookup failed" on their own cards and in the failed count. The notice names them as expected. They are not skipped, because Recon starts every source at once and does not wait for DNS.
- "Does not resolve" is said only when 8.8.8.8 and 1.1.1.1 each answer NXDOMAIN. One of them failing makes it unknown, and the page then says nothing about existence.
- A registered domain with no DNS at all (no name servers delegated) is NXDOMAIN too, so it reads "does not resolve" while WHOIS shows its record. Both cards are right; the notice lists "never registered" only as one possibility.
- Lookalike domains still runs for a name that does not exist. It answers about other names, so it was left alone.
- A record type that timed out is listed on the DNS card as "No answer for". Email security and DNS hardening keep their own lookups, which were already strict about failed answers.
- Clicked through in a local browser on `does-not-exist.example`. `example.com` was run through the four modules from a script, not through the page.

Known limits of PR 6:

- The refusal on the page is a toast and the line under the Recon box. No case is opened for a refused address, so nothing is saved to History.
- On the landing box the line still reads "Runs in Recon" before the sentence that says it will not be searched.
- The kind of address ("private network", "loopback", "link-local", "carrier NAT", "documentation", "multicast", "reserved") comes from a table kept twice, in `core/validate.py` and `core.js`, with `tests/fixtures/ip_scope.json` asserted by both. Whether an address is refused at all is decided by the outbound guard's rule, not by the table.
- A domain that resolves to a private address is still accepted as a target. The sources that connect refuse it as before, and Network owner and Exposure now refuse it too instead of asking an outside site about the private address.
- The bgp.he.net fallback still reads the AS number from the page with a loose pattern. It no longer takes an owner name from the page title, so a fallback answer has an AS number and no owner. The fallback was not exercised live: RIPE stat answered for the public address tried.
- Clicked through in a local browser: `10.0.0.1` from the landing box, an IPv6 link-local URL in the Recon box (no request was sent for either), and a full run on `1.1.1.1`.

What PR 7 found:

- **The "timed out every run" reading was wrong.** `modules/harvester.py` called `error_fields` without importing it. Any source that failed raised a second error inside its own error handler, the task died, and the report filled the gap with "timed out". That is also where "Task exception was never retrieved" came from. With the import in place each failure says what it was.
- **AlienVault OTX** passive DNS: `403 {"detail": "Authentication required"}` in 0.2 s for `example.com`, with CrawlR's own request. This is a new account-key requirement, not rate limiting (a rate limit is 429, and the hash lookup's OTX call, `indicators/file/.../general`, still answers 200 without a key). The harvester is a keyless list, so OTX was removed from it. The answer carries `removed_sources` and the Domain harvest card says so. **Free replacement:** none is needed for coverage, since HackerTarget and RapidDNS are passive DNS already. OTX itself could come back as a bring-your-own-key source with a free OTX account key; that is a new key setting and Eric's call.
- **Anubis:** the old host answers 403 from its CDN. The project's README (`jonluca/Anubis-DB`) documents `https://anubisdb.com/anubis/subdomains/:domain`, which answers 200. Same source, new host.
- **WHOIS at 10.5 s (R13):** the registry answers in under half a second. The library then follows the referral to the registrar's WHOIS server, and for Porkbun domains that server never answers, so the library's 10 s default ran out every time. Each hop now gets 4 s; `crawlr.lol` takes 4.5 s and returns the same record.

Known limits of PR 7:

- **R14 and R15 are not in it.** A cached failed answer from `email-accounts` is still not labelled and has no "Try again", and the username tools still share one resolver budget. Both need their own change.
- crt.sh still fails often. The cards now say so; nothing makes it answer.
- The one retry is only for a request that never reached the source (connection refused, connect timeout, name lookup). A slow or rate-limited answer is not retried.
- A WHOIS record that only the registrar holds (registrant detail on some `.com` domains) is lost when the registrar takes more than 4 s.
- The spoofed-browser check was not done: a different User-Agent was not tried against OTX or the old Anubis host, since getting round a block is not something CrawlR should do anyway.
- Run live, local: the harvester on `example.com` and `crawlr.lol`, WHOIS on both, and one Recon run on `crawlr.lol` in the browser in which crt.sh failed and all three cards said so. No "Task exception" line in the server log.

Known limits of PR 8:

- A handle that is one plain word (letters, digits, `_`, `.`, `-`) is still left bare, as before: a search engine reads one word the same with or without quotes. Anything else, including a handle that starts with `-` or contains `:`, is quoted so it cannot act as a search operator.
- A leading `@` is taken off a handle, and a quote mark inside any field is dropped.
- The three search buttons open the query on Google, Bing or DuckDuckGo. They were not clicked in testing: the query text was read on the page.

What PR 9 found (R14, R15):

- **R14.** A saved `email-accounts` answer in which a lookup did not answer now says that it is one, how old it is, and offers "Try again". The server asks its sources again only when that saved answer is at least 30 seconds old, so the button cannot become a retry loop. A complete saved answer is never asked again.
- **R15, measured.** Maigret on `Err0ric`, with a four minute pause before each group:

| Connections | First run | Run started straight after |
|---|---|---|
| 20 | 16 accounts, 25.7% of sites not reached | 0 accounts, 99.8% not reached |
| 40 | 16 accounts, 28.5% not reached | 0 accounts, 99.8% not reached |
| 100 (default) | 19 accounts, 14.9% not reached | 0 accounts, 97.7% not reached |

  The number of connections makes no difference. One sweep of about 500 site names uses up the resolver's allowance and the next sweep fails nearly every lookup, whichever of Maigret's two resolvers is used. A one-per-second lookup of a single name through the system resolver kept answering throughout, so it is the bulk of different names that is refused. Seen on the test machine's network only; production was not measured.
- **The part that was a bug.** A starved run came back as `total: 0, sites_checked: 509` with no error: "nothing found" for a run that reached almost nothing. Maigret prints its own share of unreached sites; from 50% up the answer is now a failed source ("Maigret could not reach 99.8% of its sites, most of them because a name lookup failed. That says nothing about this handle."), and below that the card says what share was not reached.

Known limits of PR 9:

- The resolver starvation is not fixed. A second Maigret run within a few minutes of the first still fails on this network; it now says so. Lowering the connection count does not help, so it was left at Maigret's default (`MAIGRET_CONNECTIONS` changes it).
- Even a good run misses 15 to 29% of Maigret's sites here. The card says so; the sites are not asked again.
- Sherlock was not measured for the same thing. It may have the same silent gap.
- "Try again" was clicked through in a local browser with the server's answers replaced by recorded shapes, not against the live sources.

## PR 10: what a name search does not cover

Raised by the owner: a name search for someone with a large presence online "didn't bring up anything". No name of a real person was run to check it; this is from reading the code.

- **Cause.** A name is asked of Wikidata, GitHub (profile name), ORCID, OpenAlex and Bluesky. None of the large social sites offers a free name search without an account, and the repo does not scrape them, so a person who is not a researcher, a developer or on Bluesky comes back empty. The empty answer read as "nothing about this person", which it never was.
- **Already there.** The case ends with a "Search the web" group: Google, Bing, DuckDuckGo, LinkedIn, Facebook and two people-search sites, each opened only on a click.
- **Added.** Five more rows in that group, one each for Instagram, X, TikTok, YouTube and Reddit. Each is a Google search for the exact name held to that site, built by `dorkQuery`, with no location, employer or keyword in it. Nothing is requested until the row is clicked.
- **Said on the page.** The group's lead now says which sites the directories do not cover, and the "No directory had this name" notice says that this is not "not on the internet".

Known limits of PR 10:

- CrawlR still does not read any of these sites for a name. The rows are searches the investigator runs by hand, and their results are not in the ledger, the brief or the report.
- A search engine source that CrawlR asks itself would close the gap. Every one found needs a key or a paid plan, so it is a decision for the owner and was not added.
- The links were checked for their text only. No search was opened.

## PR 11: Sherlock's unreached sites, and the spelling a row was found under

- **Sherlock had the same blind spot as Maigret.** It was run with `--print-found`, so its report held only the accounts found. A run in which no site could be reached was indistinguishable from "no accounts". It now runs with `--print-all`, and CrawlR counts the sites answered "Unknown" (not reached) or "WAF" (a bot check in the way). From half of the sites up the run is a failed source; below that the answer carries `sites_checked` and `unreached_percent` and the card says what share is unknown.
- **Measured** on `Err0ric`, two runs started one after the other, twice: 413 sites, 12 or 13 not reached and 20 behind a bot check each time (about 8%), 17 or 18 accounts found. Sherlock did not starve on a second run the way Maigret does on this network. So this is a guard for a case that was not reproduced, not a fix for one that was seen.
- **`searched_as` is shown.** When Sherlock finds an account only under the lower-case spelling of a handle typed with a capital, the ledger row and the card say "found as jdoe, not as typed". The value is shown only if it reads as a handle.

Known limits of PR 11:

- The few rows a mostly-unreached run did find are dropped with it, as for a run that timed out.
- The lower-case second run covers a handful of sites and is not judged this way.
- Not measured on production.

## PR 12: production smoke test, and the handle-check limit

Production (crawlr.lol, the build up to PR 10) was run through eleven cases on 2026-12-15, with the owner's handle and domain and reserved names only: a one-word handle, a handle with a space, an invented name, a profile address, a URL with a path, an IDN, IPv6, an email, an unlisted TLD, a name that does not exist and a private address. Every case behaved as it does locally.

Differences from local:

- **Maigret does not starve on production.** Three runs started one after the other found 18, 19 and 18 accounts with 16 to 18% of sites not reached. The starvation recorded under PR 9 belongs to the test machine's network.
- **OpenAlex was rate limited** on the name search. The page said so.

Found there, true everywhere:

- **A second case of spellings inside a minute lost two of its six checks.** The probe route allowed 10 a minute and each such case sends six. It now allows 20, so three cases in a row finish and a fourth is refused. (This replaces the "10 a minute" limit noted under PR 3.)
- **The case's head line** said "6 spellings checked" when two had been refused. It now adds "2 could not be checked".

Maigret and letter case, measured the same day on `Err0ric` and `err0ric`, two runs each with a pause before every run:

- 19 accounts as typed, 18 in lower case, about 14% of sites not reached each time.
- No site answered for the lower-case spelling only, so Maigret has no site like Sherlock's Docker Hub and needs no second lower-case run.
- OpenStreetMap answered for the typed spelling only, both times. Its names keep their case, so lower-casing the handle for Maigret would lose it. The handle is sent as typed, as before.
- Championat and Steam came and went between runs of the same spelling: noise, not case.

## PR 13: a name search of the social sites

The gap named under PR 10: no large social site can be asked for a name without an account. A search engine has read their public profile pages, so the name is searched there.

- **Source.** Brave Search's web search API, chosen by the owner from a comparison of eight providers made from their own pages on 2026-12-15. Google's Custom Search JSON API is closed to new customers and ends on 2027-01-01. Brave has an index of its own, documents the exact phrase and `site:` operators, and has no clause against searching for a person.
- **Key.** The investigator's own, entered in Settings and sent in a header. CrawlR has no key of its own. A month of Brave's free credit is about 1,000 requests, and one search is six.
- **What is asked.** `"the name" site:instagram.com`, and the same for X, TikTok, YouTube, Reddit and LinkedIn. Location, employer and keyword are not sent.
- **When.** On a click, never with the case. Three searches a minute per visitor on the server, ten per page load in the browser.
- **What comes back.** The address of a profile page, the handle in it and the page title. A post, a video, a search page or an address on any other host is dropped, on the server and again in the browser. No snippet, picture or date is read.
- **What it is not.** A row is a candidate that carries the name. It is not a finding, it is not in "What we know", the brief, the report or the AI input, and it is not saved with the case or exported: Brave's terms allow transient use only, and the rows are kept out of the case's data so that this holds by construction.
- **States.** Per site: found, answered with nothing, or could not be asked. A rejected key and a key with no credit left stop the search and say so.

Known limits of PR 13:

- **Not run against Brave.** No key was available. The request and the answer's shape are written from Brave's API reference, and the tests replay that shape. Whether Brave's index holds enough Instagram, X and TikTok profile pages to be useful is not known until a real key is tried.
- A key entered on crawlr.lol passes through CrawlR's server on its way to Brave, as the Hunter and Shodan keys do. Brave's terms say a key is not to be shared with a third party; whether a hosted tool acting for the key's owner counts is for the owner of the key to judge. Running CrawlR locally avoids the question.
- Facebook is not searched: its profile addresses have no one shape to tell from its other pages.
- The rows are gone on reload. That is the price of not storing them.

## PR 14: a web search for a name

Reported by Eric: a search of his own name returned a list of people and nothing about him, while the same name in a search engine is informative.

Cause: a name case asked five directories of people (Wikidata, GitHub, ORCID, OpenAlex, Bluesky) and offered links that open a search engine in a new tab. Nothing searched the web. PR 13 added Brave Search, but held to six social sites and to profile addresses only.

What changed:

- `POST /api/recon/web-search` (`modules/web_search.py`): one request to Brave Search with the investigator's own key, for the exact name. The location, employer and keyword boxes of the name case, which until now only ranked candidates, go into the query as phrases of their own. Six calls a minute per visitor.
- A "Web search" panel on a name case (`static/v2/js/websearch.js`): up to 20 pages in the engine's order, each with its title, host and snippet. A result that is a profile page on a known site offers "Investigate this" for its handle.
- Limits kept from Eric's conditions for PR 13: on a click, behind the gate, own key, not saved, not exported, not given to the AI. Phone numbers are taken out of titles and snippets, and a people-search site keeps its link and loses its snippet, so the panel does not gather addresses and phone numbers about a person. Adult and dating hosts are left out.
- New link kind `web_result`, which may be a homepage (a person's own site is one) and is never used for a finding.

Still true after this:

- A common name with no detail typed is still a mixed list. The panel says so and points at the three boxes.
- Brave's index is smaller than Google's and it does not personalise, so results differ from a search made in a browser.
- GitHub candidates still show a login only until "Show profile" is pressed.
- Not run against Brave: no key was available. The tests replay an answer written from Brave's API reference.

## PR 15: name candidates that say who they are

- GitHub's user search returns logins only, so GitHub rows of a name case were a bare login until "Show profile" was pressed. The search now reads the first accounts itself (8 with `GITHUB_TOKEN`, 3 without, 4 seconds for all of them) and the rows carry name, bio, location and company. A read that fails leaves the row as before, with its button. The anonymous number is small on purpose: the 60 requests an hour without a token are shared with every other GitHub lookup.
- The keyword box takes a handle. An account with exactly that handle is marked "matches keyword", ranked first and read first.
- A web search result that is the page of an account the directories also returned is tagged "also a candidate below".

Still true: without `GITHUB_TOKEN` on the server only three GitHub rows are read. A token is free and raises that to eight and the hourly budget to 5,000.

## PR 16: the spelling a row was found under, on the tool card

The Sherlock and Maigret cards list their first eight rows. A row found under another spelling than the one typed ("found as err0ric, not as typed") could sit past them and never show its note: on production the Docker Hub row did. Those rows are now listed first on the card. No change to what is searched or found.
