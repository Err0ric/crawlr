// The search query the Dorks tool builds. Pure: no page, no request. tools.js draws it.
//
// Every value is searched as an exact phrase, in quotes, with one exception: a handle that is a
// single plain word is left bare, as a search engine reads it the same way. A handle with a
// space or any other character is quoted like the rest, so "Jane Doe" typed as a handle is not
// searched as two loose words. A quote mark inside a value is dropped: it would end the phrase.
const phrase = (s) => `"${s.replace(/["“”]/g, "").replace(/\s+/g, " ").trim()}"`;
const clean = (v) => String(v ?? "").replace(/["“”]/g, "").replace(/\s+/g, " ").trim();
const PLAIN_WORD = /^[A-Za-z0-9_][A-Za-z0-9_.-]*$/;
// A handle is written with or without its @. The search is for the name itself.
const handleOf = (v) => clean(v).replace(/^@+/, "");

export function dorkQuery({ name, handle, email, location, employer, keywords, sites } = {}) {
  const who = clean(name), user = handleOf(handle);
  const parts = [];
  if (who && user) parts.push(`(${phrase(user)} OR ${phrase(who)})`);
  else if (who) parts.push(phrase(who));
  else if (user) parts.push(PLAIN_WORD.test(user) ? user : phrase(user));
  for (const x of [location, employer, email].map(clean)) if (x) parts.push(phrase(x));
  const kws = String(keywords ?? "").split(",").map(clean).filter(Boolean);
  if (kws.length === 1) parts.push(phrase(kws[0])); else if (kws.length > 1) parts.push(`(${kws.map(phrase).join(" OR ")})`);
  const where = [...(sites || [])].map((s) => String(s)).filter(Boolean).map((s) => (s.startsWith("filetype:") ? s : `site:${s}`));
  if (where.length === 1) parts.push(where[0]); else if (where.length > 1) parts.push(`(${where.join(" OR ")})`);
  return parts.join(" ");
}

// ---- searches for one handle, for the sites CrawlR cannot read ------------------------------------
// LinkedIn, Instagram, Facebook and X turn away a server that asks for a profile, so asking again
// burns a request for the same refusal. A search engine has usually read the page already. These
// are the searches for that: text to copy into a search engine, never a link, because a search
// address would carry the handle in its query. Nothing here makes a request.
//
// The handle is always an exact phrase here, so a short handle is not matched inside longer words.
export const HOSTILE_SITES = { LinkedIn: ["linkedin.com/in"], Instagram: ["instagram.com"], Facebook: ["facebook.com"], X: ["x.com", "twitter.com"] };
// The link-in-bio hosts a person's page may sit on. Adult and dating hubs are never in this list.
export const LINK_PAGE_HOSTS = ["linktr.ee", "beacons.ai", "carrd.co", "bio.link", "lnk.bio", "solo.to", "taplink.cc", "campsite.bio"];
const sitesOf = (hosts) => (hosts.length === 1 ? `site:${hosts[0]}` : `(${hosts.map((x) => `site:${x}`).join(" OR ")})`);
// [{ id, site, label, query }]: one search per site named in `sites` (default: all four), then
// one for the link-in-bio hosts. [] for a handle that is empty once cleaned.
export function handleDorks(handle, { sites = Object.keys(HOSTILE_SITES), linkPages = true } = {}) {
  const user = handleOf(handle);
  if (!user) return [];
  const out = [];
  for (const site of Object.keys(HOSTILE_SITES)) if ([...sites].includes(site)) out.push({ id: `site:${site}`, site, label: `${site} profiles`, query: `${phrase(user)} ${sitesOf(HOSTILE_SITES[site])}` });
  if (linkPages) out.push({ id: "link-pages", site: "", label: "Link-in-bio pages", query: `${phrase(user)} ${sitesOf(LINK_PAGE_HOSTS)}` });
  return out;
}
