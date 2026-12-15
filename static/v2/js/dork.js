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
