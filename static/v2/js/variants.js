// Spellings of a name or of text with spaces, as handles, and the light check of each.
//
// A name search asks directories that index legal names, and text with a space is no username
// at all. Either way the person may simply use the words run together. So up to MAX_SPELLINGS
// spellings are checked on their own when the case runs: one request each to CrawlR's light probe
// (POST /api/recon/handle-probe: GitHub, the platform check and Bluesky, cached for a day, never
// Sherlock or Maigret, never an adult or dating site). The full search of one spelling stays a
// click on its row.
//
// Only whether an account exists is kept, per site. No name, bio or picture from the probe is
// stored or shown here: an account that exists is not an account that belongs to this person,
// and the row says so.
import { handleUsable, handleOf, notSearchable, plural } from "./core.js";
import { readProbe, PROBE_SITES } from "./similar.js";

export const MAX_SPELLINGS = 6;
export const SPELLING_SOURCE = "Handle check";
export const SPELLING_DESC = "GitHub, the major platforms and Bluesky";
export const NOT_THEIRS = "An account that exists is not shown to be this person's.";
// The server's patterns for a name (modules/name_search.py handle_patterns), most likely first.
// tests/fixtures/handle_variants.json holds names both sides must spell the same way.
const ORDER = ["name", "givenfamily", "given.family", "given_family", "given-family", "gfamily", "givenmiddlefamily", "givenf"];
export const SPELLING_WORD = {
  givenfamily: "first and last word joined", "given.family": "with a dot", given_family: "with an underscore", "given-family": "with a hyphen",
  gfamily: "first letter + last word", givenf: "first word + last letter", givenmiddlefamily: "all words joined",
};
const FOLD = { "ß": "ss", "æ": "ae", "œ": "oe", "ø": "o", "đ": "d", "ð": "d", "ł": "l", "þ": "th", "ı": "i", "ħ": "h" };
// One word as handle characters: "O'Brien" -> "obrien", "Müller" -> "muller". A script with no
// ASCII form comes out empty; nothing is transliterated.
const ascii = (word) => [...String(word).toLowerCase()].map((ch) => FOLD[ch] ?? ch).join("").normalize("NFKD").replace(/[^a-z0-9]/g, "");
const isObj = (v) => !!v && typeof v === "object" && !Array.isArray(v);

// Text with spaces, as up to six handles: [{ value, pattern }]. One word gives none.
export function spellings(text) {
  const words = handleOf(text).split(/\s+/).map(ascii).filter(Boolean);
  if (words.length < 2) return [];
  const g = words[0], f = words[words.length - 1];
  const rows = [[g + f, "givenfamily"], [`${g}.${f}`, "given.family"], [`${g}_${f}`, "given_family"], [`${g}-${f}`, "given-family"], [g[0] + f, "gfamily"],
    words.length > 2 ? [words.join(""), "givenmiddlefamily"] : [g + f[0], "givenf"]];
  const out = [], seen = new Set();
  for (const [value, pattern] of rows) if (value.length >= 2 && handleUsable(value) && !seen.has(value) && seen.add(value)) out.push({ value, pattern });
  return out.slice(0, MAX_SPELLINGS);
}
// The handles of a name search answer that are checked on their own: the same six, by pattern.
export function pickHandles(handles) {
  const rows = (Array.isArray(handles) ? handles : []).filter((x) => isObj(x) && typeof x.value === "string" && handleUsable(x.value) && ORDER.includes(x.pattern));
  return rows.sort((a, b) => ORDER.indexOf(a.pattern) - ORDER.indexOf(b.pattern)).slice(0, MAX_SPELLINGS).map((x) => ({ value: x.value, pattern: x.pattern }));
}
// What a case checks on its own. A name: the picks from its directory answer. A username: only
// text with a space, which no username source can search as typed. Anything else: nothing.
export function caseSpellings(type, target, nameHandles) {
  if (type === "name") return pickHandles(nameHandles);
  if (type === "username" && notSearchable(target)) return spellings(target);
  return [];
}

// ---- the stored checks ---------------------------------------------------------------------
// { [handle]: { variant, checked_at, sources: { site: state } } | { variant, checked_at, error } }
// Read defensively, as a case or a case file may carry it: only a handle this case would check,
// only known sites and states, and nothing of a profile.
export function readSpellingChecks(raw, allowed) {
  const out = {};
  if (!isObj(raw)) return out;
  for (const { value } of (allowed || []).slice(0, MAX_SPELLINGS)) {
    const e = Object.hasOwn(raw, value) ? raw[value] : null;
    if (!isObj(e)) continue;
    const at = Number.isFinite(e.checked_at) && e.checked_at > 0 ? e.checked_at : 0;
    if (isObj(e.error)) { out[value] = { variant: value, checked_at: at, error: { error: String(e.error.error ?? "").replace(/\s+/g, " ").trim().slice(0, 200) || "The check failed.", error_code: String(e.error.error_code ?? "").slice(0, 40) } }; continue; }
    const probe = readProbe({ sources: e.sources, profiles: [] }, value);
    // No profile is kept, so readProbe turns "found" into "unknown". Put back what the entry said.
    if (!probe || !isObj(e.sources)) continue;
    const sources = {};
    for (const site of Object.keys(PROBE_SITES)) if (probe.sources[site]) sources[site] = e.sources[site] === "found" ? "found" : probe.sources[site];
    if (Object.keys(sources).length) out[value] = { variant: value, checked_at: at, sources };
  }
  return out;
}
// One probe answer as a stored check. null when it cannot be read.
export function checkFromProbe(raw, variant, now = Date.now()) {
  const probe = readProbe(raw, variant);
  return probe && Object.keys(probe.sources).length ? { variant, checked_at: now, sources: probe.sources } : null;
}
export const checkFailed = (variant, err, now = Date.now()) => ({ variant, checked_at: now, error: { error: String(err?.detail || err?.message || "The check failed.").slice(0, 200), error_code: err?.status === 429 || err?.code === "rate_limited" ? "rate_limited" : "request_failed" } });

const DOWN = ["blocked", "unknown", "rate_limited", "failed"];
const words = (xs) => (xs.length < 2 ? xs.join("") : `${xs.slice(0, -1).join(", ")} and ${xs[xs.length - 1]}`);
// One checked spelling in words. state: "exists" | "none" | "unknown" | "failed".
// "exists" and "none" are about the sites that answered; a site that did not is said, not counted as absent.
export function checkLine(e) {
  if (!e) return { state: "", text: "" };
  if (e.error) return { state: "failed", text: `Could not be checked: ${e.error.error}`, sites: [] };
  const asked = Object.entries(e.sources).filter(([, st]) => st !== "not_asked");
  const sites = asked.filter(([, st]) => st === "found" || st === "taken").map(([site]) => PROBE_SITES[site].label);
  const down = asked.filter(([, st]) => DOWN.includes(st)).length, answered = asked.length - down;
  const gap = down ? ` ${plural(down, "site")} could not be checked, so ${down === 1 ? "that one is" : "those are"} unknown, not absent.` : "";
  if (sites.length) return { state: "exists", text: `An account with this handle exists on ${words(sites)}.${gap}`, sites };
  if (!answered) return { state: "unknown", text: "None of the sites could be checked, so this is unknown.", sites };
  return { state: "none", text: `No account with this handle on the ${plural(answered, "site")} that answered.${gap}`, sites };
}
// The run log row for one spelling.
export const checkLog = (variant, e) => { const l = checkLine(e); return `${SPELLING_SOURCE} · ${variant} · ${l.state === "exists" ? `exists on ${words(l.sites)}` : l.state === "none" ? "no account found" : l.state === "unknown" ? "could not tell" : "failed"}`; };
// The group's first line and the notice, once something was checked.
export function checksSummary(list, checks) {
  const lines = (list || []).map((x) => checkLine(checks?.[x.value])).filter((l) => l.state);
  if (!lines.length) return "";
  const n = (st) => lines.filter((l) => l.state === st).length;
  const parts = [n("exists") && `${n("exists")} ${n("exists") === 1 ? "exists" : "exist"} on at least one site`, n("none") && `${n("none")} ${n("none") === 1 ? "was" : "were"} not found`, (n("unknown") + n("failed")) && `${n("unknown") + n("failed")} could not be checked`].filter(Boolean);
  return `${plural(lines.length, "spelling")} checked on ${SPELLING_DESC}: ${parts.join(", ")}. ${NOT_THEIRS} The full search of a spelling starts with the button on its row.`;
}
