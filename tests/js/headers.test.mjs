// The Headers tool: every verdict the server gives has its own words, no verdict is shown as
// "safe", and an entry saved by an earlier version still reads.
// Run: node tests/js/headers.test.mjs
import fs from "node:fs";

let failed = 0;
const ok = (cond, name) => { if (!cond) { failed++; console.log("FAIL", name); } };
const read = (p) => fs.readFileSync(new URL(`../../${p}`, import.meta.url), "utf8");

const tools = read("static/v2/js/tools.js");
const table = /const VERDICT = (\{[\s\S]*?\n\});/.exec(tools);
ok(table, "the verdict table is there");
const VERDICT = new Function(`return ${table[1]}`)();
const server = read("modules/email_auth.py");
const given = new Set([...server.slice(server.indexOf("def verdict(")).matchAll(/"([A-Z]{6,})"/g)].map((m) => m[1]));
ok(given.size === 4 && [...given].every((v) => VERDICT[v]?.text), `the page has words for ${[...given].join(", ")}`);
ok(Object.values(VERDICT).every((v) => v.cls !== "ok"), "no verdict is shown in green");
ok(/earlier version/.test(VERDICT.LEGITIMATE.text) && VERDICT.LEGITIMATE.label === "Checks passed", "an old saved entry says what it is");
ok(/AUTHENTICATED/.test([...given].join()) && /don't say who owns it/.test(VERDICT.AUTHENTICATED.text), "a confirmed domain is not a safe message");
ok(Object.values(VERDICT).every((v) => !/[\u2013\u2014]/.test(v.text + (v.label || ""))), "no dashes in the copy");

const analyze = read("routers/analyze.py");
ok(/NO RED FLAGS \| SUSPICIOUS \| LIKELY PHISHING \| BEC ATTEMPT/.test(analyze) && /v === "NO RED FLAGS" \? "" :/.test(tools), "the AI's best verdict is the one the page knows, and it is neutral");

console.log(failed ? `${failed} failed` : "email headers: all checks pass");
if (failed) process.exit(1);
