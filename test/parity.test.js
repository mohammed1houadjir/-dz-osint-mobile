// يقارن محرك JS بمخرجات Python المرجعية (600 حالة) ويتحقق من سلسلة العهدة. التشغيل: npm test
const fs = require("fs"), path = require("path");
require("../www/ruleset.js");
const rs = globalThis.DZ_RULESET, D = require("../www/core.js");
const cases = JSON.parse(fs.readFileSync(path.join(__dirname, "cases.json"), "utf8"));
const py = JSON.parse(fs.readFileSync(path.join(__dirname, "expected.json"), "utf8"));
let bad = 0;
cases.forEach((c, i) => {
  const h = Object.assign({}, c, { canonical_url: D.canonicalize(c.url, rs.canonicalization) });
  const r = D.analyze(h, rs), p = py[i];
  const a = JSON.stringify([h.canonical_url, r.suspicion_level, r.score, r.family_scores, r.matched_signals, r.review_flags, r.negative_signals, r.extracted, r.category, r.reasons]);
  const b = JSON.stringify([p.c, p.l, p.s, p.f, p.m, p.fl, p.n, p.e, p.cat, p.rs]);
  if (a !== b) { bad++; if (bad < 4) console.log("DIFF", JSON.stringify(c)); }
});
(async () => {
  let prev = D.GENESIS; const ch = [];
  for (let i = 0; i < 3; i++) { const r = await D.appendToChain({ i, t: "نص" }, prev); ch.push(r); prev = r.record_hash; }
  const ok1 = (await D.verifyChain(ch))[0]; ch[1].t = "x"; const ok2 = (await D.verifyChain(ch))[0];
  console.log(`parity: ${cases.length - bad}/${cases.length} | chain ok=${ok1} tamper_detected=${!ok2}`);
  process.exit(bad === 0 && ok1 && !ok2 ? 0 : 1);
})();
