// سيناريوهات الطبقة الجديدة: جزائري + حديث + CCP/بريدي موب + أساليب نصب. التشغيل: node test/assess.test.js
require("../www/ruleset.js"); require("../www/profile.js");
const D = require("../www/core.js"), RS = globalThis.DZ_RULESET, P = globalThis.DZ_PROFILE;
const NOW = Date.UTC(2026, 10, 28);
const run = (h) => { h.canonical_url = D.canonicalize(h.url || "https://www.facebook.com/p/1", RS.canonicalization); const a = D.analyze(h, RS); return D.assess(h, a, P, NOW); };
const cases = [
  ["كراء جزائري + عربون + ccp + واتساب + ضغط", { title: "عاجل كراء شقة في وهران بدون معاينة", snippet: "عربون 20000 دج على ccp 0012345678 clé 12 تواصل واتساب 0555123456", date: "قبل 3 أيام" }, true],
  ["تصيّد بريدي موب (رمز التأكيد)", { title: "عاجل تجميد الحساب البريدي", snippet: "حدّث بريدي موب وأرسل رمز التأكيد في الجزائر", date: "قبل يومين" }, true],
  ["جائزة + رسوم توصيل + ccp", { title: "مبروك ربحت جائزة قرعة بريد الجزائر", snippet: "ادفع رسوم التوصيل 2000 دج على ccp 0012345678 clé 12", date: "5 days ago" }, true],
  ["نصب مغربي (درهم) بلا صلة بالجزائر", { title: "ربحت جائزة ادفع رسوم التوصيل 200 درهم", snippet: "تواصل واتساب المغرب عاجل ccp", date: "قبل 3 أيام" }, false],
  ["جزائري لكن أقدم من شهر", { title: "عاجل كراء شقة في وهران بدون معاينة", snippet: "عربون على ccp 0012345678 clé 12 واتساب", date: "قبل 3 أشهر" }, false],
  ["جزائري بقناة Western Union فقط", { title: "عاجل ربحت جائزة في الجزائر", snippet: "ادفع رسوم التوصيل عبر western union واتساب", date: "قبل يومين" }, false],
  ["منشور توعوي بلا أساليب نصب", { title: "كيف أحوّل من ccp إلى بريدي موب في الجزائر", snippet: "شرح الخطوات", date: "قبل 3 أيام" }, false],
  ["نطاق رسمي", { url: "https://poste.dz/a", title: "بريدي موب بريد الجزائر ccp", snippet: "عاجل رسوم", date: "قبل يوم" }, false],
  ["تاريخ غير معروف يُقبل (مرشَّح من المزوّد)", { title: "عاجل كراء شقة في وهران بدون معاينة", snippet: "عربون على ccp 0012345678 clé 12 واتساب" }, true],
];
let bad = 0;
for (const [name, h, want] of cases) {
  const r = run(h), okk = r.ok === want; if (!okk) bad++;
  console.log((okk ? "✓" : "✗"), name, "→ ok=" + r.ok, r.level, r.priority, "| قنوات:", r.payment.channels.join("+") || "-", "| أساليب:", r.tactics.map((t) => t.id).join(",") || "-", r.ok ? "" : "| استبعاد: " + r.excluded.join("؛"));
}
console.log(bad ? `FAIL ${bad}` : "ALL PASS"); process.exit(bad ? 1 : 0);
