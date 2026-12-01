// مرجعية: رابط إعلان إنستغرام ممول (hsein.baby) — يجب أن يرصده التطبيق. التشغيل: node test/url.test.js
require("../www/ruleset.js"); require("../www/profile.js");
const D = require("../www/core.js"), P = globalThis.DZ_PROFILE;
const REF = "https://www.hsein.baby/ARJLY-2.php?fbclid=PAb21jcAV4-ndleHRuA2FlbQEwAHBkb2YCYWRpZAGrOT28nYzIc3J0YwZhcHBfaWQPNTY3MDY3MzQzMzUyNDI3AAGncDJ0nzuDB8qfcYKTC2BD9UYv53UNnrJQCOBetG6-7tV6AexOh5ITvTz2OU4_aem_A9qyQEyfLUeLVjGz94gzWg&utm_medium=paid&utm_source=ig&utm_id=120252394131080200&utm_content=120252509743950200&utm_term=120252394132090200&utm_campaign=120252394131080200";
// نص الصفحة كما جُلب فعلاً (بنية HTML أُعيد تكوينها من النص المجلوب؛ رابط Line عبر نطاق اختصار)
const PAGE = `<html lang="en"><head><title>Hongda Human Resources Co., Ltd. | Taiwan Premium Dispatch & Manpower Agency</title></head><body>
<h1>Hongda Human Resources Co., Ltd.</h1><p>Professional · Fast · Trustworthy Your Manpower Partner, The Backbone of Enterprise Growth</p>
<h2>About Hongda Human Resources</h2><p>Established in 2010, we have helped over 500 Taiwanese companies successfully match talent. We provide one-stop services including labor dispatch, manpower outsourcing, on-site management, and talent recruitment.</p>
<h2>Our Main Services</h2><h3>Labor Dispatch</h3><p>Flexible manpower allocation, quickly fill gaps, and reduce enterprise personnel costs</p>
<h2>Leave Your Contact Information Now We will contact you within 24 hours</h2><button>Submit Information</button>
<p>Address: No. 100, Songren Rd., Sec. 201, Xinyi Dist., Taipei City</p>
<a href="https://url08.xyz/a/FMYIHtQr1367"><img src="https://www.hsein.baby/img/line_logos.png" alt="Contact us on Line"></a></body></html>`;
let bad = 0; const chk = (n, c) => { console.log(c ? "✓" : "✗", n); if (!c) bad++; };
const s = D.analyzeUrl(REF, P), f = D.analyzeUrl(REF, P, PAGE);
console.log("هيكل فقط:", s.score, s.level, s.signals.map((x) => x.id).join(","));
console.log("مع المحتوى:", f.score, f.level, f.signals.map((x) => x.id).join(","));
chk("الهيكل وحده يرصد إعلاناً ممولاً + نطاقاً رخيصاً + صفحة حملة", ["paid_social", "cheap_tld", "campaign_page"].every((i) => s.signals.some((x) => x.id === i)));
chk("الهيكل وحده = متوسط (لا يكفي للجزم)", s.level === "متوسط");
chk("مع المحتوى = مرتفع", f.level === "مرتفع");
chk("يرصد زر Line عبر نطاق اختصار", f.signals.some((x) => x.id === "redirect_cta") && f.signals.some((x) => x.id === "messenger_cta"));
chk("يرصد عدم ملاءمة اللغة للجمهور الجزائري", f.signals.some((x) => x.id === "geo_mismatch"));
chk("يرصد نموذج جمع بيانات وادعاءات غير قابلة للتحقق", f.signals.some((x) => x.id === "lead_form") && f.signals.some((x) => x.id === "vague_claims"));
chk("يستخرج 3 معرّفات إعلان قابلة للإبلاغ", Object.keys(f.meta_ids).length >= 3);
chk("لا يشتبه برابط رسمي عادي", D.analyzeUrl("https://www.poste.dz/", P).level === "رسمي" && D.analyzeUrl("https://www.wikipedia.org/", P).level === "منخفض");
chk("رابط إعلاني مشروع على نطاق .com بصفحة عربية لا يرتفع", D.analyzeUrl("https://shop-example.com/offer?utm_medium=paid&utm_source=ig&fbclid=x", P, '<html lang="ar"><body>عرض خاص على منتجاتنا سجل الآن تصلك الطلبية خلال يومين في كل ولايات الجزائر</body></html>').level !== "مرتفع");
const NOW = Date.UTC(2026, 10, 29);
const OFF = D.analyzeUrl("https://eccp.poste.dz/", P);
chk("نطاق بريد الجزائر الرسمي (فرعي) = رسمي", OFF.level === "رسمي" && OFF.official === "بريد الجزائر");
const LK = D.analyzeUrl("https://baridi-mob-update.com/app", P);
chk("نطاق يحاكي بريدي موب يُرصد", LK.signals.some((x) => x.id === "dz_brand_lookalike"));
chk("poste.dz.evil.com ليس رسمياً", D.analyzeUrl("https://poste.dz.evil.com/", P).level !== "رسمي");
const APK = D.analyzeUrl("https://baridimob-update.xyz/BaridiMob.apk", P);
chk("رابط APK بنطاق منتحل = مرتفع", APK.signals.some((x) => x.id === "apk_link") && APK.level === "مرتفع");
chk("registrable يعالج www وcom.dz", D.registrable("www.hsein.baby") === "hsein.baby" && D.registrable("a.b.com.dz") === "b.com.dz");
const AGE = D.domainAge({ events: [{ eventAction: "registration", eventDate: "2026-11-19T10:00:00Z" }] }, NOW);
chk("يقرأ تاريخ التسجيل من RDAP", AGE && Math.round(AGE.days) === 10 && AGE.date === "2026-11-19");
chk("RDAP بلا تاريخ = null", D.domainAge({ events: [] }, NOW) === null);
const S2 = D.applyDomainAge(D.analyzeUrl(REF, P), AGE);
console.log("المرجعية + عمر النطاق:", S2.score, S2.level);
chk("الهيكل + نطاق عمره 10 أيام = مرتفع", S2.signals.some((x) => x.id === "new_domain") && S2.level === "مرتفع");
chk("نطاق قديم (400 يوم) لا يضيف شيئاً", D.applyDomainAge(D.analyzeUrl(REF, P), { days: 400, date: "2025-10-25" }).score === s.score);
console.log(bad ? "FAIL " + bad : "ALL PASS"); process.exit(bad ? 1 : 0);
