// مرجعية 2: محادثة واتساب «نصب المهام/العمولات» + صفحة الهبوط العربية كما ظهرت لضحية في الجزائر. التشغيل: node test/script.test.js
require("../www/ruleset.js"); require("../www/profile.js");
const D = require("../www/core.js"), P = globalThis.DZ_PROFILE;
// رسائل المحتال كما في لقطة الشاشة (الرقم مُحجَّب)
const CHAT = `أولاً، تتمثل مهمتك في تلقي الطلبات من التجار. لست ملزماً بشراء أو بيع أي شيء على الإطلاق؛ فكل ما عليك فعله هو تأكيد الطلب عبر المنصة، وسيقوم التاجر بدفع عمولتك مباشرة، والتي يمكنك سحبها على الفور.
لست مطالباً بشراء أو بيع أي منتجات؛ فكل ما عليك فعله هو تلقي الطلبات وتأكيدها عبر المنصة. بمجرد تفعيل حسابك والحصول على الموافقة، يمكنك كسب ما بين 7,000 و15,000 دينار جزائري يومياً. إنها وظيفة عبر الإنترنت لا تتطلب سوى بضع دقائق من وقتك، ويمكنك القيام بها باستخدام هاتفك أو حاسوبك.
لبدء العمل وسحب أرباحك، كل ما عليك فعله هو إنشاء حساب عمل شخصي. سأرسل لك رابط التسجيل الرسمي فوراً. عند إتمام التسجيل بنجاح، سنضيف مكافأة ترحيبية قدرها 200 دينار جزائري إلى حسابك.
يمكنك النقر على هذا الرابط مباشرة لتسجيل حساب عملك مجاناً. https://mercadopro.net/index/login/index?code=100
(+1 548 555 0100)`;
const LANDING = `<html lang="ar"><body><div>اليوم بس 56 مكان باقي!</div><div>١٠٠٪ عن بعد · فوق ٢٢ سنة</div><h1>تكسب فلوس بتلفونك</h1>
<p>سوي مهام بسيطة بشكل جزئي، وخذ فلوسك على طول. ماكو التزام دوام كامل. ملاحظة: يجب أن يكون عمرك 25 عاماً أو أكثر.</p>
<h2>الأجر اليومي: 2500 - 4500 دينار</h2><p>الربح اليومي (شغل جزئي)</p><p>كل ما تحتاجه هو هاتف محمول</p><button>ابدأ تكسب الحين</button></body></html>`;
let bad = 0; const chk = (n, c) => { console.log(c ? "✓" : "✗", n); if (!c) bad++; };
const S = D.analyzeScript(CHAT, P);
console.log("سيناريو المحادثة:", S.score, S.level, S.tactics.map((t) => t.id).join(","));
chk("المحادثة = مرتفع", S.level === "مرتفع");
chk("يتعرف على سيناريو نصب المهام/العمولات", S.known.some((k) => k.includes("المهام")));
chk("يرصد رقماً أجنبياً (+1) لعرض «جزائري»", S.phones.some((p) => !p.dz));
chk("يرصد انتحال علامة (mercado) في الرابط", S.links.some((l) => l.signals.some((x) => x.id === "brand_in_host")));
chk("يرصد مسار القالب ورمز الدعوة", S.links.some((l) => l.signals.some((x) => x.id === "kit_path")) && S.links.some((l) => l.signals.some((x) => x.id === "invite_code")));
chk("يرصد الطُّعم + الاستدراج + المنصة", ["easy_money_task", "welcome_bonus", "task_platform", "no_commitment"].every((i) => S.tactics.some((t) => t.id === i)));
const REF = "https://www.hsein.baby/ARJLY-2.php?fbclid=PAb21jcA&utm_medium=paid&utm_source=ig&utm_campaign=120252394131080200";
const L = D.analyzeUrl(REF, P, LANDING);
console.log("صفحة الهبوط العربية:", L.score, L.level, L.signals.map((x) => x.id).join(","));
chk("صفحة الهبوط = مرتفع", L.level === "مرتفع");
chk("يرصد اللهجة العراقية/الخليجية", L.signals.some((x) => x.id === "gulf_dialect"));
chk("يرصد تناقض العمر 22 ≠ 25", L.signals.some((x) => x.id === "age_conflict"));
chk("يرصد وعد الدخل اليومي والندرة المصطنعة", L.signals.some((x) => x.id === "income_range") && L.signals.some((x) => x.id === "tx_scarcity"));
const PAYTXT = `لفتح المهام المدمجة يجب شحن الحساب بمبلغ 20000 دج. حوّل إلى ccp 0012345678 clé 12 أو عبر بريدي موب. أو أرسل USDT TRC20 إلى المحفظة ${"TgHpPsmvpia2vWrGi4zB8QXxGRb7dG1oET"} . رسوم السحب 10 بالمئة.`;
const PY = D.analyzeScript(PAYTXT, P);
console.log("مرحلة الدفع:", PY.score, PY.level, PY.pay.channels.join("+"), PY.pay.wallets.length);
chk("يلتقط حساب CCP المستلِم والمحفظة الرقمية", PY.pay.ccp.length === 1 && PY.pay.wallets.length === 1);
chk("يرصد الطلب بالإيداع وحجز السحب", PY.tactics.some((t) => t.id === "deposit_demand") && PY.tactics.some((t) => t.id === "withdraw_block"));
chk("يشرح مسار الأموال (بريدي + محفظة)", PY.pay.notes.length >= 3);
const APKT = D.analyzeScript("عاجل: حدّث بريدي موب الآن من الرابط https://baridimob-update.xyz/BaridiMob.apk وإلا سيُجمَّد حسابك. أدخل رمز التأكيد.", P);
console.log("تصيّد تحديث APK:", APKT.score, APKT.level);
chk("يتعرف على تصيّد «تحديث التطبيق»", APKT.known.some((k) => k.includes("تحديث")) && APKT.level === "مرتفع");
const OK = D.analyzeScript("مرحبا، موعد الاجتماع غداً الساعة العاشرة في مقر الشركة بوهران. أرسل لي السيرة الذاتية من فضلك.", P);
chk("محادثة عادية لا ترتفع", OK.level === "منخفض");
console.log(bad ? "FAIL " + bad : "ALL PASS"); process.exit(bad ? 1 : 0);
