/* dz-scam-osint mobile — المحرك (منفذ من Python v2.0.1). مؤشرات اشتباه وليست أدلة. */
(function (root) {
  "use strict";
  // \w في JS ASCII فقط؛ نحوّله إلى يونيكود ليطابق Python (حيوي للنص العربي)
  const U = (s) => s.replace(/\\W/g, "[^\\p{L}\\p{N}_]").replace(/\\w/g, "[\\p{L}\\p{N}_]");
  const RX = (s, f = "u") => new RegExp(U(s), f);
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\\/]/g, "\\$&");

  /* ---------- التطبيع ---------- */
  const DIAC = /[\u064B-\u0652\u0670\u0640]/g;
  const ZW = /[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]/g;
  const MAP = { "أ": "ا", "إ": "ا", "آ": "ا", "ٱ": "ا", "ة": "ه", "ى": "ي", "ؤ": "و", "ئ": "ي" };
  "٠١٢٣٤٥٦٧٨٩".split("").forEach((c, i) => (MAP[c] = String(i)));
  "۰۱۲۳۴۵۶۷۸۹".split("").forEach((c, i) => (MAP[c] = String(i)));
  function normalize(t) {
    if (!t) return "";
    t = t.normalize("NFKC").replace(ZW, "").replace(DIAC, "");
    t = Array.from(t, (c) => MAP[c] || c).join("");
    return t.replace(/\s+/g, " ").trim().toLowerCase();
  }
  const PREFIX = "(?:(?:و|ف)?(?:ب|ك|ل)?(?:ال)?|(?:و|ف)?لل)";
  const SUFFIX = "(?:ها|هم|ات|ان|ين|ون|ه|ا)?";
  const AR = /[\u0600-\u06FF]/;
  const rootCache = new Map();
  function rootPattern(root) {
    if (rootCache.has(root)) return rootCache.get(root);
    const r = normalize(root);
    const body = r.split(" ").map(esc).join("\\s+");
    const p = AR.test(r)
      ? RX("(?<!\\w)" + PREFIX + body + SUFFIX + "(?!\\w)")
      : RX("(?<!\\w)" + body + "(?!\\w)");
    rootCache.set(root, p);
    return p;
  }
  const containsRoot = (tn, root) => rootPattern(root).test(tn);

  /* ---------- الاستخراج ---------- */
  const R_CCP_CLE = RX("(?<!\\d)(\\d{8,10})\\s*(?:cle|clé|كلي|key)\\s*[:\\-]?\\s*(\\d{2})(?!\\d)", "gu");
  const R_CCP_SL = RX("(?<!\\w)ccp\\W{0,4}(\\d{6,10})\\s*[/\\-]\\s*(\\d{2})(?!\\d)", "gu");
  const R_RIP = RX("(?<!\\d)(?:\\d[\\s.\\-]?){19,23}\\d(?!\\d)", "gu");
  const R_RIP_CTX = RX("(?<!\\w)(?:rip|relev[eé]|حواله|تحويل\\s*بريدي|رقم\\s*الحساب)(?!\\w)");
  const R_PHONE = RX("(?<!\\d)(?:\\+213|00213|0)[\\s.\\-]?[567](?:[\\s.\\-]?\\d){8}(?!\\d)", "gu");
  const R_WA = RX("wa\\.me/(213\\d{9})(?!\\d)", "gu");
  const R_URL = /https?:\/\/[^\s<>"']+/g;
  const uniq = (a) => [...new Set(a)];
  function normPhone(raw) {
    let d = raw.replace(/\D/g, "");
    if (d.startsWith("00213")) d = d.slice(5);
    else if (d.startsWith("213")) d = d.slice(3);
    else if (d.startsWith("0")) d = d.slice(1);
    return "+213" + d;
  }
  function extract(text) {
    const t = normalize(text);
    const ccp = [...t.matchAll(R_CCP_CLE)].map((m) => m[1] + "/" + m[2])
      .concat([...t.matchAll(R_CCP_SL)].map((m) => m[1] + "/" + m[2]));
    const rip = [];
    for (const m of t.matchAll(R_RIP)) {
      const d = m[0].replace(/\D/g, "");
      if (d.length < 20 || d.length > 24) continue;
      const w = t.slice(Math.max(0, m.index - 40), m.index + m[0].length + 40);
      if (R_RIP_CTX.test(w)) rip.push(d);
    }
    const phones = [...t.matchAll(R_PHONE)].map((m) => normPhone(m[0]))
      .concat([...t.matchAll(R_WA)].map((m) => "+" + m[1]));
    const urls = (text || "").match(R_URL) || [];
    return { ccp_cle: uniq(ccp), rip_ctx: uniq(rip), phones: uniq(phones),
      urls: uniq(urls.map((u) => u.replace(/[.,;:)،؛]+$/, ""))) };
  }

  /* ---------- توحيد الرابط ---------- */
  function canonicalize(url, cfg) {
    if (!url) return "";
    url = url.trim();
    if (!url.includes("://")) url = "https://" + url;
    let p;
    try { p = new URL(url); } catch (e) { return url; }
    let host = p.hostname.toLowerCase();
    if ((host === "l.facebook.com" || host === "lm.facebook.com") && p.pathname.startsWith("/l.php")) {
      const u = p.searchParams.get("u");
      if (u && u.startsWith("http")) return canonicalize(u, cfg);
    }
    host = (cfg.hosts || {})[host] || host;
    const strip = new Set(cfg.strip_query || []), pre = cfg.strip_query_prefix || [], keep = new Set(cfg.preserve_query || []);
    const kept = [];
    p.searchParams.forEach((v, k) => {
      if (v === "") return;
      if (keep.has(k) || (!strip.has(k) && !pre.some((x) => k.startsWith(x)))) kept.push([k, v]);
    });
    kept.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
    const q = new URLSearchParams(kept).toString();
    return "https://" + host + (p.pathname.replace(/\/+$/, "") || "/") + (q ? "?" + q : "");
  }

  /* ---------- التحليل ---------- */
  const rootsOf = (s) => s.roots ? s.roots.slice() : s.root ? [s.root] : [];
  const evKey = (s) => { const r = rootsOf(s); return r.length ? "r:" + r.slice().sort().join("\u0001") : "x:" + (s.regex || ""); };
  function matchSignal(sig, tn) {
    const roots = rootsOf(sig);
    if (roots.length) return roots.some((r) => containsRoot(tn, r));
    if (!sig.regex) return false;
    const win = sig.context_window || 40;
    for (const m of tn.matchAll(RX(sig.regex, "gu"))) {
      if (!sig.context) return true;
      if (RX(sig.context).test(tn.slice(Math.max(0, m.index - win), m.index + m[0].length + win))) return true;
    }
    return false;
  }
  function onOfficial(url, domains) {
    let h = ""; try { h = new URL(url).hostname.toLowerCase(); } catch (e) {}
    return domains.some((d) => h === d || h.endsWith("." + d));
  }
  function kwInTokens(kw, tokens) {
    const rx = new RegExp("^(?:algerie|dz)?" + esc(kw) + "(?:dz|algerie|\\d+)?$");
    return tokens.some((t) => rx.test(t));
  }
  function analyze(hit, rs) {
    const tn = normalize(((hit.title || "") + " " + (hit.snippet || "")).trim());
    const url = hit.canonical_url;
    const official = onOfficial(url, rs.official_domains);
    const best = new Map();
    for (const [fname, f] of Object.entries(rs.families))
      for (const sig of f.signals)
        if (matchSignal(sig, tn)) {
          const k = evKey(sig), cur = best.get(k);
          if (!cur || sig.w > cur[1].w) best.set(k, [fname, sig]);
        }
    const raw = {}; for (const f of Object.keys(rs.families)) raw[f] = 0;
    const reasons = [], matched = [];
    for (const [fname, sig] of best.values()) { raw[fname] += sig.w; reasons.push(sig.reason); matched.push(fname + "." + sig.id); }
    let host = ""; try { host = new URL(url).hostname.toLowerCase(); } catch (e) {}
    if (!official && host) {
      const tokens = host.split(/[^a-z0-9]+/).filter(Boolean);
      for (const [name, u] of Object.entries(rs.url_signals || {}))
        if (u.keywords.some((k) => kwInTokens(k, tokens))) { raw[u.family] += u.w; reasons.push(u.reason); matched.push("url." + name); }
    }
    const fam = {}; let total = 0;
    for (const f of Object.keys(raw)) { fam[f] = Math.min(raw[f], rs.families[f].cap); total += fam[f]; }
    let negW = 0; const negLabels = [];
    for (const [label, cfg] of Object.entries(rs.negation))
      for (const r of cfg.roots)
        if (containsRoot(tn, r)) { negW += cfg.w; negLabels.push(label + ":" + r); reasons.push("إشارة " + label + " (" + r + ") بوزن " + cfg.w); break; }
    const before = total; total += negW;
    const th = rs.thresholds;
    let level = total >= th.high_min ? "مرتفع" : total > th.low_max ? "متوسط" : "منخفض";
    const flags = [], g = rs.gates || {};
    const active = Object.keys(fam).filter((f) => fam[f] > 0);
    if (level === "مرتفع" && (!(g.high_requires_all || []).every((f) => fam[f] > 0) || active.length < (g.high_min_families || 1))) {
      level = "متوسط"; reasons.push("خُفّض من مرتفع: لم تتحقق البوابة (سلوكي + عائلتان)"); flags.push("gate_downgraded");
    }
    if (negW < 0 && before >= th.high_min) flags.push("negation_masked_high");
    if (negLabels.some((l) => l.startsWith("self_defense"))) flags.push("self_defense_phrase");
    let category = "general_suspicious", mx = 0;
    for (const f of Object.keys(fam)) if (fam[f] > mx) { mx = fam[f]; category = f; }
    if (official) { level = "مرجعي"; reasons.push("نطاق رسمي مستثنى"); }
    return { category, suspicion_level: level, score: Math.max(total, 0), family_scores: fam,
      matched_signals: matched, reasons, negative_signals: negLabels, review_flags: flags,
      extracted: extract((hit.title || "") + " " + (hit.snippet || "")) };
  }


  /* ---------- العمر الزمني (نص التاريخ كما يعيده محرك البحث) ---------- */
  const MON = [["جانفي",0],["يناير",0],["janv",0],["jan",0],["فيفري",1],["فبراير",1],["feb",1],["fevr",1],["févr",1],["مارس",2],["mars",2],["mar",2],["افريل",3],["ابريل",3],["apr",3],["avr",3],["ماي",4],["مايو",4],["may",4],["mai",4],["جوان",5],["يونيو",5],["juin",5],["jun",5],["جويليه",6],["يوليو",6],["juil",6],["jul",6],["اوت",7],["اغسطس",7],["aout",7],["août",7],["aug",7],["سبتمبر",8],["sept",8],["sep",8],["اكتوبر",9],["oct",9],["نوفمبر",10],["nov",10],["ديسمبر",11],["déc",11],["dec",11]];
  const MON_RX = MON.map((m) => m[0]).sort((a, b) => b.length - a.length).join("|");
  const monIdx = (w) => { for (const [k, v] of MON) if (w.startsWith(k)) return v; return -1; };
  function ageDays(s, now) {
    now = now == null ? Date.now() : now;
    if (!s) return null;
    const raw = String(s), t = normalize(raw);
    if (/(^|\s)(اليوم|today|aujourd)/.test(t)) return 0;
    if (/(امس|yesterday|hier)/.test(t)) return 1;
    // 1) تاريخ مطلق: يوم + شهر (+سنة) بالعربية/الفرنسية/الإنجليزية
    let m = t.match(new RegExp("(\\d{1,2})\\s*(" + MON_RX + ")[a-zé\\u0600-\\u06FF.]*,?\\s*(\\d{4})?"))
      || t.match(new RegExp("(?<![a-z])(" + MON_RX + ")[a-zé.]*\\s*(\\d{1,2}),?\\s*(\\d{4})?"));
    if (m) {
      const dayFirst = /^\d/.test(m[1]);
      const d = +(dayFirst ? m[1] : m[2]), mo = monIdx(dayFirst ? m[2] : m[1]);
      let y = m[3] ? +m[3] : new Date(now).getUTCFullYear();
      let ts = Date.UTC(y, mo, d);
      if (!m[3] && ts > now + 864e5) ts = Date.UTC(y - 1, mo, d);
      return Math.max(0, (now - ts) / 864e5);
    }
    if (/\d{4}-\d{2}-\d{2}/.test(raw)) { const ts = Date.parse(raw); if (!isNaN(ts)) return Math.max(0, (now - ts) / 864e5); }
    // 2) نسبي: قبل 3 أيام / 3 days ago / il y a 3 jours / يومين
    const dual = t.match(/(يومين|اسبوعين|شهرين|ساعتين|عامين)/);
    const UN = [[/دقيق|minute|\bmin\b/, 1 / 1440], [/ثاني|second/, 1 / 86400], [/ساع|hour|heure/, 1 / 24], [/اسبوع|اسابيع|week|semaine/, 7], [/يوم|ايام|day|jour/, 1], [/شهر|اشهر|month|mois/, 30], [/عام|سنه|سنوات|year|\bans?\b/, 365]];
    const rel = /(قبل|منذ|ago|il y a)/.test(t), num = t.match(/\d+/);
    for (const [rx, f] of UN)
      if (rx.test(t)) {
        if (dual) return 2 * f;
        if (num) return +num[0] * f;
        return rel ? f : null;
      }
    return null;
  }

  /* ---------- طبقة التقييم: جزائري + حديث + دفع CCP/بريدي موب + أساليب النصب ---------- */
  const hitsOf = (tn, roots) => roots.filter((r) => containsRoot(tn, r));
  function assess(hit, a, P, now) {
    const tn = normalize(((hit.title || "") + " " + (hit.snippet || "")).trim()), ex = a.extracted;
    // أ) الصلة بالجزائر
    const alg = [];
    if (ex.phones.some((p) => p.startsWith("+213"))) alg.push("هاتف +213");
    if (ex.ccp_cle.length) alg.push("CCP بصيغة جزائرية");
    if (ex.rip_ctx.some((r) => r.startsWith("0079999"))) alg.push("RIP بريد الجزائر");
    for (const [label, roots] of Object.entries(P.algeria)) { const h = hitsOf(tn, roots); if (h.length) alg.push(label + ": " + h[0]); }
    let host = ""; try { host = new URL(hit.canonical_url || hit.url).hostname; } catch (e) {}
    if (host.endsWith(".dz")) alg.push("نطاق .dz");
    const foreign = hitsOf(tn, P.foreign);
    const algOK = alg.length > 0 && foreign.length <= alg.length;
    // مصدر النشر: منصة نشر معروفة، أو نطاق ينتحل جهة جزائرية؛ غير ذلك = خبر/موقع عادي
    const hostTokens = host.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    const isOrigin = P.source.origin.some((d) => host === d || host.endsWith("." + d));
    const isLook = !isOrigin && a.suspicion_level !== "مرجعي" && P.source.lookalike.some((k) => kwInTokens(k, hostTokens));
    const srcKind = isOrigin ? "منصة نشر" : isLook ? "نطاق منتحل" : "موقع/خبر";
    // تحذير/توعية: كشف للنصب وليس نصباً
    const warn = hitsOf(tn, P.awareness), disclaim = hitsOf(tn, P.disclaim);
    const isWarn = warn.length > 0 && disclaim.length === 0;
    // ب) قناة الدفع
    const ch = [];
    if (ex.ccp_cle.length || hitsOf(tn, P.payment.ccp).length) ch.push("ccp");
    if (hitsOf(tn, P.payment.baridimob).length) ch.push("baridimob");
    if (ex.rip_ctx.length) ch.push("rip");
    const others = hitsOf(tn, P.payment.others);
    // ج) الحداثة
    const days = ageDays(hit.date, now);
    const recOK = days == null || days <= P.max_age_days;
    // د) أساليب الهندسة الاجتماعية
    const tactics = [];
    for (const t of P.tactics) { const h = hitsOf(tn, t.roots); if (h.length) tactics.push({ id: t.id, label: t.label, stage: t.stage, w: t.w, hits: h.slice(0, 3) }); }
    const stages = P.stages.filter((s) => tactics.some((t) => t.stage === s.id) || (s.id === "pay" && ch.length)).map((s) => s.label);
    const tw = Math.min(70, tactics.reduce((x, t) => x + t.w, 0));
    const bonus = algOK && ch.length ? 10 : 0;
    const priority = a.score + tw + bonus;
    const level = priority >= 100 ? "عالٍ" : priority >= 50 ? "متوسط" : "ضعيف";
    const why = [];
    if (a.suspicion_level === "مرجعي") why.push("نطاق رسمي");
    if (!isOrigin && !isLook) why.push("ليس منصة نشر ولا نطاقاً منتحلاً (غالباً خبر أو موقع عادي)");
    if (isWarn) why.push("تحذير/توعية وليس نصباً (" + warn.slice(0, 2).join("، ") + ")");
    if (!algOK) why.push(alg.length ? "إشارات أجنبية أكثر من الجزائرية" : "لا صلة واضحة بالجزائر");
    if (!recOK) why.push("أقدم من " + P.max_age_days + " يوماً");
    if (!ch.length) why.push("لا ذكر لـ CCP أو بريدي موب");
    if (!tactics.length) why.push("لا أسلوب نصب/هندسة اجتماعية");
    else if (priority < 50) why.push("درجة ضعيفة (" + priority + ")");
    return { ok: why.length === 0, priority, level, algeria: { ok: algOK, signals: alg, foreign },
      payment: { ok: ch.length > 0, channels: ch, others }, recency: { days, ok: recOK }, source: { kind: srcKind, host, warn },
      tactics, stages, excluded: why };
  }


  /* ---------- تحليل رابط إعلاني (هيكل الرابط + محتوى الصفحة إن توفر) ---------- */
  const hostOf = (u) => { try { return new URL(u).hostname.toLowerCase(); } catch (e) { return ""; } };
  const inList = (h, list) => list.some((d) => h === d || h.endsWith("." + d));
  const ARABIC = /[\u0600-\u06FF]/g;
  function analyzeUrl(raw, P, html) {
    const sig = [], add = (id, label, w, detail) => sig.push({ id, label, w, detail: detail || "" });
    let u; try { u = new URL(/^[a-z]+:\/\//i.test(raw) ? raw : "https://" + raw); } catch (e) { return { ok: false, error: "رابط غير صالح" }; }
    const host = u.hostname.toLowerCase(), tld = host.split(".").pop(), q = u.searchParams, g = (k) => (q.get(k) || "");
    const src = g("utm_source").toLowerCase(), med = g("utm_medium").toLowerCase();
    const paid = /^(paid|cpc|paid_social|paidsocial|ppc)$/.test(med) || (g("fbclid") && /^(ig|fb|facebook|instagram)$/.test(src));
    const platform = /^(ig|instagram)$/.test(src) ? "إنستغرام" : /^(fb|facebook)$/.test(src) ? "فيسبوك" : "";
    if (paid) add("paid_social", "وصلتَ إليه من إعلان ممول" + (platform ? " على " + platform : ""), 15, "utm_medium=" + med + " | utm_source=" + src + (g("fbclid") ? " | fbclid" : ""));
    if (P.url.cheap_tlds.includes(tld)) add("cheap_tld", "نطاق علوي رخيص كثير الاستعمال في الحملات الاحتيالية (." + tld + ")", 15, host);
    if (/\/[a-z0-9]{2,14}-\d{1,3}\.php$/i.test(u.pathname)) add("campaign_page", "اسم صفحة بنمط صفحات هبوط حملات (رمز-رقم.php)", 12, u.pathname);
    const toks = host.split(/[^a-z0-9]+/).filter(Boolean);
    const brand = P.brands.find((b) => toks.some((x) => x.startsWith(b)));
    if (brand && !P.brand_official.test(host)) add("brand_in_host", "نطاق يحوي اسم علامة عالمية («" + brand + "») وليس نطاقها الرسمي", 20, host);
    if (/\/index\/(login|user|register|reg)\b/i.test(u.pathname)) add("kit_path", "مسار تسجيل دخول نمطي يشبه قوالب منصات جاهزة", 10, u.pathname);
    for (const k of ["code", "invite", "invitecode", "ref", "referral", "agent"]) if (/^[a-z0-9]{2,12}$/i.test(g(k)) && !paid) { add("invite_code", "رمز دعوة/وكيل في الرابط (يُنسب التسجيل لمُجنِّد)", 10, k + "=" + g(k)); break; }
    const offHit = P.official.find((o) => o.domains.some((d) => host === d || host.endsWith("." + d)));
    if (!offHit) {
      for (const o of P.official) { if (o.keywords.some((k) => kwInTokens(k, toks))) { add("dz_brand_lookalike", "يحاكي اسم جهة جزائرية (" + o.name + ") وليس نطاقها الرسمي", 30, host); break; } }
    }
    if (/\.apk$/i.test(u.pathname)) add("apk_link", "رابط تنزيل ملف APK مباشر (التطبيقات الرسمية لا تُثبَّت إلا من المتجر)", 35, u.pathname);
    const ids = {};
    for (const [k, lab] of [["utm_campaign", "الحملة"], ["utm_id", "الحملة (utm_id)"], ["utm_term", "المجموعة الإعلانية"], ["utm_content", "الإعلان"]]) { const v = g(k); if (/^\d{15,19}$/.test(v)) ids[lab] = v; }
    // محتوى الصفحة (اختياري)
    let page = null;
    if (html) {
      const text = html.replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim();
      const lang = (html.match(/<html[^>]*\blang=["']?([a-zA-Z-]+)/i) || [])[1] || "";
      const arab = (text.match(ARABIC) || []).length, ratio = text.length ? arab / text.length : 0;
      const anchors = [...html.matchAll(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)].map((m) => ({ href: m[1], inner: m[2] }));
      const msgWords = /(line|whatsapp|telegram|messenger|viber|واتساب|تلغرام|تيليجرام)/i;
      let direct = 0, via = [];
      for (const a of anchors) {
        const h = hostOf(a.href);
        if (!h) continue;
        if (inList(h, P.url.messengers)) direct++;
        else if (h !== host && (inList(h, P.url.shorteners) || msgWords.test(a.inner) || /^url\d*\./.test(h))) via.push(h);
      }
      if (direct) add("messenger_cta", "زر تواصل مباشر عبر تطبيق مراسلة بدل قنوات رسمية", 25);
      if (via.length) add("redirect_cta", "زر التواصل يمرّ عبر نطاق اختصار/توجيه خارجي", 15, via[0]);
      if (!direct && via.length && msgWords.test(html)) add("messenger_cta", "الصفحة تدفعك إلى تطبيق مراسلة (Line/WhatsApp/Telegram)", 25);
      if (text.length > 80 && ratio < 0.03 && !/[éèêàçùô]/i.test(text) && !/^(ar|fr)/i.test(lang)) add("geo_mismatch", "لغة الصفحة لا تخص جمهوراً جزائرياً (لا عربية ولا فرنسية) رغم وصولها عبر إعلان لك", 20, "lang=" + (lang || "؟"));
      if (/(contact (information|us)|submit|leave your|call back|will contact you|سنتصل|اترك (رقمك|بياناتك)|نتصل بك)/i.test(text)) add("lead_form", "نموذج تجميع بيانات التواصل (طُعم لبدء المحادثة)", 10);
      if (/(over|more than|\+)\s*\d{2,}[,\d]*\s*(companies|clients|customers|شركة|عميل)|since\s*(19|20)\d\d|established in\s*(19|20)\d\d|منذ عام\s*(19|20)\d\d/i.test(text)) add("vague_claims", "ادعاءات أرقام/سنوات عامة غير قابلة للتحقق", 8);
      const tn = normalize(text), ptac = ["easy_money_task", "too_good", "scarcity", "no_commitment", "welcome_bonus", "task_platform"];
      for (const tt of P.tactics) if (ptac.includes(tt.id)) { const h = hitsOf(tn, tt.roots); if (h.length) add("tx_" + tt.id, tt.label, Math.min(tt.w, 20), h.slice(0, 2).join("، ")); }
      const gulf = hitsOf(tn, P.gulf);
      if (gulf.length >= 2) add("gulf_dialect", "لهجة عراقية/خليجية (" + gulf.slice(0, 3).join("، ") + ") في صفحة تدّعي استهداف الجزائر: قالب إقليمي جاهز", 15);
      const ages = [...new Set([...tn.matchAll(/(\d{2})\s*(?:سنه|عاما|عام)/g)].map((m) => +m[1]).filter((n) => n >= 16 && n <= 70))];
      if (ages.length >= 2) add("age_conflict", "تناقض في شرط العمر داخل الصفحة (" + ages.join(" ≠ ") + ")", 10);
      const inc = tn.match(/(\d[\d,.]{2,})\s*[-–—]\s*(\d[\d,.]{2,})\s*(دينار|دج|dzd|دولار|\$)/);
      if (inc) add("income_range", "وعد بدخل يومي/محدد بلا مؤهل: " + inc[1] + " - " + inc[2] + " " + inc[3], 20);
      page = { chars: text.length, lang, arabic_ratio: +ratio.toFixed(3), direct, via };
    }
    const res = { ok: true, url: u.origin + u.pathname, host, score: 0, level: "منخفض", signals: sig, meta_ids: ids, page, structure_only: !html, official: offHit ? offHit.name : "" };
    return finishUrl(res);
  }
  function finishUrl(r) {
    r.score = r.signals.reduce((x, y) => x + y.w, 0);
    r.level = r.official ? "رسمي" : r.score >= 60 ? "مرتفع" : r.score >= 35 ? "متوسط" : "منخفض";
    return r;
  }
  /* ---------- عمر النطاق (RDAP) ---------- */
  const SLD2 = ["com.dz", "org.dz", "net.dz", "gov.dz", "edu.dz", "art.dz", "pol.dz", "asso.dz", "co.uk", "org.uk", "com.au", "co.za", "com.br", "co.in", "com.tr", "com.eg", "com.sa", "com.ma", "co.ma"];
  function registrable(host) {
    const p = String(host || "").toLowerCase().split(".");
    if (p.length <= 2) return p.join(".");
    return SLD2.includes(p.slice(-2).join(".")) ? p.slice(-3).join(".") : p.slice(-2).join(".");
  }
  function domainAge(rdap, now) {
    now = now == null ? Date.now() : now;
    const ev = (rdap && rdap.events) || [], reg = ev.find((e) => /^registration$/i.test(e.eventAction || ""));
    if (!reg || !reg.eventDate) return null;
    const ts = Date.parse(reg.eventDate);
    return isNaN(ts) ? null : { days: Math.max(0, (now - ts) / 864e5), date: String(reg.eventDate).slice(0, 10) };
  }
  function applyDomainAge(r, age) {
    if (!r || !r.ok || !age || r.official) return r;
    r.domain_age = age;
    const d = Math.round(age.days);
    if (age.days < 30) r.signals.push({ id: "new_domain", label: "نطاق مسجَّل قبل " + d + " يوماً فقط (أقل من 30)", w: 25, detail: "تاريخ التسجيل " + age.date });
    else if (age.days < 90) r.signals.push({ id: "young_domain", label: "نطاق حديث: مسجَّل قبل " + d + " يوماً", w: 12, detail: "تاريخ التسجيل " + age.date });
    return finishUrl(r);
  }


  /* ---------- حسابات الاستلام: محافظ رقمية (TRON/ETH/BTC) ---------- */
  function extractWallets(text) {
    const t = text || "", u = (a) => [...new Set(a || [])];
    const tron = u(t.match(/(?<![A-Za-z0-9])T[1-9A-HJ-NP-Za-km-z]{33}(?![A-Za-z0-9])/g));
    const eth = u(t.match(/(?<![A-Za-z0-9])0x[a-fA-F0-9]{40}(?![A-Za-z0-9])/g));
    const btc = /(btc|bitcoin|بيتكوين)/.test(normalize(t)) ? u(t.match(/(?<![A-Za-z0-9])(?:bc1[a-z0-9]{25,60}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})(?![A-Za-z0-9])/g)) : [];
    return { tron, eth, btc };
  }

  /* ---------- تحليل سيناريو محادثة (واتساب/تيليغرام) ---------- */
  const CC = { "1": "أمريكا الشمالية", "44": "بريطانيا", "33": "فرنسا", "212": "المغرب", "216": "تونس", "20": "مصر", "971": "الإمارات", "966": "السعودية", "90": "تركيا", "7": "روسيا/كازاخستان", "86": "الصين", "84": "فيتنام", "62": "إندونيسيا", "63": "الفلبين" };
  function analyzeScript(text, P) {
    const tn = normalize(text), tactics = [];
    for (const t of P.tactics) { const h = hitsOf(tn, t.roots); if (h.length) tactics.push({ id: t.id, label: t.label, stage: t.stage, w: t.w, hits: h.slice(0, 3) }); }
    const urls = uniq(((text || "").match(R_URL) || []).map((u) => u.replace(/[.,;:)،؛]+$/, "")));
    const links = urls.map((u) => analyzeUrl(u, P)).filter((x) => x.ok);
    const phones = uniq((text.match(/\+\d[\d\s().-]{7,16}\d/g) || []).map((x) => x.trim())).map((raw) => {
      const d = raw.replace(/\D/g, ""), dz = d.startsWith("213"), k = Object.keys(CC).sort((a, b) => b.length - a.length).find((c) => d.startsWith(c));
      return { raw, dz, country: dz ? "الجزائر" : CC[k] || "+" + d.slice(0, 3) };
    });
    const gulf = hitsOf(tn, P.gulf), has = (id) => tactics.some((x) => x.id === id), known = [];
    if (has("easy_money_task") && (has("task_platform") || has("welcome_bonus") || has("no_commitment")))
      known.push("نصب «المهام/العمولات»: طُعم ربح سهل ← حساب على منصة وهمية ← مكافأة صغيرة لبناء الثقة ← مطالبات بإيداع لفتح المهام أو سحب الأرباح");
    if (links.some((l) => l.signals.some((s) => s.id === "brand_in_host"))) known.push("انتحال اسم علامة تجارية عالمية في الرابط");
    if (has("apk_update") || links.some((l) => l.signals.some((s) => s.id === "apk_link" || s.id === "dz_brand_lookalike")))
      known.push("تصيّد «تحديث التطبيق»: رابط أو ملف APK يدّعي أنه من بريد الجزائر/بريدي موب. التحديث الرسمي من المتجر فقط، ولا تُدخل رمز التأكيد.");
    const foreign = phones.filter((p) => !p.dz);
    const sc = Math.min(80, tactics.reduce((x, y) => x + y.w, 0)) + (foreign.length ? 15 : 0) + (gulf.length >= 2 ? 10 : 0) + Math.round(Math.max(0, ...links.map((l) => l.score)) / 2);
    const level = sc >= 60 ? "مرتفع" : sc >= 35 ? "متوسط" : "منخفض";
    const stages = P.stages.filter((s) => tactics.some((t) => t.stage === s.id)).map((s) => s.label);
    // مسار الأموال: ما الحسابات التي تستلم؟
    const ex = extract(text || ""), wal = extractWallets(text), wallets = [].concat(wal.tron, wal.eth, wal.btc);
    const chan = [];
    if (ex.ccp_cle.length || hitsOf(tn, P.payment.ccp).length) chan.push("CCP");
    if (hitsOf(tn, P.payment.baridimob).length) chan.push("بريدي موب");
    if (ex.rip_ctx.length) chan.push("RIP");
    if (wallets.length || hitsOf(tn, P.payment.crypto).length) chan.push("عملات رقمية (USDT/…)");
    const oth = hitsOf(tn, P.payment.others), notes = [];
    if (ex.ccp_cle.length || ex.rip_ctx.length || chan.includes("بريدي موب"))
      notes.push("حساب بريدي جزائري مستلِم: في قضايا الأمن المعلنة يكون غالباً حساباً وسيطاً «متواطئاً» تُسحب أمواله ببطاقة الذهبية. بلّغ بريد الجزائر والشرطة برقم الحساب.");
    if (wallets.length) notes.push("محفظة رقمية: الأموال غالباً تتحول إلى USDT وتغادر الجزائر. تتبّع العنوان في مستكشف الشبكة (TRON: tronscan.org) لترى حجم ما دخل.");
    if (has("deposit_demand") || has("withdraw_block")) notes.push("هذه مرحلة الاستنزاف: إيداعات لفتح المهام ثم رسوم/ضرائب لحجز السحب. لا تدفع.");
    return { score: sc, level, tactics, stages, known, links, phones, dialect: gulf, pay: { ccp: ex.ccp_cle, rip: ex.rip_ctx, wallets, channels: chan, others: oth, notes } };
  }

  /* ---------- سلسلة العهدة SHA-256 ---------- */
  const GENESIS = "0".repeat(64);
  function canonJSON(o) {
    if (Array.isArray(o)) return "[" + o.map(canonJSON).join(",") + "]";
    if (o && typeof o === "object")
      return "{" + Object.keys(o).sort().map((k) => JSON.stringify(k) + ":" + canonJSON(o[k])).join(",") + "}";
    return JSON.stringify(o);
  }
  async function sha256(s) {
    const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
    return [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
  }
  async function chainHash(prev, rec) {
    const body = {}; for (const k of Object.keys(rec)) if (k !== "record_hash" && k !== "prev_hash") body[k] = rec[k];
    return sha256(prev + "|" + canonJSON(body));
  }
  async function appendToChain(rec, prev) {
    const r = Object.assign({}, rec, { prev_hash: prev });
    r.record_hash = await chainHash(prev, r);
    return r;
  }
  async function verifyChain(recs) {
    let prev = GENESIS;
    for (let i = 0; i < recs.length; i++) {
      if (recs[i].prev_hash !== prev) return [false, "prev_hash mismatch at index " + i];
      if (recs[i].record_hash !== (await chainHash(prev, recs[i]))) return [false, "record_hash mismatch at index " + i];
      prev = recs[i].record_hash;
    }
    return [true, "ok (" + recs.length + " records)"];
  }

  /* ---------- الشبكات (Union-Find) ---------- */
  function buildClusters(recs, minUrls = 2) {
    const info = new Map(), byEnt = new Map(), parent = new Map();
    const find = (x) => { if (!parent.has(x)) parent.set(x, x); while (parent.get(x) !== x) { parent.set(x, parent.get(parent.get(x))); x = parent.get(x); } return x; };
    for (const r of recs) {
      const u = r.canonical_url, cur = info.get(u);
      if (!cur || r.score > cur.score) info.set(u, { url: u, score: r.score, level: r.suspicion_level });
      find(u);
      const e = r.extracted || {};
      for (const [k, arr] of [["ccp", e.ccp_cle], ["rip", e.rip_ctx], ["phone", e.phones]])
        for (const v of arr || []) { const key = k + ":" + v; if (!byEnt.has(key)) byEnt.set(key, new Set()); byEnt.get(key).add(u); }
    }
    for (const urls of byEnt.values()) { const a = [...urls]; for (const o of a.slice(1)) { const ra = find(a[0]), rb = find(o); if (ra !== rb) parent.set(rb, ra); } }
    const comps = new Map();
    for (const u of info.keys()) { const r = find(u); if (!comps.has(r)) comps.set(r, new Set()); comps.get(r).add(u); }
    const out = [];
    for (const m of comps.values()) {
      if (m.size < minUrls) continue;
      const ents = [...byEnt].map(([k, s]) => ({ key: k, pages: [...s].filter((x) => m.has(x)).length })).filter((e) => e.pages > 0)
        .sort((a, b) => b.pages - a.pages || (a.key < b.key ? -1 : 1));
      const urls = [...m].map((u) => info.get(u)).sort((a, b) => b.score - a.score || (a.url < b.url ? -1 : 1));
      out.push({ size: m.size, max_score: urls[0].score, entities: ents, urls });
    }
    return out.sort((a, b) => b.size - a.size || b.max_score - a.max_score);
  }

  /* ---------- التصدير الآمن ---------- */
  const csvSafe = (v) => (typeof v === "string" && /^[=+\-@\t\r]/.test(v) ? "'" + v : v);
  function toCSV(recs) {
    const f = ["suspicion_level", "score", "category", "canonical_url", "title", "reasons", "review_flags", "phones", "ccp", "checked_at", "record_hash"];
    const q = (v) => '"' + String(csvSafe(v) ?? "").replace(/"/g, '""') + '"';
    const rows = recs.map((r) => {
      const e = r.extracted || {};
      const o = Object.assign({}, r, { reasons: r.reasons.join(" | "), review_flags: r.review_flags.join(" | "), phones: (e.phones || []).join(" | "), ccp: (e.ccp_cle || []).join(" | ") });
      return f.map((k) => q(o[k])).join(",");
    });
    return "\ufeff" + f.join(",") + "\r\n" + rows.join("\r\n");
  }

  const api = { registrable, domainAge, applyDomainAge, extractWallets, analyzeScript, analyzeUrl, ageDays, assess, normalize, containsRoot, extract, canonicalize, analyze, kwInTokens, canonJSON, sha256, chainHash, appendToChain, verifyChain, buildClusters, toCSV, GENESIS };
  if (typeof module !== "undefined") module.exports = api; else root.DZ = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
