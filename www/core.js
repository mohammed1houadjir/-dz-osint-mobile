/* dz-scam-osint mobile — المحرك (منفذ من Python v2.0.1). مؤشرات اشتباه وليست أدلة. */
(function (root) {
  "use strict";
  // \w في JS ASCII فقط؛ نحوّله إلى يونيكود ليطابق Python (حيوي للنص العربي)
  const U = (s) => s.replace(/\\W/g, "[^\\p{L}\\p{N}_]").replace(/\\w/g, "[\\p{L}\\p{N}_]");
  const RX = (s, f = "u") => new RegExp(U(s), f);
  const esc = (s) => s.replace(/[.*+?^${}()|[\]\\\/-]/g, "\\$&");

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

  const api = { normalize, containsRoot, extract, canonicalize, analyze, kwInTokens, canonJSON, sha256, chainHash, appendToChain, verifyChain, buildClusters, toCSV, GENESIS };
  if (typeof module !== "undefined") module.exports = api; else root.DZ = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
