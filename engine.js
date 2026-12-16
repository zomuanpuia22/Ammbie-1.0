/* AMBIE scoring engine.
 * 5 weighted pillars: P1 30, P2 10, P3 25, P4 20, P5 15.
 * Risk = sum(pillar raw score / 100 * weight), clamped to 0..100.
 */
(function (root) {
  "use strict";

  const WEIGHTS = { p1: 30, p2: 10, p3: 25, p4: 20, p5: 15 };
  const LABELS = {
    p1: "URL & Domain",
    p2: "Trust Signals",
    p3: "Page & Form",
    p4: "Manipulation",
    p5: "Brand & Context"
  };

  const RISKY_TLDS = new Set([
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "loan",
    "win", "bid", "buzz", "rest", "cam", "zip", "mov", "icu"
  ]);
  const MID_TLDS = new Set(["online", "site", "website", "live", "store", "shop", "club", "info", "pro"]);
  const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "rb.gy"]);
  const MULTI_SUFFIXES = new Set([
    "gov.in", "nic.in", "ac.in", "co.in", "org.in", "net.in", "edu.in", "res.in",
    "com.au", "co.uk", "org.uk", "ac.uk", "co.jp", "com.br", "co.za"
  ]);

  const OFFICIAL_DOMAINS = {
    "scholarships.gov.in": "National Scholarship Portal",
    "fastag.ihmcl.com": "NHAI FASTag (IHMCL)",
    "vtu.ac.in": "Visvesvaraya Technological University",
    "bbmp.gov.in": "Bruhat Bengaluru Mahanagara Palike",
    "onlinesbi.sbi": "State Bank of India",
    "hdfcbank.com": "HDFC Bank",
    "paytm.com": "Paytm",
    "indiapost.gov.in": "India Post",
    "incometax.gov.in": "Income Tax e-Filing",
    "uidai.gov.in": "UIDAI Aadhaar",
    "github.com": "GitHub",
    "google.com": "Google",
    "paypal.com": "PayPal",
    "microsoft.com": "Microsoft",
    "apple.com": "Apple",
    "amazon.in": "Amazon India"
  };

  // Pillar 1: brand words used in URL / domain checks.
  const P1_WORDS = [
    "fastag", "ihmcl", "vtu", "nsp", "scholarship", "bbmp", "tender", "sbi", "hdfc",
    "paytm", "paypal", "google", "microsoft", "apple", "amazon", "netflix", "github",
    "kyc", "verify", "update", "login", "secure", "account", "wallet", "otp", "upi",
    "nic", "gov", "bank", "refund", "prize", "bonus", "claim", "offer", "alert"
  ];
  // Pillar 3: field names and form words that ask for personal data.
  const P3_WORDS = [
    "kyc", "verify", "update", "apply", "login", "signin", "secure", "otp", "upi", "pin",
    "cvv", "aadhaar", "aadhar", "payment", "pay", "fee", "submit", "confirm", "claim",
    "wallet", "netbanking", "auth", "form"
  ];
  // Pillar 4: urgency, fee lure and fake seal words.
  const P4_WORDS = [
    "urgent", "verify", "kyc", "update", "blocked", "suspend", "immediately", "warning",
    "alert", "apply", "now", "today", "fee", "otp", "upi", "confirm", "claim", "prize",
    "bonus", "free", "scholarship", "last", "tender"
  ];
  const REDIRECT_KEYS = ["redirect", "next", "url", "target", "dest", "goto", "return_to", "continue", "forward", "to", "link"];
  const SOURCE_KEYS = ["utm_source", "source", "ref", "referrer", "from", "fbclid", "gclid", "utm_medium"];
  const CLOAK_PATH_WORDS = ["redirect", "go", "out", "click", "track", "cloak", "gate", "away", "jump", "visit", "link", "r"];
  // Pillar 5: words that claim official status.
  const CONTEXT_WORDS = [
    "govt", "government", "official", "national", "approved", "verified", "ministry",
    "seal", "india", "portal", "scheme", "yojana"
  ];

  const OFFICIAL_HINTS = [
    { words: ["fastag", "ihmcl"], name: "NHAI FASTag", url: "fastag.ihmcl.com" },
    { words: ["scholarship", "nsp", "vtu"], name: "National Scholarship Portal", url: "scholarships.gov.in" },
    { words: ["bbmp"], name: "BBMP", url: "bbmp.gov.in" },
    { words: ["sbi"], name: "State Bank of India", url: "onlinesbi.sbi" },
    { words: ["hdfc"], name: "HDFC Bank", url: "hdfcbank.com" },
    { words: ["paytm"], name: "Paytm", url: "paytm.com" },
    { words: ["indiapost"], name: "India Post", url: "indiapost.gov.in" },
    { words: ["uidai", "aadhaar"], name: "UIDAI", url: "uidai.gov.in" },
    { words: ["incometax"], name: "Income Tax e-Filing", url: "incometax.gov.in" },
    { words: ["paypal"], name: "PayPal", url: "paypal.com" },
    { words: ["google", "gmail"], name: "Google", url: "google.com" },
    { words: ["microsoft", "outlook"], name: "Microsoft", url: "microsoft.com" },
    { words: ["apple", "icloud"], name: "Apple", url: "apple.com" },
    { words: ["amazon"], name: "Amazon", url: "amazon.in" },
    { words: ["netflix"], name: "Netflix", url: "netflix.com" },
    { words: ["github"], name: "GitHub", url: "github.com" }
  ];

  function isIpAddress(host) {
    if (/^(\d{1,3}\.){3}\d{1,3}$/.test(host)) return true;
    if (/^\[?[0-9a-fA-F:]+\]?$/.test(host) && host.includes(":")) return true;
    return false;
  }

  function splitDomainParts(hostname) {
    if (isIpAddress(hostname)) {
      return { subdomain: "", registrableDomain: hostname, sld: hostname, tld: "" };
    }
    const clean = hostname.replace(/\.+$/, "").toLowerCase();
    const parts = clean.split(".").filter(Boolean);
    if (parts.length <= 1) {
      return { subdomain: "", registrableDomain: clean, sld: clean, tld: "" };
    }
    const lastTwo = parts.slice(-2).join(".");
    if (parts.length >= 3 && MULTI_SUFFIXES.has(lastTwo)) {
      return {
        subdomain: parts.slice(0, -3).join("."),
        registrableDomain: parts.slice(-3).join("."),
        sld: parts[parts.length - 3],
        tld: lastTwo
      };
    }
    return {
      subdomain: parts.slice(0, -2).join("."),
      registrableDomain: parts.slice(-2).join("."),
      sld: parts[parts.length - 2],
      tld: parts[parts.length - 1]
    };
  }

  function parseUrl(rawInput) {
    const trimmed = String(rawInput || "").trim();
    if (!trimmed) return null;
    const hadScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
    const candidate = hadScheme ? trimmed : `https://${trimmed}`;
    let parsed;
    try {
      parsed = new URL(candidate);
    } catch (e) {
      return null;
    }
    if (!parsed.hostname) return null;
    const hostname = parsed.hostname.toLowerCase();
    if (!hostname.includes(".") && !isIpAddress(hostname)) return null;

    return {
      raw: trimmed,
      hadScheme,
      protocol: parsed.protocol.replace(":", ""),
      hostname,
      port: parsed.port,
      pathname: parsed.pathname || "/",
      search: parsed.search || "",
      hash: parsed.hash || "",
      username: parsed.username || "",
      hasAtMask: trimmed.includes("@") && trimmed.indexOf("@") < (trimmed.indexOf("/", 8) === -1 ? trimmed.length : trimmed.indexOf("/", 8)),
      isIp: isIpAddress(hostname)
    };
  }

  function tokensOf(str) {
    return String(str || "")
      .toLowerCase()
      .split(/[^a-z0-9]+/)
      .filter((t) => t.length >= 2);
  }

  function matchWords(tokens, wordList) {
    const hits = [];
    for (const word of wordList) {
      const found = tokens.some((t) => t === word || (t.length >= 5 && t.includes(word)) || (word.length >= 5 && word.includes(t)));
      if (found) hits.push(word);
    }
    return hits;
  }

  function isOfficialDomain(domain) {
    if (OFFICIAL_DOMAINS[domain]) return OFFICIAL_DOMAINS[domain];
    if (/\.(gov\.in|nic\.in|ac\.in|res\.in)$/.test(domain)) return "Government / education domain";
    return null;
  }

  function clamp(v) {
    return Math.max(0, Math.min(100, Math.round(v)));
  }

  function pillarState(points, max) {
    const r = max ? points / max : 0;
    if (r >= 0.55) return "danger";
    if (r >= 0.25) return "warn";
    return "ok";
  }

  function scoreUrl(rawInput) {
    const info = parseUrl(rawInput);
    if (!info) return null;

    const parts = splitDomainParts(info.hostname);
    const { subdomain, registrableDomain, sld, tld } = parts;
    // Check the full host first so official subdomains (fastag.ihmcl.com) match.
    const officialHost = !info.isIp && OFFICIAL_DOMAINS[info.hostname] ? info.hostname : registrableDomain;
    const officialName = info.isIp ? null : isOfficialDomain(officialHost);
    const isOfficial = Boolean(officialName);
    const hasPuny = info.hostname.split(".").some((l) => l.startsWith("xn--"));
    const hasNonAscii = /[^\x00-\x7F]/.test(info.raw);

    const hostTokens = tokensOf(`${subdomain} ${sld}`);
    const pathTokens = tokensOf(`${info.pathname} ${info.search}`);
    const allTokens = hostTokens.concat(pathTokens);
    const hyphens = (sld.match(/-/g) || []).length;

    let queryParams = null;
    try {
      queryParams = new URLSearchParams(info.search);
    } catch (e) {
      queryParams = null;
    }

    // ---------- Pillar 1: URL & Domain (30) ----------
    let p1 = 0;
    const p1Reasons = [];
    if (!isOfficial) {
      if (info.isIp) { p1 += 80; p1Reasons.push("raw IP address"); }
      if (hasPuny || hasNonAscii) { p1 += 75; p1Reasons.push("look-alike letters"); }
      if (RISKY_TLDS.has(tld)) { p1 += 45; p1Reasons.push(`risky .${tld} ending`); }
      else if (MID_TLDS.has(tld)) { p1 += 30; p1Reasons.push(`uncommon .${tld} ending`); }
      if (SHORTENERS.has(registrableDomain)) { p1 += 70; p1Reasons.push("shortened link"); }
      const brandHits = matchWords(hostTokens, P1_WORDS);
      if (brandHits.length) {
        p1 += Math.min(50, brandHits.length * 18);
        p1Reasons.push(`brand words: ${brandHits.slice(0, 4).join(", ")}`);
      }
      if (hyphens >= 2) { p1 += 14; p1Reasons.push(`${hyphens} hyphens in the name`); }
      else if (hyphens === 1) p1 += 6;
      if (subdomain && /\.(com|org|net|in)\b/.test(subdomain)) { p1 += 30; p1Reasons.push("look-alike words in the subdomain"); }
    }
    p1 = clamp(p1);

    // ---------- Pillar 2: Trust Signals (10) ----------
    // Only adds risk. No HTTPS, cheap ending, or a hidden host raises it. Never lowers it.
    let p2 = 0;
    const p2Reasons = [];
    if (isOfficial) {
      p2 = 5;
    } else {
      p2 = 50; // HTTPS is free and domain age is not verified offline
      if (info.protocol !== "https") { p2 += 45; p2Reasons.push("no HTTPS"); }
      if (RISKY_TLDS.has(tld)) { p2 += 45; p2Reasons.push(`cheap .${tld} domain, age not verified`); }
      else if (MID_TLDS.has(tld)) { p2 += 12; p2Reasons.push(`.${tld} domain, age not verified`); }
      if (SHORTENERS.has(registrableDomain)) { p2 = Math.max(p2, 85); p2Reasons.push("link shortener hides the real site"); }
      if (info.port && info.port !== "443" && info.port !== "80") { p2 += 20; p2Reasons.push(`odd port :${info.port}`); }
      if (hasPuny || hasNonAscii) { p2 += 40; p2Reasons.push("look-alike letters need a special certificate"); }
    }
    p2 = clamp(p2);

    // ---------- Pillar 3: Page & Form (25) ----------
    // Link-only check: form field words, hidden server, redirects and cloaked paths.
    let p3 = 0;
    const p3Reasons = [];
    if (!isOfficial) {
      const trapHits = matchWords(allTokens, P3_WORDS);
      if (trapHits.length) {
        p3 += Math.min(66, trapHits.length * 22);
        p3Reasons.push(`asks for: ${trapHits.slice(0, 4).join(", ")}`);
      }
      if (info.hasAtMask || info.isIp) { p3 = Math.max(p3, 85); p3Reasons.push("hidden real server"); }
      if (info.port && info.port !== "443" && info.port !== "80") p3 += 25;

      if (queryParams) {
        let redirectHit = null;
        let searchSourceHit = null;
        queryParams.forEach((value, key) => {
          const k = key.toLowerCase();
          if (REDIRECT_KEYS.includes(k) && /^(https?:)?\/\/|^\/|^www\./i.test(value.trim())) redirectHit = key;
          if (SOURCE_KEYS.includes(k)) {
            const v = value.toLowerCase();
            if (k === "gclid" || k === "fbclid" || /google|bing|search|yahoo|ads|duckduckgo/.test(v)) searchSourceHit = `${key}=${value.slice(0, 20)}`;
          }
        });
        if (redirectHit) { p3 += 60; p3Reasons.push(`hidden redirect in "${redirectHit}"`); }
        if (searchSourceHit) { p3 += 35; p3Reasons.push(`different page for search visitors (${searchSourceHit})`); }
      }
      const pathSegs = tokensOf(info.pathname);
      const cloakSeg = CLOAK_PATH_WORDS.find((w) => pathSegs.includes(w));
      if (cloakSeg && (info.search || pathSegs.length >= 2)) { p3 += 25; p3Reasons.push(`cloak-like path step "${cloakSeg}"`); }
      if (/https?:\/\//i.test(info.search) || /https?:\/\//i.test(info.hash || "")) { p3 += 30; p3Reasons.push("second link hidden inside the link"); }
      if (info.hostname.split(".").some((l) => l === "blogspot" || l === "wordpress" || l === "weebly" || l === "wixsite")) {
        p3 += 25;
        p3Reasons.push("free blog host used for a payment page");
      }
    }
    p3 = clamp(p3);

    // ---------- Pillar 4: Manipulation (20) ----------
    let p4 = 0;
    const p4Reasons = [];
    const lureHits = matchWords(allTokens, P4_WORDS);
    if (isOfficial) {
      p4 = lureHits.length ? 25 : 0; // words like "scholarship" are fine on the official site
    } else {
      if (lureHits.length) {
        p4 += Math.min(88, lureHits.length * 22);
        p4Reasons.push(`pressure words: ${lureHits.slice(0, 4).join(", ")}`);
      }
    }
    p4 = clamp(p4);

    // ---------- Pillar 5: Brand & Context (15) ----------
    // A brand or official-sounding word is shown, but the domain is not that brand's real one.
    let p5 = 0;
    const p5Reasons = [];
    if (!isOfficial) {
      const brandHits = OFFICIAL_HINTS.filter((h) =>
        matchWords(allTokens, h.words).length > 0
      );
      if (brandHits.length) {
        p5 += Math.min(80, 60 + (brandHits.length - 1) * 10);
        const names = brandHits.slice(0, 2).map((h) => `${h.name} (${h.url})`);
        p5Reasons.push(`shows ${names.join(", ")} but the domain is not the real one`);
      }
      const ctxHits = matchWords(allTokens, CONTEXT_WORDS);
      if (ctxHits.length) {
        p5 += ctxHits.length >= 2 ? 35 : 20;
        p5Reasons.push(`official-sounding words: ${ctxHits.slice(0, 3).join(", ")}`);
      }
    }
    p5 = clamp(p5);

    const raws = { p1, p2, p3, p4, p5 };
    const keys = ["p1", "p2", "p3", "p4", "p5"];
    let risk = 0;
    const pillars = keys.map((key, i) => {
      const weight = WEIGHTS[key];
      const raw = raws[key];
      const points = Math.round((raw / 100) * weight * 10) / 10;
      risk += (raw / 100) * weight;
      return {
        key,
        num: i + 1,
        label: LABELS[key],
        weight,
        raw,
        points,
        max: weight,
        state: pillarState(points, weight)
      };
    });
    // A link that hides a redirect or cloaked path (P3) is a strong signal on its own.
    let riskFloor = 0;
    if (p3 >= 80) riskFloor = 60;
    risk = clamp(Math.max(risk, riskFloor));

    // Pillar plain-language texts
    const p1Text = isOfficial
      ? `Matches the official domain ${officialHost} (${officialName}).`
      : p1Reasons.length
        ? `Domain signals: ${p1Reasons.join("; ")}.`
        : "No look-alike domain, risky ending, or raw IP found.";
    const p2Text = isOfficial
      ? "Official domain with HTTPS and a trusted ending."
      : p2Reasons.length
        ? `Trust signals: ${p2Reasons.join("; ")}. Domain age is not checked.`
        : "Uses HTTPS and a normal domain ending. Domain age is not checked.";
    const p3Text = isOfficial
      ? "No hidden server, redirect, or form trap in the link."
      : p3Reasons.length
        ? `Page and form traps: ${p3Reasons.join("; ")}.`
        : "No form trap or hidden redirect found in the link.";
    const p4Text = isOfficial
      ? "Official site. Still check the address bar before you pay."
      : p4Reasons.length
        ? `Manipulation words: ${p4Reasons.join("; ")}.`
        : "No panic or fee words in the link.";
    const p5Text = isOfficial
      ? `Brand and domain match the official site (${officialName}).`
      : p5Reasons.length
        ? `Brand and context: ${p5Reasons.join("; ")}.`
        : "No brand name mismatch found.";

    pillars[0].text = p1Text;
    pillars[1].text = p2Text;
    pillars[2].text = p3Text;
    pillars[3].text = p4Text;
    pillars[4].text = p5Text;

    // Verdict + plain action steps
    const hostLabel = info.isIp ? "Raw IP address" : registrableDomain;
    let level, label, title, desc;
    if (risk >= 55) {
      level = "danger";
      label = "DANGEROUS";
      title = "Likely fake website. Do not pay or login.";
      desc = `This link scored ${risk}/100. It looks like a copy that targets your money or details.`;
    } else if (risk >= 24) {
      level = "warn";
      label = "SUSPICIOUS";
      title = "Check this website before you trust it.";
      desc = `This link scored ${risk}/100. Some parts look risky. Confirm the real owner first.`;
    } else {
      level = "safe";
      label = "SAFE";
      title = "No strong fake signals found.";
      desc = `This link scored ${risk}/100. It matches official signals, but always check the address bar.`;
    }

    const advice = [];
    if (level === "danger") {
      advice.push("Close this page now. Do not pay any fee.");
      advice.push("Never type your OTP, UPI PIN, CVV, or Aadhaar number on this site.");
      advice.push("If you already paid or shared details, call 1930 at once.");
    } else if (level === "warn") {
      advice.push("Do not enter personal details until you confirm the domain.");
      advice.push("Open the official website from your bookmark or app, not from this link.");
      advice.push("Ask a family member or call 1930 if someone pushed you to pay fast.");
    } else {
      advice.push("The domain matches the official list.");
      advice.push("Still check the address bar and the amount before you pay.");
      advice.push("Save the official website as a bookmark for next time.");
    }

    // Official site suggestion for fake look-alikes
    let official = null;
    if (isOfficial) {
      official = { name: officialName, url: officialHost };
    } else {
      const hit = OFFICIAL_HINTS.find((h) => h.words.some((w) => allTokens.some((t) => t === w || t.includes(w))));
      if (hit) official = { name: hit.name, url: hit.url };
    }

    return {
      raw: info.raw,
      protocol: info.protocol,
      risk,
      level,
      label,
      title,
      desc,
      host: hostLabel,
      registrableDomain: isOfficial ? officialHost : registrableDomain,
      official,
      advice,
      pillars,
      tokens: { host: hostTokens, path: pathTokens }
    };
  }

  const api = { scoreUrl, parseUrl, WEIGHTS };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.AmbieEngine = api;
})(typeof window !== "undefined" ? window : globalThis);
