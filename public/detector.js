// ZeroLeak Multi-Layer Local Detection Engine
// Layer 1: Deterministic Indian/Global PII Regex
// Layer 2: Mathematical Checksums (Verhoeff for Aadhaar, Luhn for Cards)
// Layer 3: Custom Enterprise Confidential Terms (e.g., "Project Titan")
// Layer 4: Shannon Entropy Scanner for Unknown Secrets/Passwords

(function (global) {
  // --- VERHOEFF CHECKSUM TABLES (Official UIDAI Aadhaar Validation) ---
  const V_D = [
    [0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],
    [3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],
    [6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],
    [9,8,7,6,5,4,3,2,1,0]
  ];
  const V_P = [
    [0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],
    [8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],
    [2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]
  ];

  function isValidVerhoeff(numStr) {
    const digits = numStr.replace(/\D/g, "");
    if (digits.length !== 12) return false;
    let c = 0;
    const rev = digits.split("").reverse().map(Number);
    for (let i = 0; i < rev.length; i++) {
      c = V_D[c][V_P[i % 8][rev[i]]];
    }
    return c === 0;
  }

  // --- LUHN ALGORITHM (Credit/Debit Card Validation) ---
  function isValidLuhn(numStr) {
    const digits = numStr.replace(/\D/g, "");
    if (digits.length < 13 || digits.length > 19) return false;
    let sum = 0;
    let doubleDigit = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = parseInt(digits[i], 10);
      if (doubleDigit) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      doubleDigit = !doubleDigit;
    }
    return sum % 10 === 0;
  }

  // --- SHANNON ENTROPY (Catches Unknown Passwords, JWTs, Proprietary Keys) ---
  function shannonEntropy(str) {
    const freq = {};
    for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
    let entropy = 0;
    const len = str.length;
    for (const ch in freq) {
      const p = freq[ch] / len;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function looksLikeHighEntropySecret(word) {
    if (word.length < 16 || word.length > 140) return false;
    if (/^https?:\/\//i.test(word) || word.includes("://")) return false;
    const hasUpper = /[A-Z]/.test(word);
    const hasLower = /[a-z]/.test(word);
    const hasDigit = /[0-9]/.test(word);
    const classCount = [hasUpper, hasLower, hasDigit].filter(Boolean).length;
    if (classCount < 2) return false;
    return shannonEntropy(word) >= 3.6;
  }

  // Applies a regex replacement ONLY to raw text segments, never inside existing [TOKENS]
  function replaceOutsideTokens(text, regex, replacer) {
    const parts = text.split(/(\[[A-Z_]+_\d+\])/g);
    for (let i = 0; i < parts.length; i += 2) {
      parts[i] = parts[i].replace(regex, replacer);
    }
    return parts.join("");
  }

  const DETECTORS = [
    {
      type: "API_KEY",
      regex: /\b(?:sk-[a-zA-Z0-9_-]{14,}|AIza[0-9A-Za-z\-_]{20,}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
      verify: () => "SIGNATURE MATCH"
    },
    {
      type: "UPI_ID",
      regex: /\b[a-zA-Z0-9.\-_]{2,}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|paytm|upi|ibl|axl|apl)\b/gi,
      verify: () => "UPI HANDLE"
    },
    {
      type: "EMAIL",
      regex: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g,
      verify: () => "RFC-5322"
    },
    {
      type: "CARD",
      regex: /\b(?:\d{4}[\s-]){3}\d{4}\b|\b\d{16}\b/g,
      verify: (val) => (isValidLuhn(val) ? "LUHN VERIFIED" : "PATTERN MATCH")
    },
    {
      type: "AADHAAR",
      regex: /\b(?:\d{4}[\s-]\d{4}[\s-]\d{4}|\d{12})\b/g,
      verify: (val) => (isValidVerhoeff(val) ? "VERHOEFF VERIFIED" : "PATTERN MATCH")
    },
    {
      type: "PAN",
      regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g,
      verify: () => "ITD FORMAT"
    },
    {
      type: "PHONE",
      regex: /(?:\+91[\s-]?)?\b[6-9]\d{4}[\s-]?\d{5}\b/g,
      verify: () => "E.164 / IN"
    },
    {
      type: "IP_ADDR",
      regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
      verify: () => "IPv4"
    },
    {
      type: "AMOUNT",
      regex: /(?:₹|Rs\.?\s?|INR\s?|\$)\s?\d{1,3}(?:,\d{2,3})*(?:\.\d{1,2})?(?:\s?(?:LPA|lakhs?|crores?|k|K))?/g,
      verify: () => "FINANCIAL"
    },
    {
      type: "PERSON",
      isContextual: true,
      regex: /\b(Employee:|Client:|Candidate:|Name:|Lead Engineer:|Dear|Mr\.|Ms\.|Dr\.)[ \t]+([A-Z][a-z]+(?:[ \t]+[A-Z][a-z]+){1,2})\b/g,
      verify: () => "CONTEXTUAL NER"
    }
  ];

  function escapeRegex(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }

  function scrubText(rawText, options = {}) {
    const enabledRules =
      options.enabledRules ||
      new Set(DETECTORS.map((d) => d.type).concat(["HIGH_ENTROPY", "CUSTOM"]));
    const customTerms = (options.customTerms || []).map((t) => t.trim()).filter(Boolean);

    const tokenVault = new Map();
    const reverseVault = new Map();
    const entries = [];
    const counters = {};

    const register = (type, value, method) => {
      if (reverseVault.has(value)) return reverseVault.get(value);
      counters[type] = (counters[type] || 0) + 1;
      const token = `[${type}_${counters[type]}]`;
      tokenVault.set(token, value);
      reverseVault.set(value, token);
      entries.push({ token, type, value, method });
      return token;
    };

    let scrubbed = rawText;

    // 1. Structured PII Detectors + Checksums
    for (const d of DETECTORS) {
      if (!enabledRules.has(d.type)) continue;
      if (d.isContextual) {
        scrubbed = replaceOutsideTokens(scrubbed, d.regex, (full, prefix, name) => {
          return `${prefix} ${register(d.type, name, d.verify(name))}`;
        });
      } else {
        scrubbed = replaceOutsideTokens(scrubbed, d.regex, (match) => {
          return register(d.type, match, d.verify(match));
        });
      }
    }

    // 2. Custom Enterprise Confidential Terms (longest first)
    if (enabledRules.has("CUSTOM") && customTerms.length > 0) {
      const sorted = [...customTerms].sort((a, b) => b.length - a.length);
      for (const term of sorted) {
        const rx = new RegExp(`\\b${escapeRegex(term)}\\b`, "gi");
        scrubbed = replaceOutsideTokens(scrubbed, rx, (match) =>
          register("CUSTOM", match, "CUSTOM POLICY")
        );
      }
    }

    // 3. Unknown Secret Scanner (Shannon Entropy — supports symbols like !@#$)
    if (enabledRules.has("HIGH_ENTROPY")) {
      scrubbed = replaceOutsideTokens(
        scrubbed,
        /[A-Za-z0-9_\-+=/.!@#$%^&*~?]{16,140}/g,
        (word) => {
          const cleaned = word.replace(/[.,;:!?]+$/, "");
          const trailing = word.slice(cleaned.length);
          if (!looksLikeHighEntropySecret(cleaned)) return word;
          const h = shannonEntropy(cleaned).toFixed(2);
          return register("HIGH_ENTROPY", cleaned, `ENTROPY H=${h}`) + trailing;
        }
      );
    }

    return { scrubbed, tokenVault, entries };
  }

  function restoreText(cloudReply, tokenVault) {
    return cloudReply.replace(/\[([A-Z_]+_\d+)\]/g, (match) =>
      tokenVault.has(match) ? tokenVault.get(match) : match
    );
  }

  global.ZeroLeakDetector = {
    scrubText,
    restoreText,
    isValidVerhoeff,
    isValidLuhn,
    shannonEntropy
  };
})(window);