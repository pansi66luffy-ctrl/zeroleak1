(() => {
  // Prevent duplicate injection
  if (document.getElementById("zeroleak-ext-host")) return;

  const vault = new Map();        // "[PAN_1]" -> "ABCDE1234F"
  const reverseVault = new Map(); // "ABCDE1234F" -> "[PAN_1]"
  const counters = {};
  let lastEditable = null;

  const RULES = [
    { type: "API_KEY", rx: /\b(?:sk-[a-zA-Z0-9_-]{14,}|AIza[0-9A-Za-z\-_]{20,}|AKIA[0-9A-Z]{16}|ghp_[a-zA-Z0-9]{20,})\b/g },
    { type: "UPI_ID", rx: /\b[a-zA-Z0-9.\-_]{2,}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|paytm|upi|ibl|axl|apl)\b/gi },
    { type: "EMAIL", rx: /\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b/g },
    { type: "CARD", rx: /\b(?:\d{4}[\s-]){3}\d{4}\b|\b\d{16}\b/g },
    { type: "AADHAAR", rx: /\b\d{4}[\s-]\d{4}[\s-]\d{4}\b/g },
    { type: "PAN", rx: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g },
    { type: "PHONE", rx: /(?:\+91[\s-]?)?\b[6-9]\d{4}[\s-]?\d{5}\b/g },
    { type: "AMOUNT", rx: /(?:₹|Rs\.?\s?|INR\s?|\$)\s?\d{1,3}(?:,\d{2,3})*(?:\.\d{1,2})?(?:\s?(?:LPA|lakhs?|crores?|k|K))?/g }
  ];

  // Track whichever text box or chat input the user clicks into
  document.addEventListener("focusin", (e) => {
    const el = e.target;
    if (
      el.tagName === "TEXTAREA" ||
      (el.tagName === "INPUT" && ["text", "search", "email", ""].includes(el.type)) ||
      el.isContentEditable
    ) {
      lastEditable = el;
    }
  });

  function register(type, value) {
    if (reverseVault.has(value)) return reverseVault.get(value);
    counters[type] = (counters[type] || 0) + 1;
    const tok = `[${type}_${counters[type]}]`;
    vault.set(tok, value);
    reverseVault.set(value, tok);
    return tok;
  }

  function scrubString(text) {
    let count = 0;
    let out = text;
    for (const rule of RULES) {
      out = out.replace(rule.rx, (match) => {
        if (match.startsWith("[")) return match;
        count++;
        return register(rule.type, match);
      });
    }
    return { out, count };
  }

  function restoreString(text) {
    let restoredCount = 0;
    const out = text.replace(/\[([A-Z_]+_\d+)\]/g, (match) => {
      if (vault.has(match)) {
        restoredCount++;
        return vault.get(match);
      }
      return match;
    });
    return { out, restoredCount };
  }

  function getText(el) {
    return el.isContentEditable ? el.innerText : el.value;
  }

  function setText(el, val) {
    if (el.isContentEditable) {
      el.innerText = val;
    } else {
      el.value = val;
    }
    // Dispatch input event so React/Next.js apps (ChatGPT/Gemini) see the updated value
    el.dispatchEvent(new Event("input", { bubbles: true }));
  }

  // Build isolated Shadow DOM widget so site CSS never breaks our shield
  const host = document.createElement("div");
  host.id = "zeroleak-ext-host";
  host.style.cssText = "position:fixed;bottom:18px;right:18px;z-index:2147483647;";
  const shadow = host.attachShadow({ mode: "open" });

  shadow.innerHTML = `
    <style>
      .wrap {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
        background: #0b1220;
        color: #e8eefc;
        border: 1px solid #243454;
        border-radius: 14px;
        padding: 10px 12px;
        box-shadow: 0 12px 32px rgba(0,0,0,0.45);
        width: 245px;
      }
      .top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        margin-bottom: 8px;
      }
      .title { font-size: 12px; font-weight: 700; display: flex; align-items: center; gap: 6px; }
      .dot { width: 8px; height: 8px; border-radius: 50%; background: #10b981; box-shadow: 0 0 8px #10b981; }
      .count { font-size: 10px; background: rgba(16,185,129,0.16); color: #6ee7b7; padding: 2px 7px; border-radius: 99px; font-weight: 700; }
      .btns { display: flex; gap: 6px; margin-bottom: 6px; }
      button {
        flex: 1;
        border: none;
        border-radius: 8px;
        padding: 7px 8px;
        font-size: 11px;
        font-weight: 700;
        cursor: pointer;
      }
      .scrub { background: #10b981; color: #041710; }
      .restore { background: #1e293b; color: #e2e8f0; border: 1px solid #334155; }
      .status { font-size: 10px; color: #94a3b8; line-height: 1.35; }
    </style>
    <div class="wrap">
      <div class="top">
        <div class="title"><span class="dot"></span> ZeroLeak Shield</div>
        <span class="count" id="zlCount">0 vaulted</span>
      </div>
      <div class="btns">
        <button class="scrub" id="zlScrub">Scrub Input</button>
        <button class="restore" id="zlRestore">Restore Text</button>
      </div>
      <div class="status" id="zlStatus">Click any text box, then hit Scrub before sending.</div>
    </div>
  `;

  document.documentElement.appendChild(host);

  const statusEl = shadow.getElementById("zlStatus");
  const countEl = shadow.getElementById("zlCount");

  function updateCount() {
    countEl.textContent = `${vault.size} vaulted`;
  }

  shadow.getElementById("zlScrub").addEventListener("click", () => {
    if (!lastEditable) {
      statusEl.textContent = "Click inside a prompt box first.";
      return;
    }
    const { out, count } = scrubString(getText(lastEditable));
    setText(lastEditable, out);
    updateCount();
    statusEl.textContent =
      count > 0
        ? `Masked ${count} secret(s) locally. Safe to submit!`
        : "No raw PII detected in active box.";
  });

  shadow.getElementById("zlRestore").addEventListener("click", async () => {
    // 1. If user highlighted AI reply text on screen, restore it and copy to clipboard
    const selected = window.getSelection().toString();
    if (selected && /\[[A-Z_]+_\d+\]/.test(selected)) {
      const { out, restoredCount } = restoreString(selected);
      if (restoredCount > 0) {
        await navigator.clipboard.writeText(out);
        statusEl.textContent = `Restored ${restoredCount} token(s) to clipboard!`;
        return;
      }
    }
    // 2. Otherwise restore tokens inside the active text box
    if (lastEditable) {
      const { out, restoredCount } = restoreString(getText(lastEditable));
      setText(lastEditable, out);
      statusEl.textContent =
        restoredCount > 0
          ? `Restored ${restoredCount} real value(s) in input.`
          : "Highlight an AI reply with [TOKENS] or click input.";
    }
  });
})();