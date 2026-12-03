(() => {
  if (document.getElementById("zeroleak-ext-host")) return;

  const vault = new Map();
  const reverseVault = new Map();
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
    if (el.isContentEditable) el.innerText = val;
    else el.value = val;
    el.dispatchEvent(new Event("input", { bubbles: true }));
  }

  const host = document.createElement("div");
  host.id = "zeroleak-ext-host";
  host.style.cssText = "position:fixed;bottom:24px;right:24px;z-index:2147483647;";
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
        width: 255px;
        user-select: none;
      }
      .wrap.minimized { width: auto; padding: 8px 12px; }
      .wrap.minimized .body { display: none; }
      .top {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        cursor: grab;
      }
      .top:active { cursor: grabbing; }
      .title { font-size: 12px; font-weight: 700; display: flex; align-items: center; gap: 6px; }
      .dot { width: 8px; height: 8px; border-radius: 50%; background: #10b981; box-shadow: 0 0 8px #10b981; }
      .right-ctrl { display: flex; align-items: center; gap: 6px; }
      .count { font-size: 10px; background: rgba(16,185,129,0.16); color: #6ee7b7; padding: 2px 7px; border-radius: 99px; font-weight: 700; }
      .min-btn {
        background: #1e293b;
        color: #cbd5e1;
        border: 1px solid #334155;
        border-radius: 6px;
        width: 22px;
        height: 22px;
        font-size: 13px;
        line-height: 1;
        cursor: pointer;
        padding: 0;
      }
      .body { margin-top: 8px; }
      .btns { display: flex; gap: 6px; margin-bottom: 6px; }
      .action-btn {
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
    <div class="wrap" id="zlWrap">
      <div class="top" id="zlDragBar" title="Drag to move">
        <div class="title"><span class="dot"></span> ZeroLeak Shield</div>
        <div class="right-ctrl">
          <span class="count" id="zlCount">0 vaulted</span>
          <button class="min-btn" id="zlMinBtn" title="Minimize / Expand">−</button>
        </div>
      </div>
      <div class="body">
        <div class="btns">
          <button class="action-btn scrub" id="zlScrub">Scrub Input</button>
          <button class="action-btn restore" id="zlRestore">Restore Text</button>
        </div>
        <div class="status" id="zlStatus">Drag bar to move. Click input, then Scrub.</div>
      </div>
    </div>
  `;

  document.documentElement.appendChild(host);

  const wrap = shadow.getElementById("zlWrap");
  const dragBar = shadow.getElementById("zlDragBar");
  const minBtn = shadow.getElementById("zlMinBtn");
  const statusEl = shadow.getElementById("zlStatus");
  const countEl = shadow.getElementById("zlCount");

  // Smooth Drag Anywhere Logic
  let isDragging = false;
  let offsetX = 0;
  let offsetY = 0;

  dragBar.addEventListener("mousedown", (e) => {
    if (e.target === minBtn) return;
    isDragging = true;
    const rect = host.getBoundingClientRect();
    offsetX = e.clientX - rect.left;
    offsetY = e.clientY - rect.top;
    host.style.left = `${rect.left}px`;
    host.style.top = `${rect.top}px`;
    host.style.right = "auto";
    host.style.bottom = "auto";
    e.preventDefault();
  });

  document.addEventListener("mousemove", (e) => {
    if (!isDragging) return;
    const maxX = window.innerWidth - host.offsetWidth;
    const maxY = window.innerHeight - host.offsetHeight;
    const nextX = Math.max(0, Math.min(e.clientX - offsetX, maxX));
    const nextY = Math.max(0, Math.min(e.clientY - offsetY, maxY));
    host.style.left = `${nextX}px`;
    host.style.top = `${nextY}px`;
  });

  document.addEventListener("mouseup", () => {
    isDragging = false;
  });

  minBtn.addEventListener("click", () => {
    wrap.classList.toggle("minimized");
    minBtn.textContent = wrap.classList.contains("minimized") ? "+" : "−";
  });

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
      count > 0 ? `Masked ${count} secret(s) locally. Safe to submit!` : "No raw PII detected in active box.";
  });

  shadow.getElementById("zlRestore").addEventListener("click", async () => {
    const selected = window.getSelection().toString();
    if (selected && /\[[A-Z_]+_\d+\]/.test(selected)) {
      const { out, restoredCount } = restoreString(selected);
      if (restoredCount > 0) {
        await navigator.clipboard.writeText(out);
        statusEl.textContent = `Restored ${restoredCount} token(s) to clipboard!`;
        return;
      }
    }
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