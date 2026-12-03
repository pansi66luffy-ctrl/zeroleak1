(() => {
  let currentResult = { scrubbed: "", tokenVault: new Map(), entries: [] };
  let lastProxyMeta = null;
  let lastCloudReply = "";
  let outputView = "restored";
  let vaultBlurred = false;

  const PRESETS = {
    hr: `Draft a formal onboarding email for Project Titan at NovaTech:
Employee: Ananya Deshmukh
Email: ananya.deshmukh@novatech.in
Phone: +91 98451 22390
Aadhaar: 4829 7310 9921
PAN: ABCDE1234F
Offered CTC: ₹18,50,000 LPA

Ask her to confirm these KYC details and reply by Friday.`,

    fintech: `Write a polite customer resolution note for an escalated refund ticket:
Client: Rajesh Kulkarni
Phone: +91 91234 56780
Email: rajesh.k92@gmail.com
UPI ID: rajeshk@okhdfcbank
Card Used: 4532 8910 2234 7761
PAN: BZQPK8821M
Refund Amount: ₹24,999

Confirm the duplicate charge is reversed and will reflect within 24 hours.`,

    devops: `Summarize this P1 incident for Project Titan and draft a rotation checklist:
Lead Engineer: Vikram Nair
Contact: vikram.nair@cloudops.io
Server IP: 192.168.42.108
Leaked OpenAI Key: sk-proj98aBcDeFgHiJkLmNoPqRsTuVwXyZ12
Unknown Prod Password: x9K!mQ7vR2pL8zW4nT6yB3cF
Estimated Exposure: ₹4,20,000

List 3 immediate containment steps without exposing credentials.`
  };

  const els = {
    rawInput: document.getElementById("rawInput"),
    customTerms: document.getElementById("customTermsInput"),
    scrubbedOutput: document.getElementById("scrubbedOutput"),
    finalOutput: document.getElementById("finalOutput"),
    parityBanner: document.getElementById("parityBanner"),
    vaultTableBody: document.getElementById("vaultTableBody"),
    packetLog: document.getElementById("packetLog"),
    statCount: document.getElementById("statCount"),
    statBytes: document.getElementById("statBytes"),
    statParity: document.getElementById("statParity"),
    statHash: document.getElementById("statHash"),
    firewallStatus: document.getElementById("firewallStatus"),
    outputStatus: document.getElementById("outputStatus"),
    inputInfo: document.getElementById("inputInfo"),
    sendBtn: document.getElementById("sendBtn"),
    dropZone: document.getElementById("dropZone"),
    fileInput: document.getElementById("fileInput")
  };

  function escapeHtml(str) {
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function getEnabledRules() {
    const enabled = new Set();
    document.querySelectorAll('#filterBar input[type="checkbox"]').forEach((cb) => {
      if (cb.checked) enabled.add(cb.dataset.rule);
    });
    if (enabled.has("API_KEY")) enabled.add("IP_ADDR");
    return enabled;
  }

  function getCustomTerms() {
    return els.customTerms.value
      .split(",")
      .map((t) => t.trim())
      .filter(Boolean);
  }

  function runFirewall() {
    const raw = els.rawInput.value;
    currentResult = window.ZeroLeakDetector.scrubText(raw, {
      enabledRules: getEnabledRules(),
      customTerms: getCustomTerms()
    });

    // Panel 2 render
    if (!currentResult.scrubbed.trim()) {
      els.scrubbedOutput.innerHTML = `<span class="empty-state">Tokenized prompt appears here in real time...</span>`;
      els.firewallStatus.textContent = "Ready";
    } else {
      els.scrubbedOutput.innerHTML = escapeHtml(currentResult.scrubbed).replace(
        /\[([A-Z_]+_\d+)\]/g,
        `<span class="token-chip">[$1]</span>`
      );
      els.firewallStatus.textContent =
        currentResult.entries.length > 0
          ? `${currentResult.entries.length} secret(s) neutralized locally`
          : "No PII detected — clear to send";
    }

    // Metrics
    els.statCount.textContent = currentResult.entries.length;
    const blockedBytes = currentResult.entries.reduce((sum, e) => sum + e.value.length, 0);
    els.statBytes.textContent = `${blockedBytes} B`;

    renderVaultTable();
  }

  function renderVaultTable() {
    if (currentResult.entries.length === 0) {
      els.vaultTableBody.innerHTML = `<tr><td colspan="4" class="empty-state">No sensitive entities vaulted yet.</td></tr>`;
      return;
    }

    els.vaultTableBody.innerHTML = currentResult.entries
      .map(
        (e) => `
        <tr>
          <td><span class="token-chip">${escapeHtml(e.token)}</span></td>
          <td style="color: var(--muted); font-weight: 600;">${escapeHtml(e.type)}</td>
          <td><span class="method-pill">${escapeHtml(e.method)}</span></td>
          <td class="${vaultBlurred ? "blurred" : ""}" style="font-family: monospace; color: #6ee7b7;">
            ${escapeHtml(e.value)}
          </td>
        </tr>`
      )
      .join("");
  }

  async function sendViaProxy() {
    if (!currentResult.scrubbed.trim()) return;

    els.sendBtn.disabled = true;
    els.sendBtn.textContent = "Routing via Local Proxy...";
    els.outputStatus.textContent = "Transmitting sanitized payload...";

    const tokenList = currentResult.entries.map((e) => e.token);
    const requestBody = {
      scrubbedPrompt: currentResult.scrubbed,
      tokenList,
      maskedCount: tokenList.length
    };

    try {
      const res = await fetch("/api/proxy", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(requestBody)
      });

      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Proxy rejected request");

      lastCloudReply = data.reply;
      lastProxyMeta = data;

      els.statHash.textContent = data.auditHash;
      els.statParity.textContent = `${data.parityScore}%`;
      els.outputStatus.textContent = `Engine: ${data.engine} • Rehydrated locally`;

      if (data.missingTokens && data.missingTokens.length > 0) {
        els.parityBanner.className = "parity-banner warn";
        els.parityBanner.textContent = `Parity Warning: AI omitted ${data.missingTokens.join(", ")}`;
      } else {
        els.parityBanner.className = "parity-banner ok";
        els.parityBanner.textContent = `Token Parity 100% Verified — All ${tokenList.length} placeholder(s) intact.`;
      }

      els.packetLog.textContent = JSON.stringify(
        {
          route: "POST /api/proxy",
          engine: data.engine,
          audit_sha256: data.auditHash,
          timestamp: data.timestamp,
          pii_bytes_transmitted: 0,
          tokens_protected: tokenList.length,
          parity_score: `${data.parityScore}%`,
          outbound_payload_preview: currentResult.scrubbed
        },
        null,
        2
      );

      renderFinalOutput();
    } catch (err) {
      els.outputStatus.textContent = `Blocked / Error: ${err.message}`;
      els.parityBanner.className = "parity-banner warn";
      els.parityBanner.textContent = err.message;
    } finally {
      els.sendBtn.disabled = false;
      els.sendBtn.innerHTML = "Send via Local Proxy &rarr;";
    }
  }

  function renderFinalOutput() {
    if (!lastCloudReply) return;

    if (outputView === "cloud") {
      els.finalOutput.innerHTML = escapeHtml(lastCloudReply).replace(
        /\[([A-Z_]+_\d+)\]/g,
        `<span class="token-chip">[$1]</span>`
      );
    } else {
      els.finalOutput.innerHTML = escapeHtml(lastCloudReply).replace(
        /\[([A-Z_]+_\d+)\]/g,
        (match) => {
          if (currentResult.tokenVault.has(match)) {
            const real = escapeHtml(currentResult.tokenVault.get(match));
            return `<span class="restored-chip" title="Restored locally from ${match}">${real}</span>`;
          }
          return match;
        }
      );
    }
  }

  function exportAuditReceipt() {
    const categoryCounts = {};
    for (const e of currentResult.entries) {
      categoryCounts[e.type] = (categoryCounts[e.type] || 0) + 1;
    }

    const receipt = {
      product: "ZeroLeak Reversible AI Privacy Firewall",
      compliance_alignment: ["India DPDP Act 2023 (Data Minimization)", "GDPR Art. 25 (Privacy by Design)"],
      generated_at: new Date().toISOString(),
      audit_sha256: lastProxyMeta ? lastProxyMeta.auditHash : "LOCAL_PREVIEW_ONLY",
      ai_engine: lastProxyMeta ? lastProxyMeta.engine : "NOT_SENT",
      pii_bytes_leaked_to_cloud: 0,
      total_entities_masked: currentResult.entries.length,
      entities_by_category: categoryCounts,
      token_parity_score: lastProxyMeta ? `${lastProxyMeta.parityScore}%` : "N/A",
      note: "Zero raw personal data is contained in this audit receipt."
    };

    const blob = new Blob([JSON.stringify(receipt, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `zeroleak-dpdp-audit-${receipt.audit_sha256}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function handleFile(file) {
    if (!file) return;
    const reader = new FileReader();
    reader.onload = (e) => {
      els.rawInput.value = e.target.result;
      els.inputInfo.textContent = `Loaded file: ${file.name} (${file.size} bytes)`;
      runFirewall();
    };
    reader.readAsText(file);
  }

  // Event bindings
  els.rawInput.addEventListener("input", runFirewall);
  els.customTerms.addEventListener("input", runFirewall);
  els.sendBtn.addEventListener("click", sendViaProxy);

  document.querySelectorAll("[data-preset]").forEach((btn) => {
    btn.addEventListener("click", () => {
      els.rawInput.value = PRESETS[btn.dataset.preset];
      els.inputInfo.textContent = `Preset loaded: ${btn.textContent}`;
      lastCloudReply = "";
      els.parityBanner.className = "parity-banner";
      els.finalOutput.innerHTML = `<span class="empty-state">Preset loaded. Click "Send via Local Proxy" to test live rehydration...</span>`;
      runFirewall();
    });
  });

  document.querySelectorAll('#filterBar input[type="checkbox"]').forEach((cb) => {
    cb.addEventListener("change", (e) => {
      e.target.closest(".filter-pill").classList.toggle("active", e.target.checked);
      runFirewall();
    });
  });

  document.getElementById("viewRestoredBtn").addEventListener("click", (e) => {
    outputView = "restored";
    e.target.classList.add("active");
    document.getElementById("viewCloudBtn").classList.remove("active");
    renderFinalOutput();
  });

  document.getElementById("viewCloudBtn").addEventListener("click", (e) => {
    outputView = "cloud";
    e.target.classList.add("active");
    document.getElementById("viewRestoredBtn").classList.remove("active");
    renderFinalOutput();
  });

  document.getElementById("copyBtn").addEventListener("click", (e) => {
    if (!lastCloudReply) return;
    const plain = window.ZeroLeakDetector.restoreText(lastCloudReply, currentResult.tokenVault);
    navigator.clipboard.writeText(plain);
    e.target.textContent = "Copied!";
    setTimeout(() => (e.target.textContent = "Copy Restored Text"), 1400);
  });

  document.getElementById("blurVaultBtn").addEventListener("click", (e) => {
    vaultBlurred = !vaultBlurred;
    e.target.textContent = vaultBlurred ? "Reveal Real Values" : "Hide Real Values";
    renderVaultTable();
  });

  document.getElementById("clearInputBtn").addEventListener("click", () => {
    els.rawInput.value = "";
    runFirewall();
  });

  document.getElementById("wipeBtn").addEventListener("click", () => {
    els.rawInput.value = "";
    lastCloudReply = "";
    lastProxyMeta = null;
    els.parityBanner.className = "parity-banner";
    els.finalOutput.innerHTML = `<span class="empty-state">RAM vault wiped cleanly. Zero traces retained.</span>`;
    els.packetLog.textContent = "// Vault wiped.";
    els.statHash.textContent = "WIPED";
    els.statParity.textContent = "READY";
    runFirewall();
  });

  document.getElementById("exportAuditBtn").addEventListener("click", exportAuditReceipt);

  // Drag & Drop handlers
  els.dropZone.addEventListener("click", () => els.fileInput.click());
  els.fileInput.addEventListener("change", (e) => handleFile(e.target.files[0]));
  els.dropZone.addEventListener("dragover", (e) => {
    e.preventDefault();
    els.dropZone.classList.add("dragover");
  });
  els.dropZone.addEventListener("dragleave", () => els.dropZone.classList.remove("dragover"));
  els.dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    els.dropZone.classList.remove("dragover");
    handleFile(e.dataTransfer.files[0]);
  });

  // Load default HR preset on startup
  els.rawInput.value = PRESETS.hr;
  runFirewall();
})();