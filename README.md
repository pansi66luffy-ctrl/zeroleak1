# ZeroLeak — Client-Side Reversible AI Privacy Firewall

Use cloud AI tools at full accuracy without leaking a single byte of real personal or corporate data.

## The Problem
Enterprises face  a broken tradeoff:
- **Banning AI fails:** Employees routinely bypass workplace AI blocks to get work done.
- **Permanent redaction breaks utility:** Blacking out data produces generic, unusable AI responses.
- **Compliance pressure is immediate:** India's DPDP Act 2023 enters full enforcement on **May 13, 2027**, carrying penalties up to **₹250 crore** for failing to maintain reasonable security safeguards.

## Core Innovation: Reversible Zero-Knowledge Tokenization
Instead of blocking prompts or permanently redacting them, ZeroLeak intercepts sensitive data **locally before it leaves the device**, swaps each secret for a deterministic token (`[AADHAAR_1]`, `[PAN_1]`, `[PERSON_1]`), sends only the scrubbed prompt to the cloud AI, verifies token parity on return, and automatically **rehydrates the real values locally** from ephemeral RAM.

```text
[Raw Input / File]
       │
       ▼
[4-Layer Local Engine]  ──► Regex + Verhoeff + Luhn + Shannon Entropy + Custom Policy
       │                    (Real values stay strictly in local RAM Map)
       ▼
[Node.js Local Proxy]   ──► Defense-in-Depth Residual Leak Block + SHA-256 Audit Hash
       │                    (0 raw PII bytes transmitted)
       ▼
[Cloud AI / Offline Sim]──► Solves task using dummy tokens only
       │
       ▼
[Token Parity Guard]    ──► Verifies AI preserved all tokens ──► Rehydrates real data locally