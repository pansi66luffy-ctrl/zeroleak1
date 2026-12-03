# AGENTS.md — ZeroLeak Hackathon Rules

## Project Goal
ZeroLeak is a client-side reversible AI privacy firewall built for a 6-hour hackathon.
It intercepts sensitive Indian and global PII locally, swaps them for deterministic tokens (e.g., [AADHAAR_1], [PAN_1]), sends only the scrubbed prompt to an AI proxy, and restores real values locally.

## Strict Tech Stack (DO NOT CHANGE)
- Backend: Node.js + Express (`server.js`) using CommonJS (`require`).
- Frontend: Plain HTML, CSS, and vanilla JavaScript inside `/public` (NO Next.js, NO TypeScript, NO Tailwind build steps).
- Extension: Chrome Manifest V3 inside `/extension` (`manifest.json` and `content.js`).
- Zero external frontend CDNs so the demo works 100% offline.

## Security & Demo Rules
- Never store raw PII in databases, localStorage, or files—keep the token vault in RAM only.
- Preserve offline fallback mode whenever `GEMINI_API_KEY` is blank in `.env`.
- Keep edits small, modular, and easy to explain during a 3-minute hackathon pitch.

## Commands
- Install: `npm install`
- Run server: `node server.js` (serves on `http://localhost:3000`)