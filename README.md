# FinCore P2P Payment Gateway — Security Audit & Remediation (Flaw 3 & Flaw 6)

**Course:** TTTN3133 Secure Programming (Semester I 2026/2027)
**Case Study:** Case Study 2 — FinCore Enterprise P2P Payment Gateway & Banking API
**Module Owner:** Member 3 (Systems & Ops Engineer) — Aliya Najwa

## Covered Vulnerabilities
- **Flaw 3:** Insecure Password Storage (Unsalted MD5) & Weak PRNG (`Math.random()`)
- **Flaw 6:** Balance Race Condition / TOCTOU Double-Spend (`POST /api/v2/transfer`)

## Project Structure
- `src/vulnerable-server.js` — Vulnerable API implementation (Port 3000)
- `src/secure-server.js` — Hardened API implementation (Port 3001)
- `demo/attack-flaw3.js` — Automated PoC for MD5 cracking & PRNG weakness
- `demo/attack-flaw6.js` — Automated 5-thread concurrent double-spend PoC
- `package.json` — Project scripts and dependencies

## Setup & Reproduction Steps
1. **Install dependencies:** `npm install`
2. **Start Vulnerable Server (Terminal 1 - Port 3000):** `npm run start:vuln`
3. **Start Secure Server (Terminal 2 - Port 3001):** `npm run start:secure`
4. **Run Exploit & Verification Demos (Terminal 3):**
   - `npm run demo:flaw3`
   - `npm run demo:flaw3:secure`
   - `npm run demo:flaw6`
   - `npm run demo:flaw6:secure`
