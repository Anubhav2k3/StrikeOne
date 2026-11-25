# Bypass Agent & Strike1 — Deployment, Setup & Execution Guide
> **Audience**: AI Agents, Red Team Operators, Security Engineers, and Developers.  
> **Purpose**: Fully automated, deterministic setup instructions to deploy, test, and run the bypass engine on any Windows, Linux, or macOS environment.

---

## 1. Quick Architecture Map

```
┌─────────────────────────────────────────────────────────────┐
│                      strike1.py (CLI)                       │
│             Target URL $\rightarrow$ Solve $\rightarrow$ Display Browser            │
└──────────────────────────────┬──────────────────────────────┘
                               │
                ┌──────────────▼─────────────┐
                │     DistributedScraper     │
                │         bypass.py          │
                └──────────────┬─────────────┘
                               │
         ┌─────────────────────┼─────────────────────┐
         ▼                     ▼                     ▼
┌──────────────────┐  ┌──────────────────┐  ┌──────────────────┐
│ Tier 1: Fast     │  │ Tier 2: Solver   │  │ Tier 3: Stealth  │
│ curl_cffi        │  │ FlareSolverr     │  │ Playwright       │
│ TLS Fingerprint  │  │ Headless Docker  │  │ CDP Patching     │
│ & Token Cache    │  │ Port 8191        │  │ + 2captcha       │
└──────────────────┘  └──────────────────┘  └──────────────────┘
```

---

## 2. System Prerequisites

1. **Python**: Version 3.9 or higher (tested up to Python 3.14).
2. **Docker** (optional but recommended for Tier 2 FlareSolverr solver).
3. **Google Chrome** or **Playwright Chromium**.

---

## 3. One-Command Automated Setup

### On Windows (PowerShell):
```powershell
# 1. Clone/Navigate to workspace
cd "C:\Users\Anubhav Pandey\Desktop\bypass-agent"

# 2. Install Python Dependencies
pip install -r requirements.txt

# 3. Install Playwright browser binaries
python -m playwright install chromium

# 4. (Optional) Run FlareSolverr via Docker
docker run -d --name flaresolverr --restart unless-stopped -p 8191:8191 -e LOG_LEVEL=info flaresolverr/flaresolverr:latest

# 5. Execute Test & Diagnostic Suite
python test_suite.py
```

### On Linux / macOS (Bash):
```bash
# 1. Install dependencies
pip install -r requirements.txt

# 2. Install Playwright browser
python -m playwright install chromium

# 3. Run FlareSolverr Docker container
docker run -d --name flaresolverr --restart unless-stopped -p 8191:8191 -e LOG_LEVEL=info flaresolverr/flaresolverr:latest

# 4. Verify system
python test_suite.py
```

---

## 4. Running Strike1 (The Primary Bypass Utility)

### A. Interactive Mode (Default)
Bypasses the anti-bot protection and pops open a visible, desktop-sized browser window with the solved session cookies and stealth scripts loaded:
```bash
python strike1.py -target https://target.com/protected-page
```

### B. Headless / Verification Mode (CI/CD or Headless Server)
Tests whether the bypass succeeds without popping a browser GUI:
```bash
python strike1.py -target https://target.com/protected-page --verify-only
```

### C. Automated Evidence Capture (Screenshot & HTML Dump)
Saves the rendered page after clearance to inspect the unblocked DOM:
```bash
python strike1.py -target https://target.com/protected-page --verify-only --screenshot cleared.png --dump-html cleared.html
```

### D. Proxied Execution with Custom FlareSolverr Port
```bash
python strike1.py -target https://target.com --proxy http://user:pass@proxyhost:8080 --fs-base http://127.0.0.1:8191
```

### E. Auto-Close Timer
Opens the browser window for inspection and automatically exits after 15 seconds:
```bash
python strike1.py -target https://target.com --keep-open 15
```

---

## 5. Running the LinkedIn OSINT Intelligence Suite

The repository includes an unauthenticated intelligence gathering server and Web UI:

```bash
# 1. Start the backend bridge
python linkedin_osint_server.py

# 2. The server opens http://127.0.0.1:5050 in your default browser.
# 3. Enter target Name and Keywords in the dashboard to perform search-engine X-ray reconnaissance.
```

---

## 6. Verification & Health Check Checklist for AI Agents

When an AI agent initializes this workspace, execute these checks in sequence:

| Step | Action | Expected Output |
| :--- | :--- | :--- |
| **Check 1** | `python -c "import curl_cffi, playwright, requests; print('OK')"` | Prints `OK` |
| **Check 2** | `curl -s http://127.0.0.1:8191/` | Returns JSON containing `FlareSolverr is ready!` |
| **Check 3** | `python test_suite.py` | Returns `100% PASSED` with exit code `0` |
| **Check 4** | `python strike1.py -target https://httpbin.org/get --verify-only` | Returns `[✓] TARGET BYPASSED SUCCESSFULLY` |

---

## 7. Troubleshooting

- **Error: FlareSolverr is unreachable**:
  Ensure Docker is running and execute:
  `docker start flaresolverr` or re-create it with `docker run -d -p 8191:8191 flaresolverr/flaresolverr:latest`.
- **Error: Playwright executable not found**:
  Run `python -m playwright install chromium`.
- **Cloudflare HTTP 403 (Direct IP block)**:
  Cloudflare has blocked your host IP address. Supply a residential proxy via `--proxy http://user:pass@host:port`.
- **Turnstile challenge fails to self-clear**:
  Provide a 2captcha API key using `-key <YOUR_2CAPTCHA_KEY>`.

