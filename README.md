# Strike1

Strike1 is a command-line gateway and automation framework designed for penetration testers, security researchers, and red teams who need to assess web applications protected by Cloudflare Turnstile and anti-bot Web Application Firewalls (WAFs).

When testing protected administrative portals, APIs, or login endpoints, automated security scanners and proxy environments often fail at the challenge phase. Strike1 automates the challenge resolution lifecycle and provides clean session handoffs into manual browsers, intercepting proxies like Burp Suite, or downstream scanning tools like Nuclei, sqlmap, and ffuf.

## The Problem

Standard security assessment tools face specific obstacles when interacting with modern edge protections:

* Intercepting proxies like Burp Suite or OWASP ZAP frequently get trapped in infinite Turnstile verification loops due to TLS timing changes and custom certificate authorities.
* Command-line vulnerability scanners (such as Nuclei, sqlmap, or ffuf) lack native JavaScript execution environments and cannot solve client-side proof-of-work challenges.
* Full browser automation frameworks (Selenium, Puppeteer, basic Playwright) introduce high memory overhead (~150MB per process) and expose default automation flags (such as navigator.webdriver and Chrome DevTools Protocol artifacts) that trigger automated bot detection.

## Execution Flow

Strike1 operates via a three-tier progressive resolution cascade:

1. Tier 1: TLS Fingerprint Impersonation and Cache Replay
   * The tool first checks the local cache (~/.strike1_cache.json) for an unexpired clearance token for the target host.
   * If present, it initiates an HTTP request via curl_cffi, replicating Google Chrome's Layer 4/5 TLS handshake parameters (JA3/JA4 signatures, cipher suites, elliptic curves, and HTTP/2 frame order).
   * If the host accepts the cached clearance, the response is returned in under 800 milliseconds without launching a browser.

2. Tier 2: Headless Challenge Solver
   * If the endpoint returns an active challenge (such as Cloudflare Managed Challenge or Turnstile), Strike1 dispatches the target URL to a local FlareSolverr container.
   * The solver handles the challenge mechanics headlessly, extracts the resulting cf_clearance cookie and User-Agent string, and persists them into the local cache.
   * The active session is verified through a clean TLS replay before proceeding.

3. Tier 3: Armored Browser Fallback and Interactive Handoff
   * If the headless solver is unavailable or the challenge requires interactive manual completion, Strike1 launches a hardened Playwright browser instance.
   * Evasion scripts are injected prior to document execution to scrub automation markers, normalize window dimensions, and mock runtime Chrome structures.
   * Once cleared, the browser session remains open for manual testing or routes all subsequent navigation through an upstream proxy.

## Prerequisites

* Python 3.9 or higher
* Docker (required if using the Tier 2 FlareSolverr solver)
* Google Chrome or Playwright Chromium binaries

## Installation

1. Clone the repository:
   git clone https://github.com/your-username/strike1.git
   cd strike1

2. Install the package in editable mode:
   pip install -e .

3. Install the Playwright browser dependencies:
   python -m playwright install chromium

4. (Optional but recommended) Start the FlareSolverr service:
   docker run -d --name flaresolverr --restart unless-stopped -p 8191:8191 -e LOG_LEVEL=info flaresolverr/flaresolverr:latest

5. Verify installation with the diagnostic suite:
   python test_suite.py

## Usage and Workflows

### 1. Interactive Session Handoff

Bypasses the perimeter challenge and launches a desktop browser pre-loaded with the clearance session:

```bash
strike1 -t https://target.com/wp-login.php
```

* The browser opens directly to the authenticated or cleared landing page.
* The window remains active for manual credential entry, 2FA completion, or parameter analysis until closed.

### 2. Burp Suite and OWASP ZAP Integration

Pipes all browser traffic directly into a local intercepting proxy with upstream TLS verification warnings disabled:

```bash
strike1 -t https://target.com/wp-login.php --burp
```

* The clearance cookie is attached to the browser context.
* All subsequent HTTP requests and responses immediately populate Burp Suite's HTTP History tab (127.0.0.1:8080) for parameter fuzzing and active scanning.

### 3. Netscape Cookie Export for Security Scanners

Exports the clearance session to standard Netscape cookies.txt format for command-line scanners:

```bash
strike1 -t https://target.com --verify-only --export-cookies target_cookies.txt
```

Once exported, the cookie file can be used directly with standard security tools:

* Nuclei:
  ```bash
  nuclei -u https://target.com/admin -cookie-jar target_cookies.txt
  ```

* sqlmap:
  ```bash
  sqlmap -u "https://target.com/portal?id=1" --load-cookies target_cookies.txt --batch
  ```

* ffuf:
  ```bash
  ffuf -u https://target.com/FUZZ -b target_cookies.txt -w endpoints.txt
  ```

### 4. Reproducible cURL Command Generation

Generates a standalone, copy-pasteable cURL command matching the exact headers, User-Agent, and cookies required to access the cleared resource:

```bash
strike1 -t https://target.com --verify-only --export-curl
```

### 5. Headless Verification and Evidence Collection

Executes verification without a graphical interface, ideal for scripted reconnaissance and CI/CD environments:

```bash
strike1 -t https://target.com --verify-only --screenshot proof.png --dump-html output.html
```

## Command-Line Reference

* -t, --target (string, required): The target URL to assess.
* -b, --burp (flag): Route browser traffic through 127.0.0.1:8080 with SSL warnings disabled.
* -p, --proxy (string): Custom upstream proxy URL (e.g. http://user:pass@host:port).
* -k, --key (string): Optional 2captcha API key for fallback solving.
* --verify-only (flag): Perform challenge check and exit without displaying a browser window.
* --headless (flag): Run browser-based verification in headless mode.
* --export-curl (flag): Print reproducible cURL command with active bypass tokens.
* --export-cookies (path): Save session cookies in Netscape format.
* --export-json (path): Save session metadata and headers to a JSON file.
* --screenshot (path): Save a full-page PNG screenshot upon challenge clearance.
* --dump-html (path): Save the raw rendered DOM content to disk.
* --keep-open (integer): Automatically close display browser after N seconds (default: 0, keeps open until manual exit).
* --fs-base (string): Custom base URL for FlareSolverr (default: http://127.0.0.1:8191).
* --no-fs (flag): Disable the FlareSolverr resolution tier and fall back directly to Playwright.

## Programmatic Usage (Python SDK)

Strike1 can be imported directly into custom Python tools and reconnaissance workflows:

```python
import asyncio
from strike1 import Strike1Engine, ClearanceCache

async def main():
    cache = ClearanceCache()
    engine = Strike1Engine(cache=cache)

    result = await engine.fetch("https://target.com")

    if result.status == "success":
        print(f"Cleared in {result.duration:.2f}s via {result.method}")
        print(f"Captured clearance token: {result.cookies.get('cf_clearance')}")
        print(f"Content length: {len(result.content)} bytes")
    else:
        print(f"Bypass failed: {result.error}")

if __name__ == "__main__":
    asyncio.run(main())
```

## Technical Limitations

* IP Reputation Bounds: Strike1 handles Layer 4/5 TLS fingerprinting and client-side behavioral emulation. However, if the source IP address is blacklisted or flagged with high threat scores by Cloudflare (such as known cloud datacenter ranges), requests may be rejected at the network layer regardless of client stealth. In such cases, route Strike1 through residential proxy networks via the --proxy flag.
* External Dependency: Automated headless Turnstile solving requires a running FlareSolverr Docker container. If Docker cannot be run in your environment, use the --no-fs flag to rely strictly on the Playwright stealth tier or provide a 2captcha API key.
* Upstream Algorithm Updates: Anti-bot providers frequently alter challenge JavaScript obfuscation, parameter names, and telemetry verification routines. Evasion patterns require ongoing testing and updates.

## Project Structure

* src/strike1/core.py: Primary engine coordination, browser pooling, and distributed batching.
* src/strike1/cache.py: Thread-safe clearance token storage, cURL generator, and Netscape format exporter.
* src/strike1/evasion.py: Armored client-side stealth scripts, CDP artifact cleanup, and WAF signature detection.
* src/strike1/cli.py: Command-line entrypoint, parameter parser, and interactive display management.
* src/strike1/solvers/: Integration interfaces for FlareSolverr and DOM-level Turnstile interaction.
* examples/linkedin_osint/: Demonstration application showcasing search-engine X-ray reconnaissance via Strike1.
* tests/test_strike1.py: Automated test suite validating TLS handshakes, cache persistence, and challenge detection.

## Legal and Ethical Guidelines

Strike1 is designed solely for authorized security evaluations, penetration testing assignments, and educational research on defensive perimeter architectures.

Do not execute this software against web applications or networks without prior formal authorization from the resource owner. Users are entirely responsible for compliance with applicable local and international computer crime regulations.

## License

This project is licensed under the MIT License. See the LICENSE file for details.
