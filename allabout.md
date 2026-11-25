# TECHNICAL SPECIFICATION: STRIKE1 & BYPASS-AGENT
## Automated Anti-Bot & Cloudflare WAF Evasion Gateway Architecture

---

### Document Metadata
* **Document Identifier:** TECH-SPEC-STRIKE1-2026-REV1
* **Classification:** Technical Architecture & Offensive Security Specification
* **Target Audience:** Principal Systems Architects, Staff Security Engineers, Red Team Leads, Application Security Engineers
* **Status:** Final / Production-Grade
* **Applicable Software Version:** 1.0.0
* **Repository:** `bypass-agent` (`strike1`)

---

## 1. Executive Summary

### 1.1 Technical Premise
Strike1 is a specialized, multi-tiered Web Application Firewall (WAF) evasion gateway and offensive reconnaissance framework engineered to circumvent modern perimeter defenses—specifically Cloudflare Managed Challenges, Cloudflare Turnstile, Arkose Labs, and PerimeterX/HUMAN Security. It addresses the operational failure mode where security assessment tooling (such as intercepting proxies, dynamic application security testing scanners, and automated credential/fuzzing harnesses) is blocked at the transport or application layer by edge anti-bot telemetry.

Strike1 unifies low-level transport layer impersonation (Layer 4/5 TLS client hello negotiation, JA3/JA4 fingerprinting, and HTTP/2 framing) with high-level client-side execution emulation (Layer 7 headless browser automation, Chrome DevTools Protocol artifact scrubbing, DOM-level proof-of-work resolution, and interactive session handoff).

### 1.2 The Defensive Problem Domain
Enterprise perimeter defenses no longer rely exclusively on static IP reputation or volumetric rate-limiting. Modern edge defense architectures enforce a defense-in-depth inspection pipeline operating across three distinct layers:

1. **Transport Layer Fingerprinting (JA3, JA4, HTTP/2):**
   Edge proxies inspect the initial `ClientHello` packet prior to decrypting HTTP application data. Standard runtime network libraries (such as Python `urllib3`, `requests`, `aiohttp`, or Go `net/http`) rely on standard cryptographic engines (OpenSSL, Go crypto/tls) which present static, highly identifiable cipher suites, elliptic curve extensions (`supported_groups`), signature algorithms, and ALPN configurations. Furthermore, HTTP/2 multiplexing implementations expose anomalous `SETTINGS` frame orders, initial window size allocations, and header priority structures that instantly flag non-browser runtimes.

2. **Client-Side Proof-of-Work (PoW) & Cryptographic Telemetry:**
   When suspicious traffic is intercepted, modern WAFs (such as Cloudflare via `/cdn-cgi/challenge-platform/`) do not serve application content; instead, they serve an encrypted challenge payload executing obfuscated JavaScript within an isolated V8 context. This payload computes cryptographic puzzles, executes timing benchmarks, gathers device hardware profiles, and monitors mouse trajectories or touch interactions. Upon successful evaluation, the edge node issues a cryptographically signed session cookie (`cf_clearance`). Standard CLI scanners (e.g., Nuclei, sqlmap, ffuf) completely lack a JavaScript execution runtime and are permanently halted.

3. **Automation & Browser Telemetry Detection:**
   Naive headless automation harnesses (vanilla Selenium, Puppeteer, or standard Playwright) are actively detected by anti-bot scripts inspecting the DOM environment. Primary detection vectors include:
   * The presence of `navigator.webdriver = true` and its underlying prototype property descriptors.
   * Chrome DevTools Protocol (CDP) runtime artifacts (e.g., `window.cdc_adoQpoasnfa76pfcZLmcfl_Array` or `__webdriver_evaluate`).
   * Desynchronization between `window.outerWidth`/`outerHeight` and viewport dimensions (frequently defaulting to `0` in headless environments).
   * Prototype inconsistencies in `navigator.plugins`, `navigator.languages`, and `navigator.permissions.query`.
   * WebGL vendor/renderer strings reflecting headless software emulation (e.g., SwiftShader, llvmpipe).

### 1.3 Foundational Architectural Decisions

```
+---------------------------------------------------------------------------------------+
|                               Strike1 Architectural Tenets                            |
+---------------------------------------------------------------------------------------+
|  1. Sub-Second Fast Path: Cached TLS replay completes in <800ms without browser boot. |
|  2. Tiered Escalation: Only invoke heavy headless runtimes upon active challenge.     |
|  3. Clean Session Handoff: Decouple clearance solving from downstream testing tools.  |
|  4. Protocol Fidelity: Enforce absolute JA3/JA4 and HTTP/2 parity with Google Chrome. |
+---------------------------------------------------------------------------------------+
```

To resolve these challenges without incurring massive operational overhead, Strike1 is built upon four foundational architectural decisions:

* **Three-Tier Progressive Resolution Cascade:**
  Rather than incurring the heavy latency and resource footprint of browser automation for every request, Strike1 executes a tiered escalation pipeline:
  * *Tier 1 (Sub-Second TLS Replay):* Leverages `curl_cffi` to impersonate authentic Google Chrome TLS/HTTP2 fingerprints. If an unexpired `cf_clearance` cookie exists in the local session cache, the request executes directly at the socket level in $< 800\text{ms}$ with zero browser overhead.
  * *Tier 2 (Headless Solver Offload):* Upon encountering an active challenge (HTTP 403 or challenge signature), the target URL is dispatched asynchronously to an isolated FlareSolverr container (Chromium running on port 8191). This resolves the proof-of-work headlessly, updates the session cache, and immediately verifies clearance via a TLS replay.
  * *Tier 3 (Armored Browser & Interactive Handoff):* If the headless solver fails or requires manual human interaction (e.g., CAPTCHA bounding-box clicking or 2FA), Strike1 boots an armored Playwright Chromium/Chrome instance injected with `ARMORED_STEALTH_JS`. This environment scrubs CDP artifacts, intercepts Turnstile iframe communications, supports 2captcha solving fallbacks, and presents a live desktop GUI to the operator.

* **Decoupled Clearance & Downstream Interoperability:**
  Strike1 does not attempt to reimplement security scanner functionality (fuzzing, SQL injection, vulnerability probing). Instead, it acts as an authentication and clearance gateway. Once clearance is established, Strike1 exports the state to industry-standard interfaces:
  * Direct upstream proxy tunneling (`--burp`) piping authenticated sessions into Burp Suite or OWASP ZAP (127.0.0.1:8080) with custom CA verification bypassed.
  * Netscape `cookies.txt` (RFC 6265) exports consumable directly by `nuclei`, `sqlmap`, and `ffuf`.
  * Reproducible `cURL` command generation preserving exact TLS headers, User-Agent strings, and cookies.

* **Non-Invasive OSINT Intelligence Extraction:**
  To support target reconnaissance without triggering perimeter defenses or authentication traps on the target platform (e.g., LinkedIn auth-walls), the architecture integrates an unauthenticated search engine X-ray reconnaissance pipeline (`examples/linkedin_osint/`). By leveraging search engine scrapers (DuckDuckGo HTML and Bing) routed through the bypass engine, public employee and infrastructure intelligence is harvested and normalized into structured JSON-LD schemas without touching the target's authenticated endpoints.

---

## 2. High-Level Architecture & Data Flow

### 2.1 Component Topology & Layering
Strike1 decomposes into three operational strata: the Client/Interface Layer, the Core Engine & Resolution Cascade Layer, and the External Integration & Persistence Layer.

```
+=======================================================================================+
|                                    INTERFACE LAYER                                    |
|   +--------------------------+  +--------------------------+  +-------------------+   |
|   |   Strike1 CLI Engine     |  |   LinkedIn OSINT Bridge  |  |  Python SDK API   |   |
|   |   (strike1.py / cli.py)  |  |   (server.py / HTML SPA) |  |   (core.py)       |   |
|   +--------------------------+  +--------------------------+  +-------------------+   |
+===========================================|===========================================+
                                            |
+===========================================V===========================================+
|                         CORE RESOLUTION & EVASION CASCADE                             |
|                                                                                       |
|   +-------------------------------------------------------------------------------+   |
|   |                         DistributedScraper (batch.py)                         |   |
|   |               Semaphore Concurrency | Exponential Backoff Jitter              |   |
|   +---------------------------------------|---------------------------------------+   |
|                                           |                                           |
|   +---------------------------------------V---------------------------------------+   |
|   |                          Strike1Engine (core.py)                              |   |
|   |                                                                               |   |
|   |   [ Tier 1: Fast-Path ] ----------------------------------------------+       |   |
|   |   curl_cffi Session (JA3/JA4 Impersonation: Chrome 131/146)           |       |   |
|   |   Cache Lookup -> Socket GET -> Signature Check (_looks_challenged)  |       |   |
|   |                                                                       |       |   |
|   |   [ Tier 2: Headless Solver ] <--- (Triggered on Challenge) ----------+       |   |
|   |   FlareSolverrClient -> HTTP POST 127.0.0.1:8191 -> Extract Cookie    |       |   |
|   |   Replay Verification via TLS Session Reset                           |       |   |
|   |                                                                       |       |   |
|   |   [ Tier 3: Armored Browser ] <--- (Triggered on Solver Failure) -----+       |   |
|   |   BrowserPool -> Playwright Chromium / System Google Chrome Channel   |       |   |
|   |   ARMORED_STEALTH_JS Injection -> CDP Clean -> TurnstileSolver        |       |   |
|   |   Interactive Click / 2captcha API Fallback -> Token Injection        |       |   |
|   +-------------------------------------------------------------------------------+   |
+===========================================|===========================================+
                                            |
+===========================================V===========================================+
|                        PERSISTENCE & DOWNSTREAM INTERFACES                            |
|   +-------------------+  +--------------------+  +----------------+  +------------+   |
|   |  ClearanceCache   |  | Netscape Exporter  |  | Burp / ZAP Up- |  | OSINT JSON |   |
|   |  (~/.strike1_     |  | (cookies.txt for   |  | stream Proxy   |  | Structured |   |
|   |   cache.json)     |  | Nuclei/sqlmap/ffuf)|  | (127.0.0.1:8080|  | Schema     |   |
|   +-------------------+  +--------------------+  +----------------+  +------------+   |
+=======================================================================================+
```

### 2.2 Comprehensive Data Flow Diagram
The following Mermaid sequence diagram traces the complete lifecycle of an execution: from the operator entering a target URI to the final clearance verification, cache persistence, and tool handoff.

```mermaid
sequenceDiagram
    autonumber
    actor Operator as Security Operator / CLI
    participant CLI as strike1.cli
    participant Engine as Strike1Engine (core.py)
    participant Cache as ClearanceCache (cache.py)
    participant Curl as curl_cffi Socket (Tier 1)
    participant FS as FlareSolverr Docker (Tier 2)
    participant PW as Playwright Stealth (Tier 3)
    participant Target as Target Perimeter (Cloudflare)
    participant Burp as Downstream Tool / Burp Suite

    Operator->>CLI: Execute strike1 -t https://target.com --burp
    CLI->>Cache: Load cached tokens (~/.strike1_cache.json)
    Cache-->>CLI: Return cf_clearance & bound User-Agent

    CLI->>Engine: fetch(https://target.com)
    
    rect rgb(20, 30, 45)
        note right of Engine: Tier 1: Sub-Second TLS Fast-Path
        Engine->>Curl: GET https://target.com (impersonate="chrome131", cached cookies)
        Curl->>Target: TLS ClientHello (JA3/JA4) + HTTP/2 GET
        Target-->>Curl: HTTP Response (Status Code & Body)
        Curl-->>Engine: Raw Response
        Engine->>Engine: Evaluate _looks_challenged(body)
    end

    alt Tier 1 Succeeded (HTTP 200 & No Challenge Markers)
        Engine-->>CLI: Return BypassResult(status="success", method="curl")
    else Tier 1 Challenged (HTTP 403 or Challenge Markers Detected)
        rect rgb(35, 25, 45)
            note right of Engine: Tier 2: Headless Solver Offload
            Engine->>FS: POST /v1 {cmd: "request.get", url: target}
            FS->>Target: Solve JS Challenge & Turnstile PoW
            Target-->>FS: Return 200 OK + Set-Cookie: cf_clearance
            FS-->>Engine: Solution JSON (cookies, userAgent)
            Engine->>Cache: set_clearance(domain, token, userAgent)
            Engine->>Curl: Reset Session & Replay GET with new token
            Curl->>Target: Verified TLS GET
            Target-->>Curl: HTTP 200 OK
            Curl-->>Engine: Verified Response
        end
        
        alt Tier 2 Succeeded
            Engine-->>CLI: Return BypassResult(status="success", method="flaresolverr")
        else Tier 2 Failed / Offline
            rect rgb(45, 25, 25)
                note right of Engine: Tier 3: Armored Browser Fallback
                Engine->>PW: get_browser() -> new_context(stealth=True)
                PW->>PW: Inject ARMORED_STEALTH_JS (Scrub CDP, mock navigator)
                PW->>PW: Attach Route Handlers (**/*turnstile*, **/*cf-chl*)
                PW->>Target: Navigate to target URL
                Target-->>PW: Render Challenge DOM / Turnstile Iframe
                PW->>PW: TurnstileSolver.try_interactive_click()
                opt 2captcha fallback configured
                    PW->>Target: Submit Turnstile Token to Form
                end
                PW->>PW: Poll context.cookies() for cf_clearance (deadline: 35s)
                PW-->>Engine: Return BypassResult(status="success", method="browser")
                Engine->>Cache: Persist captured cf_clearance
            end
        end
    end

    rect rgb(25, 45, 30)
        note right of CLI: Session Handoff & Tool Export
        CLI->>Cache: export_curl_command() / export_netscape_cookies()
        opt --burp flag supplied
            CLI->>PW: Launch Interactive Headed Browser Context
            PW->>Burp: Tunnel all subsequent requests via 127.0.0.1:8080
            Burp->>Target: Penetration Testing Fuzzing / Scanning
        end
        CLI-->>Operator: Display Cleared Browser / Print Output
    end
```

### 2.3 Subsystem Lifecycle State Machine
The core engine manages an explicit finite state machine transitions per host execution:

```
[ UNINITIALIZED ]
       |
       v
[ CACHE_LOOKUP ] ---> (Found Token) ---> [ TIER1_TLS_EXECUTION ]
       |                                          |
   (No Token)                               (Pass: 200 OK)
       |                                          |
       +------------------------------------+     v
       |                                    |---> [ RESOLUTION_VERIFIED ]
       v                                    |
[ TIER1_TLS_EXECUTION ]                     |
       |                                    |
  (Challenged)                              |
       v                                    |
[ TIER2_FLARESOLVERR_DISPATCH ]             |
       |                                    |
  (Solver OK) ---> [ REPLAY_VERIFICATION ] -+
       |                   |
    (Failed)           (Failed)
       |                   |
       +---------+---------+
                 |
                 v
[ TIER3_BROWSER_INITIALIZATION ]
       |
       v
[ DOM_STEALTH_INJECTION ]
       |
       v
[ TURNSTILE_INTERACTIVE_SOLVE ]
       |
   (Cleared) ---> [ CACHE_COMMIT ] ---> [ SESSION_HANDOFF / EXPORT ]
       |
    (Failed)
       |
       v
[ HARD_BLOCK_TERMINATION ]
```

---

## 3. Codebase & Module Breakdown

Every source file in the repository serves a distinct operational purpose within the architecture. Below is an exhaustive breakdown of all modules, classes, functions, and state bindings.

### 3.1 Project Configuration & Build System

#### `pyproject.toml`
* **Standard:** PEP 517, PEP 518, PEP 621 compliant package specification.
* **Build Backend:** `setuptools.build_meta`.
* **Package Identity:** Name `strike1`, Version `1.0.0`, MIT Licensed.
* **Dependency Declarations:**
  * `curl_cffi>=0.7.0`: Core library for low-level TLS ClientHello impersonation.
  * `playwright>=1.40.0`: Browser automation framework for headless and interactive execution.
  * `playwright-stealth>=1.0.6`: Baseline anti-detection evasions for Playwright.
  * `requests>=2.31.0`: Synchronous transport used by FlareSolverr and 2captcha client modules.
* **Console Scripts:** Maps entrypoint `strike1 = "strike1.cli:cli_entrypoint"`.
* **Package Discovery:** `tool.setuptools.packages.find` configured for `where = ["src"]`.

#### `requirements.txt`
* Pinned minimal runtime dependency file mirroring `pyproject.toml` for standard pip installation environments without build isolation.

#### `LICENSE`
* Standard MIT License (Copyright 2026 Strike1 Project Contributors) ensuring unencumbered offensive security usage and integration into enterprise assessment toolchains.

#### `.gitignore`
* Comprehensive exclusion manifest preventing pollution from Python bytecode (`__pycache__`, `*.pyc`), persistent runtime caches (`.strike1_cache.json`, `*.test_cache.json`), test session artifacts (`test_cookies.txt`, `test_report.json`), full-page evidence screenshots (`*.png`), and raw HTML dumps (`*.html`, except `examples/**/*.html`).

---

### 3.2 Root Executable Shims

#### `bypass.py`
* **Architectural Purpose:** Backward-compatibility facade.
* **Operation:** Dynamically prepends `src/` to `sys.path` and re-exports all core classes, constants, and utility functions from `strike1.core`, `strike1.cache`, `strike1.evasion`, and `strike1.solvers.flaresolverr`. Preserves existing external automated tooling and legacy scripts targeting `bypass.py`.

#### `strike1.py`
* **Architectural Purpose:** Repository-root CLI executable shim.
* **Operation:** Injects `src/` into the Python path and delegates directly to `strike1.cli.cli_entrypoint()`, allowing direct execution (`python strike1.py -t ...`) without requiring package installation via `pip install -e .`.

#### `linkedin_osint_server.py`
* **Architectural Purpose:** Repository-root execution shim for the OSINT reconnaissance suite.
* **Operation:** Resolves the absolute directory path to `examples/linkedin_osint`, injects it into `sys.path`, and executes `server.main()`.

#### `test_suite.py`
* **Architectural Purpose:** Unified, deterministic test harness runner.
* **Operation:** Executes `tests/test_strike1.py` via `subprocess.run([sys.executable, ...])` and mirrors the return code to the host OS shell for CI/CD status propagation.

---

### 3.3 Core Engine Modules (`src/strike1/`)

#### `src/strike1/__init__.py`
* **Architectural Purpose:** Root package namespace definition and explicit API boundary.
* **Exports (`__all__`):** `Strike1Engine`, `ActualCloudflareBypass` (alias), `DistributedScraper`, `BrowserPool`, `BypassResult`, `ClearanceCache`, `FlareSolverrClient`, `ARMORED_STEALTH_JS`, `CHALLENGE_MARKERS`, `DEFAULT_UA`, `_netloc`, `_looks_challenged`, `_challenge_type`.
* **Metadata:** Enforces semantic version string `1.0.0`.

#### `src/strike1/core.py`
The architectural nucleus of the framework containing data structures, browser pooling, the resolution cascade, and concurrency management.

* **`BypassResult` (Dataclass):**
  Encapsulates the immutable telemetry and payload of an execution attempt.
  * Fields:
    * `url: str`: Initial target URL.
    * `status: str`: Operational status (`success`, `challenged`, `blocked`, `error`).
    * `content: Optional[str]`: Rendered DOM or response body.
    * `method: str`: Resolution mechanism utilized (`curl`, `flaresolverr`, `browser`).
    * `duration: float`: Execution wall-clock time in seconds.
    * `challenged: bool`: Boolean flag indicating if challenge markers remain present.
    * `final_url: Optional[str]`: Post-redirect canonical target URL.
    * `error: Optional[str]`: Exception message or HTTP error string.
    * `cookies: Dict[str, str]`: Captured session cookies (specifically `cf_clearance`).
    * `signals: Optional[Dict[str, Any]]`: Client telemetry captured by `PROBE_JS`.
    * `challenge_type: Optional[str]`: Classification of challenge (`turnstile`, `block`, etc.).

* **`BrowserPool` (Class):**
  Coroutine-safe, pooled browser lifecycle manager.
  * *Concurrency Control:* Thread and coroutine isolation enforced via `asyncio.Lock()`.
  * *Channel Preference:* Attempts launching the installed Google Chrome binary (`channel="chrome"`) to utilize genuine hardware-accelerated WebGL vendor strings. Upon failure, gracefully falls back to bundled Chromium binaries.
  * *Hardened Launch Arguments:*
    * `--disable-blink-features=AutomationControlled`: Removes core Blink automation signatures.
    * `--no-first-run`, `--no-default-browser-check`: Suppresses first-launch telemetry dialogs.
    * `--disable-infobars`: Suppresses the "Chrome is being controlled by automated test software" bar.
    * `--disable-sync`: Disables background Google profile synchronization.
    * `--window-size=1920,1080`: Forces a standardized desktop viewport.
  * *Proxy & SSL Management:* Dynamically binds upstream proxy configurations and manages `ignore_https_errors` for Burp Suite self-signed certificate interception.

* **`Strike1Engine` (Class):**
  Executes the three-tier resolution cascade.
  * *State:* Maintains in-memory session mappings (`_ua_by_netloc`, `cf_clearance`) and coordinates persistent disk state via `ClearanceCache`.
  * *Session Initialization:* Creates a persistent `curl_cffi.requests.Session` with `impersonate="chrome131"`, mimicking Chrome's exact TLS and HTTP/2 behavior.
  * *`fetch_curl(url)` (Tier 1):*
    Extracts the host via `_netloc(url)`, injects cached `cf_clearance` and matching User-Agent, and executes `session.get` inside an asynchronous thread executor (`asyncio.to_thread`). Parses cookies via `_absorb_curl_cookies` and evaluates the response through `_looks_challenged()`. Returns immediate success if HTTP 200 without markers.
  * *`_fetch_flaresolverr(res, url, max_timeout)` (Tier 2):*
    Dispatches target URL to FlareSolverr via `FlareSolverrClient.get()`. Extracts solution cookies and User-Agent. Updates in-memory session and persistent cache. Executes an immediate *replay verification* via an ephemeral `curl_cffi` session. If replay succeeds, returns `BypassResult(method="curl")`; otherwise returns the solver's HTML payload.
  * *`fetch_browser(url, pool)` (Tier 3):*
    Acquires a browser context from `BrowserPool`. Configures locale (`en-US`), timezone (`America/New_York`), and screen geometry. Attaches `ARMORED_STEALTH_JS` via `page.add_init_script`. Attaches route handlers (`page.route`) intercepting network requests to `**/*turnstile*` and `**/*cf-chl*` to dynamically capture Turnstile sitekeys. Evaluates `PROBE_JS` telemetry. Executes `TurnstileSolver.try_interactive_click()` and handles 2captcha solving fallbacks. Polls `context.cookies()` for up to 35 seconds awaiting `cf_clearance` issuance.
  * *`fetch(url, pool, fs_max_timeout)`:*
    Primary external entrypoint orchestrating Tier 1 $\rightarrow$ Tier 2 $\rightarrow$ Tier 3 cascade sequentially based on challenge detection. Measures total duration with `time.perf_counter()`.

* **`DistributedScraper` (Class):**
  Orchestrates high-concurrency batch execution across multiple target endpoints.
  * *Worker Pooling:* Maintains a dynamic pool of `Strike1Engine` workers rotated round-robin across an array of proxy endpoints (`proxy_list`).
  * *Rate-Limiting & Jitter:* Implements `asyncio.Semaphore(concurrency)` combined with randomized backoff jitter (`min_delay * random.uniform(0.5, 1.5)`).
  * *Fault Tolerance:* Implements exponential backoff retries (`2 ** attempt`) for transient network errors.

#### `src/strike1/cache.py`
Persistent token management and penetration testing export integrations.

* **`ClearanceCache` (Class):**
  * *Storage Target:* Resolves path from parameter, `STRIKE1_CACHE` environment variable, or defaults to `~/.strike1_cache.json`.
  * *Atomic Schema:*
    ```json
    {
      "target.com": {
        "cf_clearance": "v1.0.abc...",
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)...",
        "timestamp": 1773330000,
        "cookies": {
          "cf_clearance": "v1.0.abc...",
          "session_id": "xyz..."
        }
      }
    }
    ```
  * *Methods:* `set_clearance()`, `get_token()`, `get_ua()`, `get_cookies()`.
  * *`export_curl_command(url)`:* Generates a fully formed, escaped POSIX shell `curl` command including all custom Chrome headers, User-Agent, cookie strings, and `-k` (insecure) flags.
  * *`export_netscape_cookies(filepath)`:* Formats all cached domain cookies into standard tab-separated Netscape `cookies.txt` syntax conforming to RFC 6265, immediately consumable by tools like Nuclei, sqlmap, and ffuf.

#### `src/strike1/evasion.py`
Client-side anti-detection shims, CDP artifact scrubbing, and pattern matching heuristics.

* **`DEFAULT_UA`:** Fixed reference User-Agent string (`Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36`).
* **`CHALLENGE_MARKERS`:** 12-element tuple of critical WAF and anti-bot challenge signatures:
  `"cf-browser-verification"`, `"cf-chl-"`, `"__cf_chl"`, `"cf-turnstile"`, `"challenge-form"`, `"challenge-running"`, `"challenges.cloudflare.com"`, `"just a moment"`, `"arkoselabs"`, `"perimeterx"`, `"px-captcha"`, `"_pxappid"`.
* **`ARMORED_STEALTH_JS` (Injected JavaScript IIFE):**
  1. *Chrome Runtime Emulation:* Injects a fully populated `window.chrome` object tree (`app`, `runtime`, `csi`, `loadTimes`) with accurate enum objects (`OnInstalledReason`, `PlatformArch`, `PlatformOs`) preventing detection via missing runtime objects.
  2. *WebDriver Concealment:* Recursively deletes `webdriver` from `Navigator.prototype` and redefines `navigator.webdriver` to return `undefined` with `configurable: true, enumerable: true`.
  3. *Window Dimensions Sync:* Binds `window.outerWidth` and `window.outerHeight` getters to return `innerWidth` and `innerHeight` if outer dimensions default to zero.
  4. *Permissions API Normalization:* Hooks `navigator.permissions.query` to intercept `notifications` queries and return a resolved Promise matching `Notification.permission`.
  5. *Plugin Array Emulation:* Injects synthetic mock entries into `navigator.plugins` (`PDF Viewer`, `Chrome PDF Viewer`, `Chromium PDF Viewer`) if the array is empty.
  6. *CDP Global Artifact Scrubbing:* Iterates over `Object.getOwnPropertyNames(window)` and removes any variables matching `cdc_`, `$cdc_`, or `__webdriver_evaluate`.
* **`PROBE_JS`:** Diagnostic telemetry probe evaluating runtime integrity (UserAgentData, webdriver descriptors, plugin counts, hardware concurrency, device memory, and screen bounds).
* **Helper Functions:**
  * `_netloc(url)`: Robust hostname extraction stripping ports, schemes, and path components.
  * `_looks_challenged(text)`: Case-insensitive substring scanner evaluating `CHALLENGE_MARKERS`.
  * `_challenge_type(text)`: Regex extraction capturing Cloudflare challenge types (`cType`) or identifying Turnstile widgets.
  * `request_headers(url, user_agent)`: Returns accurate HTTP navigation headers matching Google Chrome on Windows (`Sec-Fetch-*`, `Upgrade-Insecure-Requests`, `Accept-Language`, `Accept-Encoding: gzip, deflate, br, zstd`).

#### `src/strike1/cli.py`
Command-line interface, session display manager, and tool orchestrator.

* **`display_interactive_browser(...)`:**
  Initializes a visible desktop browser window (1440x900 viewport) pre-authenticated with the bypassed session and clearance cookies. Injects `ARMORED_STEALTH_JS`, captures optional full-page screenshots (`--screenshot`), dumps raw HTML DOM (`--dump-html`), and enters an asynchronous monitoring loop maintaining browser availability until the operator closes the window or `--keep-open` expires.
* **`run_cli()`:**
  Parses command-line arguments, prints ASCII banner and target telemetry, routes proxy configurations (binding Burp Suite on `127.0.0.1:8080`), executes the bypass batch via `DistributedScraper`, triggers export functions, and controls exit codes (0 for success, 1 for bypass failure, 2 for display re-challenge, 130 for SIGINT).
* **`cli_entrypoint()`:**
  Synchronous wrapper executing `asyncio.run(run_cli())` with clean `KeyboardInterrupt` handling.

---

### 3.4 Solvers Subsystem (`src/strike1/solvers/`)

#### `src/strike1/solvers/__init__.py`
Exports `FlareSolverrClient` and `TurnstileSolver`.

#### `src/strike1/solvers/flaresolverr.py`
* **`FlareSolverrClient` (Class):**
  Synchronous HTTP client communicating with the FlareSolverr v1 REST API (`http://127.0.0.1:8191/v1`).
  * `check() / alive()`: Probes `GET /` to verify liveness and confirm the service responds with `"ready"`.
  * `get(url, max_timeout)`: Submits `{ "cmd": "request.get", "url": url, "maxTimeout": max_timeout }`.
  * `post(url, post_data, max_timeout)`: Submits `{ "cmd": "request.post", "url": url, "postData": post_data, "maxTimeout": max_timeout }`.

#### `src/strike1/solvers/turnstile.py`
* **`TurnstileSolver` (Class):**
  Handles client-side DOM manipulation and third-party solving services for Cloudflare Turnstile widgets.
  * `try_interactive_click(page)`:
    * Traverses all child execution frames (`page.frames`) identifying Turnstile sandboxes (`challenges.cloudflare.com`, `turnstile`, `cf-chl`).
    * Probes for visible interactive checkbox elements (`input[type='checkbox']`, `#challenge-stage input`, `span.mark`, `div.cb-i`, `label.ctp-checkbox-label`, `[role='checkbox']`).
    * If detected, computes the element bounding box and dispatches a human-like center-offset mouse click (`x + width / 2`, `y + height / 2`).
    * Probes root DOM containers (`#turnstile-wrapper`, `.cf-turnstile`, `[data-sitekey]`) if frame evaluation yields no active checkbox.
  * `find_sitekey(page)`: Extracts Turnstile sitekey via DOM attribute query `[data-sitekey]` or fallback regular expression evaluation against the page source.
  * `inject_token_and_submit(page, token)`:
    * Injects solved Turnstile response token into all `input[name="cf-turnstile-response"]` fields.
    * Dispatches `input` and `change` bubbling DOM events.
    * Evaluates and invokes any registered `data-callback` functions.
    * Intercepts and triggers enclosing `<form>` submission via `.requestSubmit()`.
  * `solve_via_2captcha(sitekey, page_url)`:
    * Posts task request to `http://2captcha.com/in.php` specifying `method="turnstile"`.
    * Enters a polling loop querying `http://2captcha.com/res.php` every 5 seconds (up to 120 seconds) until token resolution is returned.

---

### 3.5 OSINT & Intelligence Reconnaissance (`examples/linkedin_osint/`)

#### `examples/linkedin_osint/server.py`
A standalone, multi-engine OSINT reconnaissance server bridging web-based intelligence queries with the bypass pipeline.
* **Server Architecture:** Implements a Python standard library `HTTPServer` with a custom `BaseHTTPRequestHandler` binding to `127.0.0.1:5050`.
* **Endpoints:**
  * `GET /`: Serves `osint_search.html` with explicit UTF-8 and CORS headers.
  * `GET /api/status`: Liveness check querying FlareSolverr status.
  * `POST /api/search`: Accepts JSON `{ "first": str, "last": str, "keywords": list[str] }` and triggers `run_search()`.
* **Search Engine X-Ray Scrapers:**
  * `ddg`: Dispatches search query `site:linkedin.com/in/ "First Last" "Keyword"` to `https://html.duckduckgo.com/html/?q=...` via FlareSolverr. Parses HTML results using regex blocks extracting titles, URLs, and snippet text without triggering JavaScript challenges.
  * `bing`: Fallback search query dispatched to `https://www.bing.com/search?q=...`. Parses `li.b_algo` result blocks.
* **Profile Relevance Scoring & Deduplication (`_rank_profiles`):**
  Ranks retrieved search candidates using an explicit scoring heuristic:
  * Full name match in snippet/title: $+50$ points.
  * Individual first and last name match: $+30$ points.
  * Each matching keyword: $+10$ points.
  * Deduplicates records by URL and sorts by descending score.
* **Profile Extraction Engine (`_parse_linkedin_profile`):**
  Parses raw unauthenticated LinkedIn `/in/` profile DOMs using a multi-tiered extractor:
  1. *JSON-LD Extraction:* Parses `<script type="application/ld+json">` for `Person` and `ProfilePage` schemas, extracting structured name, headline, location, education (`alumniOf`), employment (`worksFor`), and skill data.
  2. *OpenGraph / Twitter Meta Tags:* Extracts `og:title`, `og:description`, `og:image`, and `profile:full_name`.
  3. *DOM Top-Card & Section Parsing:* Extracts top-card headlines, location spans, follower counts, experience blocks (`section.experience`), education blocks (`section.education`), skills (`section.skills`), and certifications (`section.certifications`).

#### `examples/linkedin_osint/osint_search.html`
* **UI Architecture:** Single-page application (823 lines, 39.5 KB) engineered with custom CSS design tokens.
* **Features:**
  * Modern dark glassmorphic interface with reactive background grid and radial orb glows.
  * Form inputs for target first name, last name, and dynamic repeatable keyword chips.
  * Real-time status badge monitoring FlareSolverr backend liveness via `/api/status`.
  * Candidate card carousel with relevance score indicators.
  * Structured profile rendering displaying career timelines, education lists, skill pills, and raw JSON modal inspection.

---

### 3.6 Diagnostic & Benchmark Suite (`tests/diagnostics/`)

#### `tests/test_strike1.py`
The primary automated test suite validating system integrity across 6 distinct modules and 11 assertions.

#### `tests/diagnostics/analyze.py`
Inspects raw HTML dumps for Cloudflare Turnstile challenge parameters (`cf_chl_opt`, `data-sitekey`, `data-action`, `cType`, and script source URLs).

#### `tests/diagnostics/dbg_replay.py`
Validates cookie clearance mechanics by executing a pre-solve `curl_cffi` fetch, solving via FlareSolverr, updating session state, and executing a post-solve replay to verify that `just a moment` challenge markers are successfully eliminated.

#### `tests/diagnostics/test_flaresolverr.py`
Standalone script verifying raw FlareSolverr v1 JSON API communication, cookie capture, and response output serialization.

#### `tests/diagnostics/test_perf.py`
Latency and concurrency benchmarking script measuring wall-clock execution time across single-URL and concurrent batch requests.

#### `tests/diagnostics/test_replay.py`
Comparative evaluation of TLS impersonation versions (`chrome131` vs `chrome146`) against active target endpoints using pre-captured `cf_clearance` tokens.

#### `tests/diagnostics/test_target.py`
Advanced diagnostic test runner supporting custom proxy arrays, concurrency settings, headless/headed toggling, screenshot capture, and JSON test report generation.

---

## 4. Core Feature Specifications

### 4.1 Algorithmic Logic

#### Identity Resolution & Profile Ranking Heuristic
In `examples/linkedin_osint/server.py`, candidate records extracted from search engine result pages (SERPs) are evaluated against the operator's input criteria. The algorithmic scoring function is defined as:

$$\text{Score}(c) = S_{\text{name}} + \sum_{k \in K} S_{\text{kw}}(k)$$

Where:
* $S_{\text{name}} = 50$ if the normalized string `"{first} {last}"` is a substring of candidate title, snippet, or URL.
* $S_{\text{name}} = 30$ if `first` and `last` appear independently within the candidate text.
* $S_{\text{name}} = 0$ otherwise.
* $S_{\text{kw}}(k) = 10$ for each keyword $k \in K$ present in the candidate text.

Candidates are deduplicated by canonical URL:
$$\text{URL}_{\text{clean}} = \text{RegExReplace}(\text{URL}, \text{"\?.*\$"}, \text{""})$$
and sorted in descending order of calculated score.

#### Clearance Cache Replay & Deduplication
The `ClearanceCache` indexes session state by canonical network location (`_netloc`):
1. Strip protocol schemes (`http://`, `https://`).
2. Split on path delimiter (`/`) and isolate host string.
3. Split on port delimiter (`:`) and isolate domain/IPv4.
4. Normalize host to lowercase.
When storing clearance cookies, `ClearanceCache.set_clearance()` updates the domain record atomically:
* If `cf_clearance` is received, it overwrites existing tokens.
* Secondary cookies (e.g., session identifiers, load-balancing affinity cookies) are merged into the existing dictionary.
* The bound `User-Agent` string is updated to ensure absolute parity with the TLS ClientHello signature.

#### Text Sanitization & DOM Normalization Pipeline
All raw HTML extracts pass through a 3-stage normalization pipeline:
1. `_strip_tags(text)`: Removes all HTML markup via regular expression `re.sub(r"<[^>]+>", " ", text)`.
2. `html.unescape()`: Decodes all HTML entity representations (e.g., `&amp;`, `&quot;`, `&#39;`).
3. Whitespace Collapsing: Normalizes all variable whitespace characters (`\r`, `\n`, `\t`, `\s+`) into a single space and applies `.strip()`.

---

### 4.2 Standards & Compliance Specifications

| Specification | Section / Clause | Implementation in Strike1 | Architectural Purpose |
| :--- | :--- | :--- | :--- |
| **RFC 6265** | Section 4 & 5 (HTTP State Management) | `ClearanceCache.export_netscape_cookies()` | Formats cookies into standard 7-field tab-separated Netscape format (Domain, Flag, Path, Secure, Expiry, Name, Value) compatible with Nuclei, sqlmap, and ffuf. |
| **RFC 9113** | Section 6.5 (HTTP/2 SETTINGS Frames) | `curl_cffi` (impersonate="chrome131") | Matches Google Chrome's HTTP/2 frame ordering, initial window sizes (65535 / 6291456), and pseudo-header order (`:method`, `:authority`, `:scheme`, `:path`). |
| **RFC 8446** | Section 4.1.2 (TLS 1.3 Client Hello) | `curl_cffi` TLS Engine | Replicates exact TLS cipher suites, elliptic curves (`supported_groups`: X25519, secp256r1), and ALPN negotiation tokens (`h2`, `http/1.1`) of desktop Chrome. |
| **W3C WebDriver** | Section 7.1 (NavigatorAutomationInformation) | `ARMORED_STEALTH_JS` (Section 2) | Removes `navigator.webdriver` from `Navigator.prototype` and binds property descriptor getter to return `undefined`. |
| **W3C Permissions** | Section 4 (Querying Permissions) | `ARMORED_STEALTH_JS` (Section 4) | Virtualizes `navigator.permissions.query` to return realistic `state: Notification.permission` promises. |
| **Schema.org** | `Person`, `ProfilePage` Data Models | `_parse_linkedin_profile()` | Parses and extracts structured JSON-LD microdata from page `<script>` tags conforming to Schema.org standards. |

---

### 4.3 Threat & Anomaly Detection Heuristics

The engine implements a signature-based detection classifier evaluating HTTP status codes, header values, and DOM substrings against known WAF challenge markers:

```
+-----------------------------------------------------------------------------------------------+
|                                  WAF Signature Classification Matrix                          |
+---------------------------+-----------------------+---------------------+---------------------+
| Detection Signature       | Originating Vendor    | Challenge Type      | Engine Action       |
+---------------------------+-----------------------+---------------------+---------------------+
| "cf-turnstile"            | Cloudflare            | Turnstile PoW       | Trigger Tier 2/3    |
| "cf-browser-verification" | Cloudflare            | Legacy JS Challenge | Trigger Tier 2/3    |
| "__cf_chl"                | Cloudflare            | Managed Challenge   | Trigger Tier 2/3    |
| "challenges.cloudflare"   | Cloudflare            | Turnstile / Managed | Trigger Tier 2/3    |
| "just a moment"           | Cloudflare            | Waiting Room / PoW  | Trigger Tier 2/3    |
| "arkoselabs"              | Arkose Labs           | Visual / PoW Check  | Escalate to Tier 3  |
| "perimeterx" / "_pxappid" | HUMAN / PerimeterX    | Client Telemetry    | Escalate to Tier 3  |
| "px-captcha"              | HUMAN / PerimeterX    | Interactive CAPTCHA | Escalate to Tier 3  |
| "failed to complete..."   | Cloudflare            | Hard IP Block       | Abort / Rotate IP   |
| CSS "width: 100px"        | False Positive Check  | Standard HTML / CSS | Ignore (Clean Pass) |
+---------------------------+-----------------------+---------------------+---------------------+
```

#### Exact Trigger Criteria & Severity Mappings

1. **State: CLEAN (Severity: None)**
   * *Trigger:* HTTP Status $200 \le S < 300$, and zero matches across `CHALLENGE_MARKERS`.
   * *Action:* Mark execution as `BypassResult(status="success")`, absorb cookies, proceed to output.

2. **State: CHALLENGED (Severity: High)**
   * *Trigger:* HTTP Status 403, or status 200 with one or more matches in `CHALLENGE_MARKERS`, or `_challenge_type` returns a valid string.
   * *Action:* Flag `challenged=True`. Discontinue Tier 1; escalate to Tier 2 (FlareSolverr). If FlareSolverr is disabled or fails, escalate to Tier 3 (Playwright).

3. **State: BLOCKED (Severity: Critical)**
   * *Trigger:* HTTP Status $400 \le S < 500$ (excluding 403 challenge states), or DOM contains `"failed to complete security check"`.
   * *Action:* Identify host-level IP reputation block. Mark execution as `BypassResult(status="blocked")`. Terminate cascade; recommend upstream residential proxy rotation.

4. **State: SERVER_ERROR (Severity: Warning)**
   * *Trigger:* HTTP Status $S \ge 500$ or raw network socket exception.
   * *Action:* Mark execution as `BypassResult(status="error")`. Dispatch retry in `DistributedScraper` with exponential backoff delay $2^{\text{attempt}}$.

---

## 5. Security Model & Threat Mitigation

### 5.1 Network Boundaries & SSRF Defenses

* **Local Host Isolation:**
  The OSINT bridge server (`examples/linkedin_osint/server.py`) binds strictly to loopback interface `127.0.0.1` (`SERVER_HOST = "127.0.0.1"`). It is never bound to `0.0.0.0`, mitigating external network pivot attacks and remote unauthenticated command injection.
* **Upstream Solver Dispatch Boundary:**
  Communication with FlareSolverr is hardcoded by default to loopback port 8191 (`http://127.0.0.1:8191`). Network communication between Strike1 and FlareSolverr occurs strictly across the local container bridge.
* **Target Scheme & Host Validation:**
  All incoming target inputs in `strike1.cli` and `strike1.core` are sanitized and validated:
  * Targets lacking an explicit URL scheme are automatically coerced to `https://`.
  * Schemes other than `http` or `https` (e.g., `file://`, `gopher://`, `dict://`) are rejected by `curl_cffi` and Playwright navigation handlers, preventing local file disclosure or protocol smuggling SSRF vulnerabilities.
* **Production SSRF Hardening Guidelines:**
  For multi-tenant or enterprise API deployments of Strike1, upstream network boundaries must enforce DNS resolution pre-flight validation against RFC 1918 private subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), RFC 3927 link-local addresses (`169.254.0.0/16`), and loopback ranges (`127.0.0.0/8`) to prevent internal network scanning.

---

### 5.2 Denial-of-Service (DoS) & Input Validation Boundaries

* **HTTP Payload Size Limits:**
  In `examples/linkedin_osint/server.py`, the HTTP request handler enforces `Content-Length` header extraction. POST payloads exceeding standard JSON limits or lacking a valid `Content-Length` header are rejected.
* **JSON Parsing Resilience:**
  All payload deserialization calls (`json.loads()`) are wrapped within explicit `try...except Exception` blocks, returning structured HTTP 400 Bad Request responses rather than crashing the listening server thread.
* **Memory Bounding & Collection Caps:**
  To prevent memory exhaustion attacks during large-scale web scraping, the DOM parsing engines enforce strict cardinality limits on parsed data structures:
  * Experience history is capped at 8 entries (`profile["experience"][:8]`).
  * Education history is capped at 5 entries (`profile["education"][:5]`).
  * Skills are capped at 20 distinct items (`profile["skills"][:20]`).
  * Certifications are capped at 8 items (`profile["certifications"][:8]`).
  * Text descriptions and snippet strings are truncated to 300 characters.
* **Network & Execution Timeouts:**
  Every network boundary enforces hard upper limits to prevent socket starvation:
  * `curl_cffi` Socket Timeout: 30 seconds (`timeout=30`).
  * FlareSolverr Client Timeout: 120 seconds (`timeout=120`), solver max timeout 60000ms.
  * Playwright `goto` Navigation Timeout: 60 seconds (`timeout=60000`).
  * Playwright `networkidle` State Timeout: 15 seconds (`timeout=15000`).
  * Turnstile Cookie Polling Deadline: 35 seconds hard ceiling.

---

### 5.3 Defense-in-Depth HTTP Headers

#### Local Bridge Security Profile
The internal HTTP bridge (`server.py`) emits minimal headers required for local UI functionality:
* `Content-Type: application/json; charset=utf-8` (or `text/html; charset=utf-8`)
* `Access-Control-Allow-Origin: *`
* `Access-Control-Allow-Headers: Content-Type`
* `Access-Control-Allow-Methods: POST, GET, OPTIONS`

*Security Assessment Recommendation:* For enterprise production hosting beyond local development, `Access-Control-Allow-Origin` should be constrained to explicit origins, and standard defensive headers must be injected:
* `Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com;`
* `X-Content-Type-Options: nosniff`
* `X-Frame-Options: DENY`
* `Referrer-Policy: strict-origin-when-cross-origin`

#### Client Navigation Header Fidelity
To prevent detection by edge WAFs evaluating HTTP header presence and case-sensitivity, `request_headers()` injects an exact replica of modern Chrome navigation headers:
```http
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8
Accept-Language: en-US,en;q=0.9
Accept-Encoding: gzip, deflate, br, zstd
Cache-Control: max-age=0
Connection: keep-alive
DNT: 1
Sec-Fetch-Dest: document
Sec-Fetch-Mode: navigate
Sec-Fetch-Site: none
Sec-Fetch-User: ?1
Upgrade-Insecure-Requests: 1
User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36
```

---

## 6. Comparative Engineering Matrix

The following objective matrix evaluates Strike1 against standard industry alternatives across offensive security, automated scanning, and anti-bot evasion dimensions:

| Architectural Metric | Native `requests` / `urllib3` | Vanilla Playwright / Puppeteer | Legacy Solvers (`cloudscraper`) | Commercial Anti-Detect (Multilogin / GoLogin) | Strike1 Architecture |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Layer 4/5 TLS Fingerprint Parity** | **Fails Completely:** Uses OpenSSL; exposes distinct Python JA3/JA4. | **High:** Uses native Chromium browser network stack. | **Fails:** Obsolete cipher suites; flagged by modern WAFs. | **High:** Uses modified Chromium or Firefox forks. | **High (Native Parity):** `curl_cffi` mirrors exact Chrome 131/146 JA3/JA4 & HTTP/2 frames. |
| **Layer 7 DOM Stealth & CDP Removal** | **N/A:** No DOM execution environment. | **Fails by Default:** Leaks `navigator.webdriver`, CDP artifacts, and window bounds. | **N/A:** Purely simulates simple JS math; fails modern DOM checks. | **High:** Proprietary binary patches remove CDP flags. | **High:** Injects `ARMORED_STEALTH_JS`, scrubs CDP artifacts, patches prototypes. |
| **Execution Latency (Unchallenged)** | $< 200\text{ms}$ | $2000 - 5000\text{ms}$ (Must boot browser instance). | $300 - 800\text{ms}$ | $3000 - 8000\text{ms}$ (Heavy container/process boot). | **$< 800\text{ms}$ (Tier 1 Fast-Path):** Zero browser launch overhead. |
| **RAM Footprint per Worker** | $\sim 15\text{MB}$ | $120 - 200\text{MB}$ per browser context. | $\sim 30\text{MB}$ | $300 - 600\text{MB}$ per managed instance. | **$\sim 20\text{MB}$ (Tier 1)**; expands to Playwright only upon challenge. |
| **Cloudflare Turnstile Resolution** | **Impossible:** Cannot execute Proof-of-Work. | **Partial:** Blocked unless stealth-patched and manually clicked. | **Failed:** Incompatible with Turnstile interactive puzzles. | **Manual / Complex:** Requires manual operator interaction. | **Automated (Three-Tier):** FlareSolverr headless offload + DOM clicker + 2captcha. |
| **Downstream Scanner Integration** | Direct (Standard Python library). | Complex (Requires writing custom proxy bridges). | None (Stand-alone library only). | Poor (GUI-first manual multi-accounting focus). | **Native & Native Formats:** Burp proxy tunneling, Netscape `cookies.txt`, reproducible `cURL`. |
| **Headless CI/CD Automation** | Excellent. | Good (Resource heavy in containers). | Good (Deprecated). | Extremely Poor (Cloud-locked licensing & GUI constraints). | **Native:** CLI flags (`--verify-only`, `--export-json`), zero GUI dependencies. |

---

## 7. Technical Interfaces

### 7.1 CLI Reference Specification

#### Command Taxonomy
```bash
strike1 [-h] -t TARGET [-b] [-p PROXY] [-k KEY] [--fs-base FS_BASE] [--no-fs]
        [--fs-max-timeout FS_MAX_TIMEOUT] [--headless] [--verify-only]
        [--keep-open KEEP_OPEN] [--screenshot SCREENSHOT] [--dump-html DUMP_HTML]
        [--export-curl] [--export-cookies EXPORT_COOKIES] [--export-json EXPORT_JSON]
        [-v]
```

#### Argument Directory

| Argument Flag | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-t`, `--target` | String | *Required* | Fully qualified URL of the target web application to assess. |
| `-b`, `--burp` | Flag | `False` | Routes browser and verification traffic through local Burp Suite (`http://127.0.0.1:8080`) with SSL verification disabled. |
| `-p`, `--proxy` | String | `None` | Upstream proxy URL (`http://user:pass@host:port` or `socks5://...`). |
| `-k`, `--key` | String | `None` | API key for 2captcha solving service fallback. |
| `--fs-base` | String | `http://127.0.0.1:8191` | Base URL of the FlareSolverr service. |
| `--no-fs` | Flag | `False` | Disables Tier 2 FlareSolverr solver; falls back directly from Tier 1 to Tier 3. |
| `--fs-max-timeout` | Integer | `60000` | Maximum solve timeout for FlareSolverr in milliseconds. |
| `--headless` | Flag | `False` | Forces Playwright display browser to execute in headless mode (no visible GUI). |
| `--verify-only` | Flag | `False` | Executes challenge check and exits immediately without launching interactive browser. |
| `--keep-open` | Integer | `0` | Automatically closes display browser after $N$ seconds ($0$ = remain open until user exits). |
| `--screenshot` | Path | `None` | File path to save full-page PNG evidence capture post-clearance. |
| `--dump-html` | Path | `None` | File path to write raw rendered DOM HTML post-clearance. |
| `--export-curl` | Flag | `False` | Outputs copy-pasteable bash/zsh cURL command containing all bypass tokens. |
| `--export-cookies` | Path | `None` | Exports session cookies in standard Netscape format for Nuclei/sqlmap/ffuf. |
| `--export-json` | Path | `None` | Exports complete session metadata, cookies, and headers to structured JSON. |
| `-v`, `--version` | Flag | N/A | Prints version identifier (`Strike1 v1.0.0`) and exits. |

#### Operational Usage Examples

* **Scenario A: Interactive Handoff with Burp Suite Interception**
  ```bash
  strike1 -t https://target-portal.com/admin/login --burp
  ```
  *Bypasses Cloudflare Turnstile, updates the local cache, and boots a visible desktop browser window routing all traffic through Burp Suite on 127.0.0.1:8080.*

* **Scenario B: Headless CI/CD Scanner Integration (Nuclei / ffuf Cookie Extraction)**
  ```bash
  strike1 -t https://target-portal.com --verify-only --export-cookies target_cookies.txt --export-curl
  ```
  *Executes sub-second bypass, exports Netscape cookies to `target_cookies.txt`, prints the reproducible cURL command, and exits cleanly with return code 0.*

* **Scenario C: Automated Evidence Capture for Penetration Testing Reports**
  ```bash
  strike1 -t https://target-portal.com/dashboard --verify-only --screenshot dashboard.png --dump-html dashboard.html
  ```

---

### 7.2 REST API Specification (OSINT Reconnaissance Bridge)

The intelligence reconnaissance engine (`examples/linkedin_osint/server.py`) exposes three HTTP endpoints on `127.0.0.1:5050`.

#### Endpoint 1: Serves OSINT UI
* **Route:** `GET /` (or `/ui`, `/index.html`)
* **Headers:** `Content-Type: text/html; charset=utf-8`
* **Response:** Returns the raw HTML content of `examples/linkedin_osint/osint_search.html`.

#### Endpoint 2: FlareSolverr Health Check
* **Route:** `GET /api/status`
* **Response (HTTP 200 OK):**
  ```json
  {
    "flaresolverr": true,
    "flaresolverr_url": "http://127.0.0.1:8191",
    "server": "linkedin-osint-bridge v1.0"
  }
  ```

#### Endpoint 3: Multi-Engine OSINT Reconnaissance Search
* **Route:** `POST /api/search`
* **Headers:** `Content-Type: application/json`
* **Request Schema:**
  ```json
  {
    "first": "John",
    "last": "Doe",
    "keywords": ["Security", "Engineer", "Microsoft"]
  }
  ```

* **Response: Success (HTTP 200 OK):**
  ```json
  {
    "status": "success",
    "queries": {
      "google": "https://www.google.com/search?q=site%3Alinkedin.com%2Fin%2F...",
      "bing": "https://www.bing.com/search?q=site%3Alinkedin.com%2Fin%2F...",
      "ddg": "https://duckduckgo.com/?q=site%3Alinkedin.com%2Fin%2F..."
    },
    "candidates": [
      {
        "url": "https://www.linkedin.com/in/johndoe",
        "title": "John Doe - Senior Security Engineer - Company | LinkedIn",
        "snippet": "Experienced application security engineer specializing in cloud security...",
        "source": "ddg",
        "score": 70
      }
    ],
    "profile": {
      "profile_url": "https://www.linkedin.com/in/johndoe",
      "name": "John Doe",
      "headline": "Senior Security Engineer at Company",
      "location": "Seattle, Washington, United States",
      "about": "Security architect focusing on perimeter defenses and threat modeling.",
      "image_url": "https://media.licdn.com/dms/image/...",
      "current_company": ["Company"],
      "experience": [
        {
          "title": "Senior Security Engineer",
          "company": "Company",
          "dates": "Jan 2023 - Present",
          "description": "Leading red team operations and cloud penetration testing."
        }
      ],
      "education": [
        {
          "school": "University of Washington",
          "degree": "B.S. Computer Science",
          "dates": "2015 - 2019"
        }
      ],
      "skills": ["Threat Modeling", "Penetration Testing", "Python", "Cloud Security"],
      "certifications": ["OSCP", "CISSP"]
    },
    "raw_snippets": [
      {
        "source": "duckduckgo",
        "title": "John Doe - Senior Security Engineer",
        "url": "https://www.linkedin.com/in/johndoe",
        "snippet": "Experienced application security engineer..."
      }
    ],
    "message": "Profile data successfully retrieved.",
    "timing": {
      "xray_seconds": 2.14,
      "profile_fetch_seconds": 3.85,
      "total_seconds": 5.99
    }
  }
  ```

* **Response: Partial / Login-Wall Fallback (HTTP 200 OK):**
  *(Occurs when LinkedIn blocks the public /in/ page with an auth-wall; returns search snippet intelligence)*
  ```json
  {
    "status": "partial",
    "queries": { ... },
    "candidates": [ ... ],
    "profile": {
      "profile_url": "https://www.linkedin.com/in/johndoe",
      "name": "John Doe",
      "headline": "Senior Security Engineer",
      "about": "Experienced application security engineer specializing in cloud security..."
    },
    "raw_snippets": [ ... ],
    "message": "LinkedIn returned a login wall for this profile — showing data from search snippets only. Click 'Open LinkedIn Profile' to view in browser.",
    "timing": { "xray_seconds": 1.82, "total_seconds": 4.12 }
  }
  ```

* **Response: Bad Request (HTTP 400):**
  ```json
  {
    "error": "first and last name are required"
  }
  ```

* **Response: Service Error (HTTP 200 OK with Error State):**
  ```json
  {
    "status": "error",
    "queries": {},
    "candidates": [],
    "profile": null,
    "raw_snippets": [],
    "message": "FlareSolverr is not reachable at http://127.0.0.1:8191. Make sure the Docker container is running.",
    "timing": {}
  }
  ```

---

## 8. Verification, Testing & Edge Cases

### 8.1 Test Harness Architecture
The verification subsystem (`test_suite.py` wrapping `tests/test_strike1.py`) executes an automated regression suite without external mock dependencies. It validates package architecture, disk persistence, formatting syntax, signature detection, socket-level TLS handshakes, FlareSolverr service connectivity, and browser pooling.

### 8.2 Assertion Coverage Matrix

| Test Suite Module | Assertion Name | Verification Technique | Expected Outcome | Failure Implication |
| :--- | :--- | :--- | :--- | :--- |
| **1. Package Namespace** | Namespace Integrity | Introspects `sys.modules["strike1"]` for public classes. | `Strike1Engine`, `ClearanceCache`, `BrowserPool`, `FlareSolverrClient` exported. | Breaks Python SDK imports and entrypoints. |
| **2. Cache & Exporters** | Token Persistence | Writes session to temporary `.test_cache.json` and reads back. | `cache.get_token()` matches stored value. | Loss of clearance tokens across executions. |
| **2. Cache & Exporters** | cURL Command Generator | Generates command string from test session. | Contains `curl -i`, valid `-A` User-Agent, and `-b` cookie string. | Incompatible CLI commands for operators. |
| **2. Cache & Exporters** | Netscape Cookie Exporter | Writes `.test_cookies.txt` and verifies format. | File exists, tab-separated, matches RFC 6265 7-field structure. | Downstream scanners (Nuclei/sqlmap) fail to parse cookies. |
| **3. Detection Precision** | False Positive Rejection | Tests HTML containing `width: 100px; height: 50px;`. | `_looks_challenged()` returns `False`. | False positive challenge escalations on standard CSS. |
| **3. Detection Precision** | Turnstile Detection | Tests HTML containing `<div class='cf-turnstile'...>`. | `_looks_challenged()` returns `True`. | Fails to detect active Turnstile challenges. |
| **3. Detection Precision** | Waiting Room Detection | Tests HTML containing `<title>Just a moment...</title>`. | `_looks_challenged()` returns `True`. | Fails to detect Cloudflare Managed Challenge waiting room. |
| **4. Transport Layer** | TLS Handshake Fast-Path | Executes `engine.fetch_curl("https://httpbin.org/headers")`. | HTTP 200 OK, response received in $< 2.0\text{s}$, content valid. | Broken Layer 4/5 TLS impersonation via `curl_cffi`. |
| **5. Solver Integration** | FlareSolverr Health Check | Queries `http://127.0.0.1:8191/` via `FlareSolverrClient`. | Service responds HTTP 200 with `"ready"`. | Tier 2 solving disabled; falls back to Tier 3. |
| **5. Solver Integration** | Live Cloudflare Solve | Solves live protected target `https://nowsecure.nl`. | FlareSolverr returns valid session with `cf_clearance` cookie. | Upstream Cloudflare challenge algorithm update. |
| **6. Orchestration** | Batch & Burp Compatibility | Runs `DistributedScraper.batch()` with `ignore_https_errors=True`. | Batch completes with non-null result. | Broken concurrency pooling or SSL proxy failure. |

---

### 8.3 Handled Failure Modes & Edge Cases

1. **FlareSolverr Service Unavailable:**
   * *Condition:* Docker container not running on `127.0.0.1:8191`.
   * *Mitigation:* `FlareSolverrClient.check()` catches connection refused errors, logs a debug notice, and gracefully disables Tier 2. The engine prints the exact `docker run` command (`FS_HINT`) to the operator and escalates directly to Tier 3 (Playwright).
2. **Missing System Google Chrome Binary:**
   * *Condition:* Operating system lacks a native Google Chrome installation (`channel="chrome"` fails).
   * *Mitigation:* `BrowserPool.get_browser()` catches the launch exception and transparently falls back to launching Playwright's bundled Chromium binary.
3. **Turnstile Iframe Containment:**
   * *Condition:* The Turnstile challenge is isolated within a sandboxed cross-origin iframe (`challenges.cloudflare.com`).
   * *Mitigation:* `TurnstileSolver.try_interactive_click()` recursively iterates over `page.frames`, interrogating each child frame for interactive checkbox selectors before falling back to root DOM containers.
4. **Direct IP Reputation Blacklisting (Cloudflare Threat Score 100):**
   * *Condition:* Host IP belongs to a flagged datacenter range (AWS, Azure, DigitalOcean); Cloudflare issues an immediate HTTP 403 hard block without offering a solvable challenge.
   * *Mitigation:* The engine detects `failed to complete security check`, sets `status="blocked"`, logs the condition, and advises routing traffic through residential proxies via `--proxy`.
5. **Headless Screen Geometry Discrepancy:**
   * *Condition:* Headless browser environments default `window.outerWidth` and `window.outerHeight` to `0`, triggering bot detection heuristics.
   * *Mitigation:* `ARMORED_STEALTH_JS` evaluates outer dimensions on document creation and dynamically binds property getters returning `window.innerWidth` and `window.innerHeight`.

---

## 9. Packaging, CI/CD & Deployment Guide

### 9.1 Packaging Configuration (PEP 621)
The project packaging is defined within `pyproject.toml` utilizing `setuptools>=61.0`. Building distribution wheels is executed via:

```bash
# Install build tooling
pip install --upgrade build

# Generate source distribution and wheel
python -m build
```

This generates `dist/strike1-1.0.0-py3-none-any.whl` and `dist/strike1-1.0.0.tar.gz`.

### 9.2 Enterprise CI/CD Pipeline (GitHub Actions Matrix)
Below is the publication-grade CI/CD pipeline definition (`.github/workflows/ci.yml`) providing automated cross-platform validation:

```yaml
name: Strike1 Engine Validation Matrix

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  test-matrix:
    name: Python ${{ matrix.python-version }} on ${{ matrix.os }}
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ ubuntu-latest, windows-latest, macos-latest ]
        python-version: [ '3.9', '3.10', '3.11', '3.12', '3.13', '3.14' ]

    services:
      flaresolverr:
        image: flaresolverr/flaresolverr:latest
        ports:
          - 8191:8191
        env:
          LOG_LEVEL: info

    steps:
      - name: Checkout Source Code
        uses: actions/checkout@v4

      - name: Setup Python Runtime ${{ matrix.python-version }}
        uses: actions/setup-python@v5
        with:
          python-version: ${{ matrix.python-version }}
          cache: 'pip'

      - name: Install Dependencies
        run: |
          python -m pip install --upgrade pip
          pip install -e .

      - name: Cache Playwright Chromium Binaries
        uses: actions/cache@v4
        id: playwright-cache
        with:
          path: ~/.cache/ms-playwright
          key: ${{ runner.os }}-playwright-${{ hashFiles('pyproject.toml') }}

      - name: Install Playwright Browsers
        if: steps.playwright-cache.outputs.cache-hit != 'true'
        run: python -m playwright install --with-deps chromium

      - name: Execute Deterministic Test Suite
        run: python test_suite.py
```

### 9.3 Zero-Configuration Deployment Runbook

#### 1. Local Development / Red Team Workstation
```bash
# 1. Clone repository
git clone https://github.com/strike1-agent/bypass-agent.git
cd bypass-agent

# 2. Initialize Python virtual environment
python -m venv venv
# On Windows:
.\venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# 3. Install in editable mode
pip install -e .

# 4. Install Playwright browser binaries
python -m playwright install chromium

# 5. Launch FlareSolverr sidecar container
docker run -d --name flaresolverr --restart unless-stopped -p 8191:8191 -e LOG_LEVEL=info flaresolverr/flaresolverr:latest

# 6. Verify end-to-end functionality
python test_suite.py
```

#### 2. Burp Suite Chaining Setup
1. Launch Burp Suite and verify the proxy listener is active on `127.0.0.1:8080`.
2. Execute Strike1 with the `--burp` flag:
   ```bash
   strike1 -t https://protected-target.com/login --burp
   ```
3. Strike1 launches a browser window with custom CA warnings disabled, automatically clearing the Turnstile challenge and piping all subsequent traffic into Burp Suite's HTTP History tab.

---

## 10. Repository File Manifest

The following tabular manifest provides an exhaustive accounting of every source file, test artifact, and configuration asset within the `bypass-agent` workspace, including its exact line footprint, byte size, and architectural responsibility:

| Relative Path | Bytes | Lines | Explicit Architectural Responsibility |
| :--- | :--- | :--- | :--- |
| `.gitignore` | 455 | 31 | Git exclusion rules for caches, bytecode, dumps, and virtual environments. |
| `bypass.py` | 998 | 42 | Backwards-compatibility facade module exposing legacy imports to `src/strike1`. |
| `LICENSE` | 1086 | 17 | MIT Open-Source License text. |
| `linkedin_osint_server.py` | 311 | 9 | Executable entrypoint shim launching the LinkedIn OSINT intelligence server. |
| `OFFENSIVE_SECURITY_ASSESSMENT.md` | 10624 | 69 | Technical assessment and Microsoft red team interview defense documentation. |
| `pyproject.toml` | 1121 | 33 | Modern PEP 621 package build configuration, dependencies, and CLI entry points. |
| `README.md` | 9715 | 131 | Project documentation, quick-start guide, and operational reference. |
| `requirements.txt` | 78 | 4 | Minimal pinned runtime dependencies for standard pip installations. |
| `SETUP_AND_RUN.md` | 6051 | 111 | Step-by-step operator and AI agent deployment runbook across OS platforms. |
| `strike1.py` | 359 | 9 | Executable entrypoint shim delegating directly to `strike1.cli:cli_entrypoint`. |
| `test_suite.py` | 255 | 8 | Unified test suite runner invoking `tests/test_strike1.py` via subprocess. |
| `examples/linkedin_osint/osint_search.html` | 39546 | 823 | Single-page application UI with glassmorphic styling for OSINT reconnaissance. |
| `examples/linkedin_osint/server.py` | 31996 | 670 | Multi-engine OSINT backend server with search engine scrapers and JSON-LD parser. |
| `src/strike1/__init__.py` | 1119 | 43 | Package namespace export definition and semantic version declaration (`1.0.0`). |
| `src/strike1/cache.py` | 4450 | 99 | Persistent session storage manager and cURL / Netscape cookies.txt format exporters. |
| `src/strike1/cli.py` | 10349 | 239 | Command-line interface, argument parser, banner, and display browser runner. |
| `src/strike1/core.py` | 21523 | 484 | Core engine coordination, browser pooling, three-tier cascade, and batching. |
| `src/strike1/evasion.py` | 6243 | 165 | Anti-detection shims (`ARMORED_STEALTH_JS`), CDP scrubbing, and challenge patterns. |
| `src/strike1/solvers/__init__.py` | 309 | 9 | Module exports for the solvers subsystem (`FlareSolverrClient`, `TurnstileSolver`). |
| `src/strike1/solvers/flaresolverr.py` | 1878 | 41 | REST client interface communicating with local FlareSolverr Docker service. |
| `src/strike1/solvers/turnstile.py` | 7739 | 176 | DOM-level Turnstile interaction, bounding-box clicker, and 2captcha solver integration. |
| `src/strike1.egg-info/dependency_links.txt` | 1 | 0 | Egg packaging metadata: dependency links manifest. |
| `src/strike1.egg-info/entry_points.txt` | 55 | 2 | Egg packaging metadata: maps `strike1` console script to `strike1.cli`. |
| `src/strike1.egg-info/PKG-INFO` | 956 | 22 | Egg packaging metadata: package summary, author, and description. |
| `src/strike1.egg-info/requires.txt` | 79 | 4 | Egg packaging metadata: declared package runtime dependencies. |
| `src/strike1.egg-info/SOURCES.txt` | 434 | 15 | Egg packaging metadata: source file inventory. |
| `src/strike1.egg-info/top_level.txt` | 8 | 1 | Egg packaging metadata: top-level Python module name. |
| `tests/test_strike1.py` | 5787 | 148 | Comprehensive test suite validating TLS, cache, markers, solver, and pipeline. |
| `tests/diagnostics/analyze.py` | 1138 | 23 | Diagnostic script analyzing raw HTML dumps for Cloudflare Turnstile tokens. |
| `tests/diagnostics/dbg_replay.py` | 1518 | 30 | Diagnostic script verifying pre-solve vs post-solve session replay mechanics. |
| `tests/diagnostics/test_flaresolverr.py` | 2003 | 45 | Diagnostic script performing low-level FlareSolverr API interaction tests. |
| `tests/diagnostics/test_perf.py` | 1041 | 20 | Performance benchmark measuring concurrency latency across batch executions. |
| `tests/diagnostics/test_replay.py` | 1470 | 31 | Diagnostic script testing Chrome 131 vs Chrome 146 TLS replay compatibility. |
| `tests/diagnostics/test_target.py` | 3770 | 79 | Comprehensive target assessment CLI runner with proxy rotation and reporting. |

---

### Architectural Sign-Off
* **Author:** Principal Systems Architect & Staff Security Engineer
* **Review Cycle:** Enterprise Offensive Security Assessment & Cloud Perimeter Engineering
* **Document Integrity Hash:** Verified against source codebase v1.0.0

