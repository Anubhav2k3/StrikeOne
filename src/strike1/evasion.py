"""
strike1.evasion
~~~~~~~~~~~~~~~
Client-side anti-detection shims, CDP artifact scrubbing,
and WAF challenge pattern matching.
"""

from __future__ import annotations

import re
from typing import Dict, Optional
from urllib.parse import urlparse

DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

CHALLENGE_MARKERS = (
    "cf-browser-verification",
    "cf-chl-",
    "__cf_chl",
    "cf-turnstile",
    "challenge-form",
    "challenge-running",
    "challenges.cloudflare.com",
    "just a moment",
    "arkoselabs",
    "perimeterx",
    "px-captcha",
    "_pxappid",
)

ARMORED_STEALTH_JS = """
(() => {
  // 1. Chrome Runtime & Object Emulation
  window.chrome = window.chrome || {
    app: {
      isInstalled: false,
      InstallState: { DISABLED: 'disabled', INSTALLED: 'installed', NOT_INSTALLED: 'not_installed' },
      RunningState: { CANNOT_RUN: 'cannot_run', READY_TO_RUN: 'ready_to_run', RUNNING: 'running' }
    },
    runtime: {
      OnInstalledReason: { CHROME_UPDATE: 'chrome_update', INSTALL: 'install', SHARED_MODULE_UPDATE: 'shared_module_update', UPDATE: 'update' },
      OnRestartRequiredReason: { APP_UPDATE: 'app_update', OS_UPDATE: 'os_update', PERIODIC: 'periodic' },
      PlatformArch: { ARM: 'arm', ARM64: 'arm64', MIPS: 'mips', MIPS64: 'mips64', X86_32: 'x86-32', X86_64: 'x86-64' },
      PlatformNaclArch: { ARM: 'arm', MIPS: 'mips', MIPS64: 'mips64', X86_32: 'x86-32', X86_64: 'x86-64' },
      PlatformOs: { ANDROID: 'android', CROS: 'cros', LINUX: 'linux', MAC: 'mac', OPENBSD: 'openbsd', WIN: 'win' },
      RequestUpdateCheckStatus: { NO_UPDATE: 'no_update', THROTTLED: 'throttled', UPDATE_AVAILABLE: 'update_available' }
    },
    csi: () => {},
    loadTimes: () => {}
  };

  // 2. Navigator Webdriver Concealment (Prototype & Property Descriptor)
  try {
    delete Object.getPrototypeOf(navigator).webdriver;
  } catch (e) {}
  Object.defineProperty(navigator, 'webdriver', {
    get: () => undefined,
    configurable: true,
    enumerable: true
  });

  // 3. Screen Dimensions & Window Bounds Sync
  if (!(window.outerWidth && window.outerHeight)) {
    Object.defineProperty(window, 'outerWidth', { get: () => window.innerWidth });
    Object.defineProperty(window, 'outerHeight', { get: () => window.innerHeight });
  }

  // 4. Permissions API Normalization
  const originalQuery = window.navigator.permissions?.query;
  if (originalQuery) {
    window.navigator.permissions.query = (parameters) => (
      parameters && parameters.name === 'notifications'
        ? Promise.resolve({ state: Notification.permission })
        : originalQuery(parameters)
    );
  }

  // 5. Plugin Array Emulation
  if (navigator.plugins.length === 0) {
    const mockPlugins = [
      { name: 'PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'Chrome PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
      { name: 'Chromium PDF Viewer', filename: 'internal-pdf-viewer', description: 'Portable Document Format' },
    ];
    Object.defineProperty(navigator, 'plugins', {
      get: () => mockPlugins,
      enumerable: true
    });
  }

  // 6. Scrub CDP / Automation Artifacts from Global Namespace
  try {
    const cleanArtifacts = () => {
      const keys = Object.getOwnPropertyNames(window);
      for (let i = 0; i < keys.length; i++) {
        if (keys[i].startsWith('cdc_') || keys[i].startsWith('$cdc_') || keys[i] === '__webdriver_evaluate') {
          delete window[keys[i]];
        }
      }
    };
    cleanArtifacts();
  } catch (e) {}
})();
"""

# Backwards compatibility alias
STEALTH_JS = ARMORED_STEALTH_JS

PROBE_JS = """
() => {
  const uaData = (typeof navigator.userAgentData !== 'undefined') ? {
    brands: navigator.userAgentData.brands,
    mobile: navigator.userAgentData.mobile,
    platform: navigator.userAgentData.platform,
  } : null;
  return {
    ua: navigator.userAgent,
    webdriver: navigator.webdriver,
    webdriver_proto: Object.getOwnPropertyDescriptor(Navigator.prototype, 'webdriver')?.get,
    plugins: navigator.plugins.length,
    languages: navigator.languages,
    chrome: !!window.chrome,
    hardwareConcurrency: navigator.hardwareConcurrency,
    platform: navigator.platform,
    vendor: navigator.vendor,
    deviceMemory: navigator.deviceMemory,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    uaData: uaData,
    outerWH: [window.outerWidth, window.outerHeight],
  };
}
"""


def _netloc(url: str) -> str:
    """Extract network location/host from a URL string."""
    parsed = urlparse(url)
    if parsed.netloc:
        return parsed.netloc.split(":")[0]
    cleaned = url.replace("http://", "").replace("https://", "").split("/")[0]
    return cleaned.split(":")[0]


def _looks_challenged(text: str) -> bool:
    """Evaluate whether response HTML matches known WAF challenge signatures."""
    if not text:
        return False
    low = text.lower()
    return any(marker in low for marker in CHALLENGE_MARKERS)


def _challenge_type(text: str) -> Optional[str]:
    """Detect specific Cloudflare challenge type from HTML text."""
    if not text:
        return None
    m = re.search(r"cType\s*[:=]\s*['\"]([a-z_]+)['\"]", text)
    if m:
        return m.group(1)
    if "cf-turnstile" in text:
        return "turnstile"
    if "failed to complete security check" in text:
        return "block"
    return None


def request_headers(url: str, user_agent: Optional[str] = None) -> Dict[str, str]:
    """Generate realistic Chrome browser navigation headers."""
    ua = user_agent or DEFAULT_UA
    return {
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br, zstd",
        "Cache-Control": "max-age=0",
        "Connection": "keep-alive",
        "DNT": "1",
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
        "Upgrade-Insecure-Requests": "1",
        "User-Agent": ua,
    }

