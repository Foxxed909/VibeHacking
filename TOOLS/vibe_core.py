import sys
import urllib.request
import urllib.parse
import ipaddress
import json
import os
import datetime
import time

from privacy_guard import privacy_enabled, privacy_user_agent, sanitize_data, sanitize_text

for stream in (sys.stdout, sys.stderr):
    if hasattr(stream, "reconfigure"):
        stream.reconfigure(encoding="utf-8", errors="replace")

_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read_version():
    """Single source of truth: the root VERSION file. Falls back if absent."""
    try:
        with open(os.path.join(_root, "VERSION"), "r", encoding="utf-8") as f:
            return f.read().strip() or "1.0.0"
    except OSError:
        return "1.0.0"


FRAMEWORK_VERSION = _read_version()

# Tool stem (spaces, not underscores) -> default CWE / OWASP mapping.
# sarif_export falls back to CWE-200 / A05:2021 for anything not listed, so
# this only needs to cover the tools whose weakness class is known.
DEFAULT_TOOL_TAXONOMY = {
    "ash": {"cwe": "CWE-200", "owasp": "A01:2021-Broken Access Control"},
    "spider": {"cwe": "CWE-200", "owasp": "A01:2021-Broken Access Control"},
    "ghost": {"cwe": "CWE-538", "owasp": "A01:2021-Broken Access Control"},
    "api finder": {"cwe": "CWE-200", "owasp": "A01:2021-Broken Access Control"},
    "api check": {"cwe": "CWE-200", "owasp": "A05:2021-Security Misconfiguration"},
    "openapi scout": {"cwe": "CWE-200", "owasp": "API9:2023-Improper Inventory Management"},
    "cloud scout": {"cwe": "CWE-284", "owasp": "A05:2021-Security Misconfiguration"},
    "vibe headers": {"cwe": "CWE-693", "owasp": "A05:2021-Security Misconfiguration"},
    "corscan": {"cwe": "CWE-942", "owasp": "A05:2021-Security Misconfiguration"},
    "phantom": {"cwe": "CWE-1004", "owasp": "A02:2021-Cryptographic Failures"},
    "header inject": {"cwe": "CWE-644", "owasp": "A03:2021-Injection"},
    "smuggle probe": {"cwe": "CWE-525", "owasp": "A05:2021-Security Misconfiguration"},
    "waf evade": {"cwe": "CWE-693", "owasp": "A05:2021-Security Misconfiguration"},
    "bot breaker": {"cwe": "CWE-693", "owasp": "A05:2021-Security Misconfiguration"},
    "nextjs rsc audit": {"cwe": "CWE-288", "owasp": "A01:2021-Broken Access Control"},
    "leep": {"cwe": "CWE-287", "owasp": "A07:2021-Identification and Authentication Failures"},
    "aukdoc": {"cwe": "CWE-285", "owasp": "A01:2021-Broken Access Control"},
    "jwt forge": {"cwe": "CWE-347", "owasp": "A02:2021-Cryptographic Failures"},
    "axios": {"cwe": "CWE-639", "owasp": "A01:2021-Broken Access Control"},
    "random roll": {"cwe": "CWE-521", "owasp": "A07:2021-Identification and Authentication Failures"},
    "authdoc": {"cwe": "CWE-20", "owasp": "A03:2021-Injection"},
    "fuzz vibe": {"cwe": "CWE-20", "owasp": "A03:2021-Injection"},
    "biz logic": {"cwe": "CWE-840", "owasp": "A04:2021-Insecure Design"},
    "redirect": {"cwe": "CWE-601", "owasp": "A01:2021-Broken Access Control"},
    "traversal sniper": {"cwe": "CWE-22", "owasp": "A01:2021-Broken Access Control"},
    "ssrf probe": {"cwe": "CWE-918", "owasp": "A10:2021-Server-Side Request Forgery"},
    "ssrf cloud": {"cwe": "CWE-918", "owasp": "A10:2021-Server-Side Request Forgery"},
    "prompt injector": {"cwe": "CWE-77", "owasp": "LLM01:2025-Prompt Injection"},
    "timebomb": {"cwe": "CWE-208", "owasp": "A02:2021-Cryptographic Failures"},
    "blind sqli": {"cwe": "CWE-89", "owasp": "A03:2021-Injection"},
    "ssti": {"cwe": "CWE-1336", "owasp": "A03:2021-Injection"},
    "nosqli": {"cwe": "CWE-943", "owasp": "A03:2021-Injection"},
    "deserial": {"cwe": "CWE-502", "owasp": "A08:2021-Software and Data Integrity Failures"},
    "graphql raider": {"cwe": "CWE-770", "owasp": "API4:2023-Unrestricted Resource Consumption"},
    "racer": {"cwe": "CWE-362", "owasp": "A04:2021-Insecure Design"},
    "race register": {"cwe": "CWE-362", "owasp": "A04:2021-Insecure Design"},
    "asymmetric probe": {"cwe": "CWE-770", "owasp": "API4:2023-Unrestricted Resource Consumption"},
    "credit drain": {"cwe": "CWE-770", "owasp": "API4:2023-Unrestricted Resource Consumption"},
    "env probe": {"cwe": "CWE-209", "owasp": "A05:2021-Security Misconfiguration"},
    "key stealer": {"cwe": "CWE-798", "owasp": "A07:2021-Identification and Authentication Failures"},
    "deep extract": {"cwe": "CWE-798", "owasp": "A07:2021-Identification and Authentication Failures"},
    "senoria": {"cwe": "CWE-798", "owasp": "A07:2021-Identification and Authentication Failures"},
    "mcp probe": {"cwe": "CWE-306", "owasp": "A07:2021-Identification and Authentication Failures"},
    "oauth abuse": {"cwe": "CWE-601", "owasp": "A01:2021-Broken Access Control"},
    "smuggler": {"cwe": "CWE-444", "owasp": "A03:2021-Injection"},
    "exploit final": {"cwe": "CWE-79", "owasp": "A03:2021-Injection"},
    "exploit vault": {"cwe": "CWE-79", "owasp": "A03:2021-Injection"},
    "poc gen": {"cwe": "CWE-79", "owasp": "A03:2021-Injection"},
    "vuln chain": {"cwe": "CWE-200", "owasp": "A01:2021-Broken Access Control"},
}

DEFAULT_TARGET_BASE = (
    os.environ.get("VIBE_BASE_URL") or "http://127.0.0.1:3456"
).rstrip("/")

LOCAL_HOST_LITERALS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def normalize_host(raw):
    host = (raw or "").strip()
    if not host or host.startswith("#") or any(ch in host for ch in "*?"):
        return ""
    if "://" in host:
        try:
            host = urllib.parse.urlparse(host).hostname or ""
        except ValueError:
            return ""
    host = host.split("/")[0].strip().lower()
    if "@" in host:
        host = host.split("@")[-1]
    if host.count(":") == 1:
        host = host.split(":")[0]
    return host


def is_local_or_private(host):
    host = (host or "").strip().lower().strip("[]")
    if not host:
        return False
    if host in LOCAL_HOST_LITERALS:
        return True
    if host.endswith(".localhost") or host.endswith(".internal"):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return not ip.is_global


LOCKED_MANIFEST = os.path.join(_root, "vb", "locked", "manifest.json")


def locked_tools(manifest_path=None):
    path = manifest_path or LOCKED_MANIFEST
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {}
    locked = data.get("locked_tools") or {}
    return {name: (meta or {}).get("reason", "high-impact authorized-testing tool")
            for name, meta in locked.items()}


def _locked_gate(names, reasons=None, assume_yes=False, log_path=None):
    names = [n for n in names if n]
    reasons = reasons or {}

    def _log(allowed, detail):
        if not log_path:
            return
        try:
            os.makedirs(os.path.dirname(log_path), exist_ok=True)
            stamp = time.strftime("%Y-%m-%d %H:%M:%S")
            with open(log_path, "a", encoding="utf-8") as handle:
                handle.write(f"{stamp}\ttools={','.join(names)}\t"
                             f"allowed={str(allowed).lower()}\tdetail={detail}\n")
        except OSError:
            pass

    if not names:
        return set()

    phrase = "I OWN THIS TARGET"
    if assume_yes:
        _log(True, "flag")
        return set(names)
    if os.environ.get("VIBE_LOCKED_ACK") == phrase:
        _log(True, "env_ack")
        return set(names)

    if not sys.stdin.isatty():
        print(f"[-] {len(names)} locked tool(s) requested in a non-interactive session.")
        print(f"    Re-run with an explicit opt-in (--allow-locked / "
              f"VIBE_LOCKED_ACK='{phrase}') on a target you own.")
        _log(False, "non_interactive")
        return set()

    print("=" * 64)
    print("LOCKED AUTHORIZED-ONLY TOOL" + ("S" if len(names) > 1 else ""))
    for name in names:
        print(f"Tool   : {name}")
        print(f"Reason : {reasons.get(name, 'high-impact authorized-testing tool')}")
    print("Run these only on systems you own or have written permission to test.")
    print("=" * 64)
    sys.stdout.flush()
    try:
        answer = input(f"Type '{phrase}' to proceed, anything else to skip: ")
    except (EOFError, KeyboardInterrupt):
        _log(False, "aborted")
        return set()
    allowed = answer.strip() == phrase
    _log(allowed, "typed_confirmation" if allowed else "declined")
    return set(names) if allowed else set()


def confirm_locked_tool(tool, reason="", assume_yes=False, log_path=None):
    return tool in _locked_gate([tool], {tool: reason}, assume_yes=assume_yes,
                                log_path=log_path)


def confirm_locked_tools(tools, reasons=None, assume_yes=False, log_path=None):
    return _locked_gate(list(tools), reasons, assume_yes=assume_yes, log_path=log_path)


def _canonical_header(name):
    if not isinstance(name, str) or not name or not name.islower():
        return name
    return "-".join(part.capitalize() for part in name.split("-"))


def _cookies_to_header(cookies):
    if isinstance(cookies, str):
        return cookies
    if isinstance(cookies, (list, tuple)):
        parts = [f"{c.get('name')}={c.get('value')}" for c in cookies
                 if isinstance(c, dict) and c.get("name")]
        return "; ".join(parts)
    return ""


def auth_context():
    ctx = {}
    path = os.environ.get("VIBE_AUTH_FILE")
    if path and os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                ctx = json.load(f)
        except (OSError, ValueError):
            ctx = {}
    cookie = (os.environ.get("VIBE_COOKIE")
              or ctx.get("cookie")
              or _cookies_to_header(ctx.get("cookies")))
    ua = os.environ.get("VIBE_UA") or ctx.get("user_agent") or ""
    extra = dict(ctx.get("headers") or {})
    env_hdr = os.environ.get("VIBE_HEADERS")
    if env_hdr:
        try:
            extra.update(json.loads(env_hdr))
        except ValueError:
            pass
    return cookie, ua, extra


def auth_headers():
    cookie, ua, extra = auth_context()
    headers = dict(extra)
    if cookie:
        headers["Cookie"] = cookie
    if ua:
        headers["User-Agent"] = ua
    return headers


def auth_active():
    cookie, ua, extra = auth_context()
    return bool(cookie or extra)


class _AuthHandler(urllib.request.BaseHandler):
    handler_order = 900

    def _apply(self, req):
        cookie, ua, extra = auth_context()
        if cookie and not req.has_header("Cookie"):
            req.add_unredirected_header("Cookie", cookie)
        if ua:
            try:
                req.remove_header("User-agent")
            except (AttributeError, KeyError):
                pass
            req.add_unredirected_header("User-agent", ua)
        for key, value in extra.items():
            req.add_unredirected_header(_canonical_header(key), value)
        return req

    def http_request(self, req):
        return self._apply(req)

    https_request = http_request


AuthHandler = _AuthHandler
urllib.request.install_opener(urllib.request.build_opener(_AuthHandler))


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Surfaces 3xx responses as-is instead of chasing them."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_NO_REDIRECT_OPENER = None


def _opener_no_redirect():
    """Lazily built opener that returns the raw 3xx instead of following it."""
    global _NO_REDIRECT_OPENER
    if _NO_REDIRECT_OPENER is None:
        _NO_REDIRECT_OPENER = urllib.request.build_opener(_NoRedirectHandler, _AuthHandler)
    return _NO_REDIRECT_OPENER.open


class _CaseInsensitiveHeaders(dict):
    def __init__(self, source=None):
        super().__init__()
        self._lower = {}
        if source is not None:
            items = source.items() if hasattr(source, "items") else source
            for key, value in items:
                self[key] = value

    def __setitem__(self, key, value):
        super().__setitem__(key, value)
        if isinstance(key, str):
            self._lower[key.lower()] = value

    def __getitem__(self, key):
        if isinstance(key, str) and key.lower() in self._lower:
            return self._lower[key.lower()]
        return super().__getitem__(key)

    def get(self, key, default=None):
        if isinstance(key, str):
            return self._lower.get(key.lower(), default)
        return super().get(key, default)

    def __contains__(self, key):
        if isinstance(key, str):
            return key.lower() in self._lower
        return super().__contains__(key)


class VibeTool:
    def __init__(self, name, description):
        self.name = name
        self.description = description
        self.version = FRAMEWORK_VERSION
        self.session_file = os.environ.get("VIBE_SESSION_FILE") or os.path.join(_root, "vibe_session.json")
        self.log_dir = os.environ.get("VIBE_LOG_DIR") or os.path.join(_root, "logs")
        # Shared registers read by lmx (report), sarif_export and live_dashboard.
        self.findings_file = (os.environ.get("VIBE_FINDINGS_FILE")
                              or os.path.join(self.log_dir, "findings.jsonl"))
        self.surface_file = (os.environ.get("VIBE_SURFACE_FILE")
                             or os.path.join(self.log_dir, "attack_surface.json"))
        self.poc_file = (os.environ.get("VIBE_POC_FILE")
                         or os.path.join(self.log_dir, "pocs.json"))
        self._finding_keys = None
        self._surface_cache = None

        try:
            if not os.path.exists(self.log_dir):
                os.makedirs(self.log_dir)
        except OSError:
            pass
        session_dir = os.path.dirname(os.path.abspath(self.session_file))
        if session_dir:
            try:
                if not os.path.exists(session_dir):
                    os.makedirs(session_dir)
            except OSError:
                pass

    def log(self, message, type="info"):
        prefix = {
            "info": "[*]",
            "warn": "[\U0001f7e1 WARN]",
            "crit": "[\U0001f534 CRITICAL]",
            "pass": "[\U0001f7e2 PASS]",
            "fail": "[-] FAIL",
            "hack": "[\U0001f525 HACK]"
        }.get(type, "[*]")

        timestamp = datetime.datetime.now().strftime("%H:%M:%S")
        safe_message = sanitize_text(message)
        formatted_msg = f"[{timestamp}] {prefix} {safe_message}"
        try:
            print(formatted_msg)
            sys.stdout.flush()
        except (BrokenPipeError, ValueError):
            pass

        filename = f"{self.name.lower()}_session.log"
        try:
            os.makedirs(self.log_dir, exist_ok=True)
            with open(os.path.join(self.log_dir, filename), "a", encoding="utf-8") as f:
                f.write(formatted_msg + "\n")
        except OSError:
            pass

    def record_finding(self, title, severity="medium", location="", evidence="",
                       recommendation="", cwe="", owasp="", _from_log=False):
        """Append a structured finding using the configured privacy policy."""
        level = str(severity).strip().lower()
        if level not in ("critical", "high", "medium", "low", "info"):
            level = "medium"
        session = self.load_session()
        target = location or (session.get("target", "") if isinstance(session, dict) else "")
        entry = sanitize_data({
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            "tool": str(self.name),
            "title": str(title),
            "severity": level,
            "location": str(target),
            "evidence": str(evidence or ""),
            "recommendation": str(recommendation or ""),
            "cwe": str(cwe or "unclassified"),
            "owasp": str(owasp or "unclassified"),
            "auto_captured": bool(_from_log),
        })
        path = os.environ.get("VIBE_FINDINGS_FILE") or os.path.join(self.log_dir, "findings.jsonl")
        try:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            with open(path, "a", encoding="utf-8") as output:
                output.write(json.dumps(entry) + "\n")
        except OSError:
            pass
        return entry

    def banner(self):
        print("================================")
        print(f" \U0001f6e1\ufe0f {self.name.upper()} v{self.version}")
        print(f" {self.description}")
        print("================================")
        sys.stdout.flush()

    def save_session(self, data):
        try:
            with open(self.session_file, 'w', encoding='utf-8') as f:
                json.dump(sanitize_data(data), f, indent=4)
        except OSError:
            pass

    def load_session(self):
        if os.path.exists(self.session_file):
            try:
                with open(self.session_file, 'r', encoding='utf-8') as f:
                    return json.load(f)
            except (json.JSONDecodeError, OSError):
                return {}
        return {}

    @staticmethod
    def _surface_summary(session):
        """Return only non-sensitive observation counts, never reusable values."""
        if not isinstance(session, dict):
            return {}
        summary = session.get("surface_summary")
        if not isinstance(summary, dict):
            return {}
        keys = ("endpoint_count", "form_count", "jwt_count", "tech_count")
        return {key: summary[key] for key in keys
                if type(summary.get(key)) is int and summary[key] >= 0}

    def get_surface(self):
        """Read observation counts; fall back to a legacy read-only surface map.

        Counts are the only thing VibeTool persists itself. The legacy fallback
        exists so an older session file still reads instead of crashing a probe;
        it is never written back and never refreshed with new values.
        """
        session = self.load_session()
        summary = self._surface_summary(session)
        if summary:
            return summary
        legacy = session.get("surface") if isinstance(session, dict) else None
        return legacy if isinstance(legacy, dict) else {}

    def update_surface(self, endpoints=None, forms=None, jwt_tokens=None, tech=None, **ignored):
        """Record observation counts; never persist routes, tokens or profiles.

        Extra keyword arguments are accepted for older call sites and discarded
        on purpose -- anything reusable belongs in the target, not the session.
        """
        session = self.load_session()
        if not isinstance(session, dict):
            session = {}
        summary = self._surface_summary(session)
        for key, values in (("endpoint_count", endpoints), ("form_count", forms),
                            ("jwt_count", jwt_tokens), ("tech_count", tech)):
            if isinstance(values, (list, tuple, set, frozenset)):
                summary[key] = len(values)
        session.pop("surface", None)
        session["surface_summary"] = summary
        self.save_session(session)


    def baseline_probe(self, base_url, timeout=5):
        """Token-probe baseline: fires a random path, returns dict(catch_all, length, body, url, status)."""
        token = "vibe-baseline-%s" % datetime.datetime.now().strftime("%H%M%S%f")
        url = base_url.rstrip("/") + "/" + token
        status, body, _ = self.safe_request(url, method="GET")
        body = body or ""
        return {
            "url": url,
            "status": status,
            "length": len(body),
            "body": body,
            "catch_all": status == 200,
        }

    def is_catch_all(self, base_url):
        return self.baseline_probe(base_url).get("catch_all", False)

    @staticmethod
    def matches_baseline(body, baseline):
        if not baseline:
            return False
        return (body or "") == baseline.get("body", "")

    # --- soft-404 calibration & WAF challenge detection -------------------
    # Tools (openapi_scout, nextjs_rsc_audit, ...) gate every 200 on these so
    # an SPA catch-all shell never reads as an exposed route.

    WAF_CHALLENGE_MARKERS = (
        "just a moment...", "verifying you are human", "attention required",
        "checking your browser", "enable javascript and cookies to continue",
        "cf_chl", "__cf_chl", "challenge-platform", "cdn-cgi/challenge-platform",
        "are you a robot", "unusual traffic",
    )

    def calibrate_soft_404(self, base_url):
        """Probe root + a nonsense control path once and cache the fingerprint."""
        root_status, root_body, ctrl_status, ctrl_body = baseline_probe(self, base_url)
        self._soft_404_root_status = root_status
        self._soft_404_root_body = root_body
        self._soft_404_ctrl_status = ctrl_status
        self._soft_404_ctrl_body = ctrl_body
        shell = _norm_body(root_body)
        ctrl = _norm_body(ctrl_body)
        self._soft_404_catch_all = bool(
            ctrl_status == 200 and ctrl
            and (ctrl == shell or looks_like_html_shell(ctrl))
        )
        if self._soft_404_catch_all:
            self.log("SPA / catch-all detected (control path returns the app shell) — "
                     "HTTP 200 alone will NOT count as exposure.", "warn")
        return self._soft_404_catch_all

    def is_soft_404(self, status, body):
        """True if a response is really 'this route does not exist'."""
        if status in (404, 410):
            return True
        if status != 200:
            return False
        return is_catch_all(
            getattr(self, "_soft_404_root_body", "") or "",
            getattr(self, "_soft_404_ctrl_body", "") or "",
            body or "",
        )

    def is_waf_challenge(self, status, body, headers=None):
        """True if the response is an anti-bot interstitial, not real content."""
        hdrs = headers or {}

        def _h(name):
            try:
                return str(hdrs.get(name) or "").lower()
            except (AttributeError, TypeError):
                return ""

        if _h("cf-mitigated") == "challenge":
            return True
        if _h("x-vercel-mitigated"):
            return True
        if _h("x-amzn-waf-action") in ("challenge", "captcha", "block"):
            return True
        if status in (403, 429, 503):
            low = (body or "").lower()
            if any(marker in low for marker in self.WAF_CHALLENGE_MARKERS):
                return True
        return False

    def safe_request(self, url, method='GET', data=None, headers=None, timeout=10,
                     follow_redirects=True):
        if headers is None:
            headers = {}
        else:
            headers = dict(headers)

        if privacy_enabled():
            headers['User-Agent'] = privacy_user_agent(self.name)
            headers.setdefault('DNT', '1')
            headers.setdefault('Sec-GPC', '1')
        else:
            headers['User-Agent'] = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        headers['Accept'] = 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8'

        _cookie, _ua, _extra = auth_context()
        if _cookie:
            headers.setdefault('Cookie', _cookie)
        if _ua:
            headers['User-Agent'] = _ua
        for _k, _v in _extra.items():
            headers.setdefault(_k, _v)

        try:
            body = json.dumps(data).encode('utf-8') if data else None
            if body and 'Content-Type' not in headers:
                headers['Content-Type'] = 'application/json'

            req = urllib.request.Request(url, method=method, data=body, headers=headers)
            opener = urllib.request.urlopen if follow_redirects else _opener_no_redirect()
            with opener(req, timeout=timeout or 10) as response:
                return response.getcode(), response.read().decode('utf-8', errors='ignore'), _CaseInsensitiveHeaders(response.info())
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode('utf-8', errors='ignore'), _CaseInsensitiveHeaders(e.headers)
        except Exception as e:
            return 0, str(e), {}


# ---------------------------------------------------------------------------
# Module-level baseline API — smarter body-comparison for SPA catch-all gating.
# Used by ghost, api_finder, ash. Returns (root_status, root_body, ctrl_status, ctrl_body).
# ---------------------------------------------------------------------------

def _norm_body(content: str) -> str:
    if not content:
        return ""
    return " ".join(content.split())[:4000]


def baseline_probe(tool: "VibeTool", base_url: str):
    """Module-level baseline: fetches root + nonsense control path.
    Returns (root_status, root_body, ctrl_status, ctrl_body)."""
    base = base_url.rstrip("/")
    root_status, root_body, _ = tool.safe_request(base + "/", method="GET")
    ctrl_status, ctrl_body, _ = tool.safe_request(
        base + "/__vibe_baseline_control_9f3a2c1e__", method="GET"
    )
    return root_status, root_body or "", ctrl_status, ctrl_body or ""


def is_catch_all(root_body: str, control_body: str, candidate_body: str) -> bool:
    """True if candidate_body looks like a catch-all SPA shell response."""
    r = _norm_body(root_body)
    c = _norm_body(control_body)
    x = _norm_body(candidate_body)
    if not x:
        return False
    if c and x == c:
        return True
    if r and x == r and ("<!doctype html" in x.lower() or "<html" in x.lower()):
        return True
    if r and ("<!doctype html" in r.lower() or "<html" in r.lower()):
        if x.startswith(r[:200]) or r.startswith(x[:200]):
            return True
    return False


def matches_baseline(candidate_body: str, root_body: str, control_body: str) -> bool:
    """True if candidate_body matches the catch-all baseline."""
    return is_catch_all(root_body, control_body, candidate_body)


def looks_like_html_shell(content: str) -> bool:
    """True if content looks like a minimal HTML shell (SPA entry point)."""
    if not content:
        return False
    low = content[:500].lower()
    return "<!doctype html" in low or ("<html" in low and "<head" in low)
