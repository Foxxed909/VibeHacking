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

    # --- structured findings register ------------------------------------
    # Every confirmed issue lands in logs/findings.jsonl so lmx, sarif_export
    # and live_dashboard all read one shape. A tool that only prints has no
    # receipt; a tool that records is reportable.

    def _known_finding_keys(self):
        if self._finding_keys is None:
            keys = set()
            try:
                with open(self.findings_file, "r", encoding="utf-8") as handle:
                    for line in handle:
                        line = line.strip()
                        if not line:
                            continue
                        try:
                            item = json.loads(line)
                        except ValueError:
                            continue
                        keys.add((str(item.get("tool", "")),
                                  str(item.get("title", "")),
                                  str(item.get("location", ""))))
            except OSError:
                pass
            self._finding_keys = keys
        return self._finding_keys

    def record_finding(self, title, severity="info", location="", evidence="",
                       recommendation="", cwe="CWE-200", owasp="A05:2021",
                       poc=None, **extra):
        """Append one confirmed finding to the shared JSONL register (deduped)."""
        key = (str(self.name), str(title), str(location))
        if key in self._known_finding_keys():
            self.log(f"Duplicate finding skipped: {title}", "info")
            return None

        item = {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "tool": self.name,
            "version": self.version,
            "title": title,
            "severity": str(severity).lower(),
            "location": location,
            "evidence": evidence,
            "recommendation": recommendation,
            "cwe": cwe,
            "owasp": owasp,
        }
        if poc:
            item["poc"] = poc
        for k, v in extra.items():
            item.setdefault(k, v)
        item = sanitize_data(item)

        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.findings_file)), exist_ok=True)
            with open(self.findings_file, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(item, ensure_ascii=False) + "\n")
        except OSError as exc:
            self.log(f"Could not write finding register: {exc}", "warn")
            return item

        self._known_finding_keys().add(key)
        self.log(f"[FINDING] {severity.upper()}: {title} @ {location}", "hack")
        return item

    # --- shared attack-surface graph --------------------------------------
    # spider / openapi_scout / phantom feed discovered routes in here; the
    # probes (asymmetric_probe, smuggle_probe, hyperion) read them back so a
    # crawl on one run makes the next run sharper.

    SURFACE_DEFAULT = {
        "target": "",
        "endpoints": [],
        "params": [],
        "agent_profile": {},
        "notes": [],
        "updated_at": "",
    }

    def get_surface(self):
        """Read the shared attack-surface graph (safe to call when absent)."""
        surface = dict(self.SURFACE_DEFAULT)
        for key, value in self.SURFACE_DEFAULT.items():
            surface[key] = list(value) if isinstance(value, list) else dict(value) if isinstance(value, dict) else value
        try:
            with open(self.surface_file, "r", encoding="utf-8") as handle:
                loaded = json.load(handle)
            if isinstance(loaded, dict):
                for key, value in loaded.items():
                    if key in surface and isinstance(surface[key], list) and isinstance(value, list):
                        surface[key] = value
                    elif key in surface and isinstance(surface[key], dict) and isinstance(value, dict):
                        surface[key].update(value)
                    else:
                        surface[key] = value
        except (OSError, ValueError):
            pass
        return surface

    def update_surface(self, **updates):
        """Merge new endpoints/params/notes into the shared attack-surface graph."""
        surface = self.get_surface()
        for key, value in updates.items():
            if isinstance(value, (list, tuple)) and isinstance(surface.get(key), list):
                merged = surface[key]
                seen = set(merged)
                for item in value:
                    if item not in seen:
                        merged.append(item)
                        seen.add(item)
            elif isinstance(value, dict) and isinstance(surface.get(key), dict):
                surface[key].update(value)
            elif value is not None:
                surface[key] = value
        surface["updated_at"] = datetime.datetime.now().isoformat(timespec="seconds")

        if not surface.get("target"):
            surface["target"] = str(self.load_session().get("target", ""))
        try:
            os.makedirs(os.path.dirname(os.path.abspath(self.surface_file)), exist_ok=True)
            with open(self.surface_file, "w", encoding="utf-8") as handle:
                json.dump(sanitize_data(surface), handle, indent=2)
            self._surface_cache = surface
        except OSError:
            pass
        return surface

    # --- concurrent probing -----------------------------------------------

    def parallel_requests(self, tasks, max_workers=20):
        """Run request dicts concurrently; returns (task, status, body, headers) per task."""
        from concurrent.futures import ThreadPoolExecutor

        def _one(task):
            if callable(task):
                return task()
            return (task,
                    *self.safe_request(
                        task.get("url", ""),
                        method=task.get("method", "GET"),
                        data=task.get("data"),
                        headers=task.get("headers"),
                        timeout=task.get("timeout", 10),
                    ))

        if not tasks:
            return []
        workers = max(1, min(int(max_workers or 1), len(tasks)))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            return list(pool.map(_one, tasks))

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
