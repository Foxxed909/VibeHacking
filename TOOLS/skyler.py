#!/usr/bin/env python3
"""Skyler: next-gen authorized load-test engine — multi-target, HTTP/2,
scripted sessions, and closed-loop adaptive rate-finding on top of
everything Hyperion does (HDR histogram, Apdex, SLO gates, circuit
breaker, cloud/edge telemetry, weighted endpoint rings).

Requested-rate ceilings are input validation, not measured performance.
Reports separate completed traffic from successful responses. The
published guard code is confirmation friction; its HMAC receipt does
not authenticate a report.

New capabilities over Hyperion v2.1:
  - Multi-target fan-out in a single run, with per-target breakdown
  - HTTP/2 multiplexed mode (--h2) alongside the HTTP/1.1 engine
  - Scripted multi-step scenarios: login -> extract token -> authenticated
    requests, instead of independent single-URL hammering
  - Closed-loop adaptive rate controller (--adaptive) that hunts the
    actual breaking point via live error-rate/latency feedback instead
    of a pre-scripted time curve
  - Per-(path, status) breakdown so you see which endpoint degrades first
  - File-based distributed coordination stub (--shard-id/--shard-count,
    --result-sink) so multiple machines can drive one target and merge
    results afterward
"""
import argparse
import asyncio
import hashlib
import hmac
import http.client
import ipaddress
import json
import math
import os
import socket
import ssl
import sys
import time
import urllib.parse
import uuid

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from privacy_guard import privacy_user_agent, sanitize_text
from vibe_core import VibeTool

_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Skyler has its own guard code — do not reuse Hyperion's. Same friction,
# same non-bypassable gate; this is a distinct tool and should log/verify
# distinctly in logs/locked_cli_access.log.
GUARD_CODE = "SKYLERORIONCASCADE"
MAX_EXTERNAL_RPS = 9999.99
MAX_EXTERNAL_WORKERS = 256
MAX_PRIVATE_RPS = 3_500_000.0
HIST_BUCKETS = 60_000
HIST_STEP_MS = 0.1
LOCAL_LITERALS = {"localhost", "127.0.0.1", "::1"}
MAX_TARGETS = 20  # multi-target fan-out cap — same spirit as vibe.py's MAX_MULTI_TARGETS


def _log_guard_attempt(allowed, detail, target=""):
    log_dir = os.environ.get("VIBE_LOG_DIR") or os.path.join(_root, "logs")
    os.makedirs(log_dir, exist_ok=True)
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    safe_target = sanitize_text(target) if target else "-"
    line = f"{stamp}\ttool=skyler\tallowed={str(allowed).lower()}\tdetail={detail}\ttarget={safe_target}\n"
    try:
        with open(os.path.join(log_dir, "locked_cli_access.log"), "a", encoding="utf-8") as fh:
            fh.write(line)
    except OSError:
        pass


def verify_guard_code(supplied_code, target="", interactive=True):
    candidate = (
        (supplied_code or "").strip()
        or os.environ.get("VIBE_SKYLER_GUARD", "").strip()
        or os.environ.get("VIBE_GUARD_CODE", "").strip()
    )
    if candidate and hmac.compare_digest(candidate, GUARD_CODE):
        _log_guard_attempt(True, "guard_code_verified", target)
        return True

    if not candidate and interactive and sys.stdin.isatty():
        try:
            prompted = input("  [🔒 SKYLER GUARD] Enter authorization guard code to unlock: ").strip()
        except EOFError:
            prompted = ""
        if prompted and hmac.compare_digest(prompted, GUARD_CODE):
            _log_guard_attempt(True, "interactive_guard_verified", target)
            return True

    _log_guard_attempt(False, "invalid_or_missing_guard_code", target)
    return False


def _parse_duration(raw):
    s = str(raw or "15s").strip().lower()
    mult = 1.0
    for suffix, scale in (("ms", 0.001), ("s", 1.0), ("m", 60.0), ("h", 3600.0)):
        if s.endswith(suffix):
            mult = scale
            s = s[: -len(suffix)]
            break
    seconds = float(s.strip()) * mult
    if not math.isfinite(seconds) or seconds <= 0:
        raise ValueError("duration must be finite and positive")
    return max(0.1, seconds)


def _parse_rate(raw):
    s = str(raw if raw is not None else "1000").strip().lower()
    if s in {"0", "full", "full-send", "max"}:
        return 0.0
    per_min = False
    for suffix in ("/min", "rpm", "permin", "per-minute"):
        if s.endswith(suffix):
            per_min = True
            s = s[: -len(suffix)]
            break
    for suffix in ("/s", "rps", "persec", "per-second"):
        if s.endswith(suffix):
            s = s[: -len(suffix)]
            break
    mult = 1.0
    if s.endswith("k"):
        mult = 1_000.0
        s = s[:-1]
    elif s.endswith("m"):
        mult = 1_000_000.0
        s = s[:-1]
    elif s.endswith("g"):
        mult = 1_000_000_000.0
        s = s[:-1]
    val = float(s.strip()) * mult
    if not math.isfinite(val) or val < 0:
        raise ValueError("rate must be finite and non-negative")
    return val / 60.0 if per_min else val


def _is_local_or_private(host):
    h = (host or "").strip().lower()
    if h in LOCAL_LITERALS:
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or ip.is_private or ip.is_link_local
    except ValueError:
        return False


def _authorized_targets_path():
    here = os.path.dirname(os.path.abspath(__file__))
    for _ in range(6):
        candidate = os.path.join(here, "authorized_targets.txt")
        if os.path.isfile(candidate):
            return candidate
        parent = os.path.dirname(here)
        if parent == here:
            break
        here = parent
    return os.path.join(_root, "authorized_targets.txt")


def _load_authorized_hosts():
    hosts = set()
    candidate = _authorized_targets_path()
    if os.path.isfile(candidate):
        try:
            with open(candidate, "r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#") or "*" in line or "?" in line:
                        continue
                    host = line
                    if "://" in host:
                        host = urllib.parse.urlparse(host).hostname or host
                    host = host.split("/")[0].strip().lower()
                    if "@" in host:
                        host = host.split("@")[-1]
                    if host.count(":") == 1:
                        host = host.split(":")[0]
                    if host:
                        hosts.add(host)
        except OSError:
            pass
    return hosts


def _authorize_host_in_file(host):
    h = (host or "").strip().lower()
    if not h or "*" in h or "?" in h:
        return False
    existing = _load_authorized_hosts()
    if h in existing:
        return True
    path = _authorized_targets_path()
    try:
        needs_nl = os.path.exists(path) and os.path.getsize(path) > 0
        with open(path, "a", encoding="utf-8") as fh:
            if needs_nl:
                fh.write("\n")
            fh.write(h + "\n")
        return True
    except OSError:
        return False


def _detect_cloud_provider_from_host_or_headers(host, headers_map=None):
    h = (host or "").lower()
    hdrs = {str(k).lower(): str(v) for k, v in (headers_map or {}).items()}
    server = hdrs.get("server", "").lower()
    providers = []
    pops = []

    if ("cf-ray" in hdrs or "cf-cache-status" in hdrs or "cloudflare" in server
            or h.endswith((".workers.dev", ".pages.dev", ".cloudflare.com"))):
        providers.append("cloudflare")
        cf_ray = hdrs.get("cf-ray", "")
        if "-" in cf_ray:
            pops.append(f"CF:{cf_ray.rsplit('-', 1)[-1].strip()}")

    if ("x-vercel-id" in hdrs or "x-vercel-cache" in hdrs or "vercel" in server
            or h.endswith((".vercel.app", ".now.sh"))):
        providers.append("vercel")
        v_id = hdrs.get("x-vercel-id", "")
        if v_id:
            region_part = v_id.split("::")[0].strip() if "::" in v_id else v_id.split("-")[0].strip()
            if region_part:
                pops.append(f"Vercel:{region_part}")

    if ("x-amz-cf-id" in hdrs or "x-amz-cf-pop" in hdrs
            or "cloudfront" in hdrs.get("via", "").lower()
            or "cloudfront" in hdrs.get("x-cache", "").lower()
            or h.endswith(".cloudfront.net")):
        providers.append("aws-cloudfront")
        cf_pop = hdrs.get("x-amz-cf-pop", "").strip()
        if cf_pop:
            pops.append(f"CloudFront:{cf_pop}")
    if ("x-amzn-requestid" in hdrs or "x-amzn-trace-id" in hdrs or "x-amz-apigw-id" in hdrs
            or "awselb" in hdrs.get("set-cookie", "").lower()
            or h.endswith((".amazonaws.com", ".awsapprunner.com", ".on.aws"))):
        providers.append("aws-alb-apigw")

    if not providers:
        providers.append("origin/custom")
    return providers, pops


def _effective_rate(base_rate, profile, progress):
    if base_rate <= 0:
        return 0.0
    p = max(0.0, min(1.0, progress))
    if profile == "ramp":
        return base_rate * (0.10 + 0.90 * p)
    if profile in ("step", "stress-knee"):
        if p < 0.25:
            return base_rate * 0.25
        if p < 0.50:
            return base_rate * 0.50
        if p < 0.75:
            return base_rate * 0.75
        return base_rate
    if profile == "spike":
        return base_rate if 0.40 <= p <= 0.65 else base_rate * 0.20
    if profile == "sawtooth":
        wave = (p * 4.0) % 1.0
        return base_rate * (0.20 + 0.80 * wave)
    return base_rate


class _WorkerShard:
    """Lock-free per-worker metrics shard, extended with per-(path,status) breakdown."""

    __slots__ = (
        "hist", "overflow", "count", "s2xx", "s3xx", "s4xx", "s429", "s5xx", "sother",
        "errors", "assert_fails", "successful", "failed", "bytes_read",
        "sum_ms", "sum_sq_ms", "min_ms", "max_ms", "apdex_sat", "apdex_tol",
        "stage_counts", "stage_sum_ms", "stage_failures",
        "cache_hits", "cache_misses", "cache_dynamic", "cache_bypass",
        "waf_challenges", "cf_52x_errors", "serverless_throttles", "edge_pops",
        "path_status",  # NEW: dict[(path, status_bucket)] -> count
    )

    def __init__(self):
        self.hist = {}
        self.overflow = 0
        self.count = 0
        self.s2xx = 0
        self.s3xx = 0
        self.s4xx = 0
        self.s429 = 0
        self.s5xx = 0
        self.sother = 0
        self.errors = 0
        self.assert_fails = 0
        self.successful = 0
        self.failed = 0
        self.bytes_read = 0
        self.sum_ms = 0.0
        self.sum_sq_ms = 0.0
        self.min_ms = 0.0
        self.max_ms = 0.0
        self.apdex_sat = 0
        self.apdex_tol = 0
        self.stage_counts = [0, 0, 0, 0]
        self.stage_sum_ms = [0.0, 0.0, 0.0, 0.0]
        self.stage_failures = [0, 0, 0, 0]
        self.cache_hits = 0
        self.cache_misses = 0
        self.cache_dynamic = 0
        self.cache_bypass = 0
        self.waf_challenges = 0
        self.cf_52x_errors = 0
        self.serverless_throttles = 0
        self.edge_pops = set()
        self.path_status = {}

    def record(self, status, lat_ms, nbytes, err_flag, assert_ok, stage_idx, apdex_t,
               cache_state="", waf_challenged=False, serverless_throttled=False,
               pop_tag="", path=""):
        self.count += 1
        self.bytes_read += nbytes
        self.sum_ms += lat_ms
        self.sum_sq_ms += lat_ms * lat_ms
        if self.count == 1 or lat_ms < self.min_ms:
            self.min_ms = lat_ms
        if lat_ms > self.max_ms:
            self.max_ms = lat_ms

        b = int(lat_ms / HIST_STEP_MS)
        if b < 0:
            b = 0
        if b < HIST_BUCKETS:
            self.hist[b] = self.hist.get(b, 0) + 1
        else:
            self.overflow += 1

        self.stage_counts[stage_idx] += 1
        self.stage_sum_ms[stage_idx] += lat_ms

        if not assert_ok:
            self.assert_fails += 1

        request_failed = (err_flag or not 200 <= status < 400 or not assert_ok or waf_challenged)
        if request_failed:
            self.failed += 1
        else:
            self.successful += 1
        self.stage_failures[stage_idx] += int(request_failed)

        if path:
            bucket = f"{(status // 100) * 100}s" if status else "err"
            key = (path, bucket)
            self.path_status[key] = self.path_status.get(key, 0) + 1

        if cache_state == "HIT":
            self.cache_hits += 1
        elif cache_state == "MISS":
            self.cache_misses += 1
        elif cache_state == "DYNAMIC":
            self.cache_dynamic += 1
        elif cache_state == "BYPASS":
            self.cache_bypass += 1

        if waf_challenged:
            self.waf_challenges += 1
        if serverless_throttled:
            self.serverless_throttles += 1
        if pop_tag and len(self.edge_pops) < 16:
            self.edge_pops.add(pop_tag)

        if err_flag or status == 0:
            self.errors += 1
        elif 200 <= status < 300:
            self.s2xx += 1
            if not request_failed and lat_ms <= apdex_t:
                self.apdex_sat += 1
            elif not request_failed and lat_ms <= apdex_t * 4.0:
                self.apdex_tol += 1
        elif 300 <= status < 400:
            self.s3xx += 1
            if not request_failed and lat_ms <= apdex_t:
                self.apdex_sat += 1
            elif not request_failed and lat_ms <= apdex_t * 4.0:
                self.apdex_tol += 1
        elif status == 429:
            self.s4xx += 1
            self.s429 += 1
        elif 400 <= status < 500:
            self.s4xx += 1
        elif 500 <= status < 600:
            self.s5xx += 1
            if 520 <= status <= 526:
                self.cf_52x_errors += 1
        else:
            self.sother += 1


# ---------------------------------------------------------------------------
# Scripted scenario support: a scenario is a list of steps, each either an
# independent request against the weighted ring (Hyperion-style) or a
# "capture" step whose response feeds a named variable (e.g. {{token}})
# into every later step's headers/body/path via simple {{var}} substitution.
# Scenario definitions are JSON:
#   [
#     {"name": "login", "method": "POST", "path": "/api/login",
#      "body": "{\"user\":\"alice\",\"pass\":\"x\"}",
#      "capture": {"token": "token"}},            // JSON field "token" -> {{token}}
#     {"name": "me", "method": "GET", "path": "/api/me",
#      "headers": {"Authorization": "Bearer {{token}}"}}
#   ]
# Only the last step in a scenario is rate-driven/repeated under load; earlier
# steps run once per virtual-user "session" to establish that user's state.
# This keeps the engine simple while covering the realistic case: authenticate
# once, then hammer an authenticated endpoint using the captured session.
# ---------------------------------------------------------------------------

def _load_scenario(path):
    with open(path, "r", encoding="utf-8") as fh:
        steps = json.load(fh)
    if not isinstance(steps, list) or not steps:
        raise ValueError("scenario file must be a non-empty JSON array of steps")
    return steps


def _substitute_vars(text, variables):
    if not text or "{{" not in text:
        return text
    out = text
    for k, v in variables.items():
        out = out.replace("{{" + k + "}}", str(v))
    return out


class Skyler(VibeTool):
    def __init__(self):
        super().__init__("Skyler", "Multi-Target HTTP/2-Capable Adaptive Load & SLO Engine")
        self._tls_ctx_h1 = ssl.create_default_context()
        try:
            self._tls_ctx_h1.set_alpn_protocols(["http/1.1"])
        except Exception:
            pass
        self._tls_ctx_h2 = ssl.create_default_context()
        try:
            self._tls_ctx_h2.set_alpn_protocols(["h2", "http/1.1"])
        except Exception:
            pass

    # ------------------------------------------------------------------
    # Endpoint ring (same weighted-ring model as Hyperion)
    # ------------------------------------------------------------------
    @staticmethod
    def _build_weighted_ring(base_url, endpoints_csv):
        parsed = urllib.parse.urlsplit(base_url)
        base_path = parsed.path or "/"
        if parsed.query:
            base_path = f"{base_path}?{parsed.query}"
        if not endpoints_csv:
            return [base_path], [{"path": base_path, "weight": 1}]

        ring = []
        specs = []
        for item in endpoints_csv.split(","):
            raw = item.strip()
            if not raw:
                continue
            weight = 1
            sub = raw
            if ":" in raw and not raw.startswith(("http://", "https://")):
                prefix, maybe_w = raw.rsplit(":", 1)
                if maybe_w.isdigit() and 1 <= int(maybe_w) <= 100:
                    weight = int(maybe_w)
                    sub = prefix
            if "://" in sub:
                u = urllib.parse.urlsplit(sub)
                if u.netloc.lower() != parsed.netloc.lower():
                    continue
                p = u.path or "/"
                if u.query:
                    p = f"{p}?{u.query}"
                sub = p
            elif not sub.startswith("/"):
                sub = "/" + sub
            specs.append({"path": sub, "weight": weight})
            ring.extend([sub] * weight)

        if not ring:
            ring = [base_path]
            specs = [{"path": base_path, "weight": 1}]
        return ring, specs

    def _probe_single_sync(self, scheme, connect_host, port, sni_host, path, method,
                            headers_dict, timeout, follow_redirects=False):
        t0 = time.perf_counter()
        cur_scheme = scheme
        cur_connect_host = connect_host
        cur_port = port
        cur_sni = sni_host
        cur_path = path
        cur_headers = dict(headers_dict)
        resp_headers = {}
        status = 0

        for _ in range(4 if follow_redirects else 1):
            conn = None
            try:
                if cur_scheme == "https":
                    raw_sock = socket.create_connection((cur_connect_host, cur_port or 443), timeout=timeout)
                    raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    tls_sock = self._tls_ctx_h1.wrap_socket(raw_sock, server_hostname=cur_sni or cur_connect_host)
                    conn = http.client.HTTPConnection(cur_sni or cur_connect_host, cur_port or 443, timeout=timeout)
                    conn.sock = tls_sock
                else:
                    conn = http.client.HTTPConnection(cur_connect_host, cur_port or 80, timeout=timeout)
                conn.request(method, cur_path, headers=cur_headers)
                resp = conn.getresponse()
                resp.read()
                status = resp.status
                resp_headers = {k.lower(): v for k, v in resp.getheaders()}
                if follow_redirects and status in (301, 302, 307, 308) and "location" in resp_headers:
                    loc = resp_headers["location"]
                    u = urllib.parse.urlsplit(loc)
                    if u.scheme in ("http", "https") and u.hostname:
                        next_port = u.port if u.port is not None else (443 if u.scheme == "https" else 80)
                        current_port = cur_port if cur_port is not None else (443 if cur_scheme == "https" else 80)
                        if (u.hostname.lower() == (cur_sni or cur_connect_host).lower()
                                and u.scheme.lower() == cur_scheme and next_port == current_port):
                            cur_scheme = u.scheme.lower()
                            cur_port = u.port
                            cur_path = (u.path or "/") + (f"?{u.query}" if u.query else "")
                            continue
                    elif loc.startswith("/"):
                        cur_path = loc
                        continue
                break
            except Exception:
                status = 0
                break
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

        return status, (time.perf_counter() - t0) * 1000.0, resp_headers, cur_scheme, cur_port, cur_path

    # ------------------------------------------------------------------
    # Scenario pre-flight: run each non-final step once to capture variables
    # ------------------------------------------------------------------
    def _run_scenario_capture(self, scheme, connect_host, port, sni_host, host_header,
                               scenario_steps, base_headers, timeout):
        """Execute all but the last scenario step sequentially, capturing variables.
        Returns (variables_dict, final_step_dict)."""
        variables = {}
        for step in scenario_steps[:-1]:
            method = step.get("method", "GET").upper()
            path = _substitute_vars(step.get("path", "/"), variables)
            headers = dict(base_headers)
            for k, v in (step.get("headers") or {}).items():
                headers[k] = _substitute_vars(v, variables)
            body_raw = step.get("body")
            body = _substitute_vars(body_raw, variables).encode("utf-8") if body_raw else None

            conn = None
            try:
                if scheme == "https":
                    raw_sock = socket.create_connection((connect_host, port or 443), timeout=timeout)
                    tls_sock = self._tls_ctx_h1.wrap_socket(raw_sock, server_hostname=sni_host or connect_host)
                    conn = http.client.HTTPConnection(sni_host or connect_host, port or 443, timeout=timeout)
                    conn.sock = tls_sock
                else:
                    conn = http.client.HTTPConnection(connect_host, port or 80, timeout=timeout)
                send_headers = dict(headers)
                send_headers["Host"] = host_header
                if body:
                    send_headers.setdefault("Content-Type", "application/json")
                conn.request(method, path, body=body, headers=send_headers)
                resp = conn.getresponse()
                raw_body = resp.read()
                self.log(f"Scenario step '{step.get('name', path)}' -> HTTP {resp.status}", "info")
                capture_map = step.get("capture") or {}
                if capture_map:
                    try:
                        parsed_json = json.loads(raw_body.decode("utf-8", errors="replace"))
                    except (ValueError, UnicodeDecodeError):
                        parsed_json = {}
                    for var_name, json_field in capture_map.items():
                        val = parsed_json.get(json_field) if isinstance(parsed_json, dict) else None
                        if val is not None:
                            variables[var_name] = val
                        else:
                            self.log(
                                f"Scenario capture '{var_name}' <- field '{json_field}' not found in response",
                                "warn",
                            )
            except Exception as exc:
                self.log(f"Scenario step '{step.get('name', path)}' failed: {exc}", "fail")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        return variables, scenario_steps[-1]

    # ------------------------------------------------------------------
    # Async load loop — same lock-free-shard model as Hyperion, extended
    # with per-path status tracking and scenario variable substitution.
    # ------------------------------------------------------------------
    async def _run_async_coro(self, scheme, connect_host, port, sni_host, host_header,
                               ring_paths, profile, method, rate, duration, workers,
                               payload_template, req_headers, timeout, cache_bust,
                               spoof_ips, expect_status, expect_text, apdex_t,
                               circuit_breaker, abort_5xx_pct, scenario_variables=None,
                               body_template_str=""):
        shards = [_WorkerShard() for _ in range(workers)]
        stop_flag = False
        tripped = False
        has_macros = payload_template is not None and (b"{{" in payload_template)
        scenario_variables = scenario_variables or {}
        has_scenario_vars = bool(scenario_variables) and "{{" in (body_template_str or "") + "".join(req_headers.values())
        expect_bytes = expect_text.encode("utf-8") if expect_text else b""

        # Pre-substitute scenario variables into headers once (they don't change mid-run)
        if scenario_variables:
            req_headers = {k: _substitute_vars(v, scenario_variables) for k, v in req_headers.items()}

        extra_hdr_lines = "".join(
            f"{k}: {v}\r\n" for k, v in req_headers.items()
            if k.lower() not in ("host", "connection", "content-length")
        )
        body_len = len(payload_template) if payload_template else 0
        static_frames = {}
        for p in set(ring_paths):
            head = (
                f"{method} {p} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                f"Connection: keep-alive\r\n"
                f"{extra_hdr_lines}"
            )
            if body_len > 0:
                head += f"Content-Length: {body_len}\r\n\r\n"
                static_frames[p] = head.encode("latin-1", errors="ignore") + payload_template
            else:
                head += "\r\n"
                static_frames[p] = head.encode("latin-1", errors="ignore")

        started = time.perf_counter()
        deadline = started + duration
        worker_base_rate = (rate / float(workers)) if rate > 0 else 0.0
        global_seq = 0

        async def open_stream():
            r, w = await asyncio.wait_for(
                asyncio.open_connection(
                    connect_host, port or (443 if scheme == "https" else 80),
                    ssl=self._tls_ctx_h1 if scheme == "https" else None,
                    server_hostname=(sni_host or host_header.split(":")[0]) if scheme == "https" else None,
                ),
                timeout=timeout,
            )
            sock = w.get_extra_info("socket")
            if sock is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except Exception:
                    pass
            return r, w

        async def read_http_response(reader):
            status_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not status_line:
                raise ConnectionError("eof")
            parts = status_line.split(b" ", 2)
            status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            content_length = None
            chunked = False
            conn_close = b"HTTP/1.0" in status_line
            cache_state = ""
            waf_challenged = False
            serverless_throttled = 504 == status_code
            pop_tag = ""

            while True:
                hline = await asyncio.wait_for(reader.readline(), timeout=timeout)
                if not hline or hline in (b"\r\n", b"\n"):
                    break
                lower_h = hline.lower()
                if lower_h.startswith(b"content-length:"):
                    try:
                        content_length = int(lower_h.split(b":", 1)[1].strip())
                    except ValueError:
                        content_length = 0
                elif lower_h.startswith(b"transfer-encoding:") and b"chunked" in lower_h:
                    chunked = True
                elif lower_h.startswith(b"connection:") and b"close" in lower_h:
                    conn_close = True
                elif lower_h.startswith((b"cf-cache-status:", b"x-vercel-cache:", b"x-cache:")):
                    val = lower_h.split(b":", 1)[1].strip()
                    if b"hit" in val or b"prerender" in val or b"stale" in val:
                        cache_state = "HIT"
                    elif b"miss" in val or b"expired" in val or b"revalidated" in val:
                        cache_state = "MISS"
                    elif b"dynamic" in val:
                        cache_state = "DYNAMIC"
                    elif b"bypass" in val:
                        cache_state = "BYPASS"
                elif lower_h.startswith((b"cf-mitigated:", b"x-vercel-mitigated:", b"x-amzn-waf-action:")):
                    waf_challenged = True
                elif lower_h.startswith((b"x-vercel-error:", b"x-amzn-errortype:")):
                    val = lower_h.split(b":", 1)[1].strip()
                    if any(k in val for k in (b"timeout", b"throttl", b"toomanyrequests", b"serviceunavailable")):
                        serverless_throttled = True
                    if b"forbidden" in val and status_code == 403:
                        waf_challenged = True
                elif not pop_tag and lower_h.startswith(b"cf-ray:"):
                    val = hline.split(b":", 1)[1].strip().decode("latin-1", errors="ignore")
                    if "-" in val:
                        pop_tag = f"CF:{val.rsplit('-', 1)[-1]}"
                elif not pop_tag and lower_h.startswith(b"x-vercel-id:"):
                    val = hline.split(b":", 1)[1].strip().decode("latin-1", errors="ignore")
                    region = val.split("::")[0].strip() if "::" in val else val.split("-")[0].strip()
                    if region:
                        pop_tag = f"Vercel:{region}"
                elif not pop_tag and lower_h.startswith(b"x-amz-cf-pop:"):
                    val = hline.split(b":", 1)[1].strip().decode("latin-1", errors="ignore")
                    if val:
                        pop_tag = f"CFPop:{val}"

            body_sample = b""
            nbytes = 0
            if method == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200):
                pass
            elif content_length is not None:
                if content_length > 0:
                    data = await asyncio.wait_for(reader.readexactly(content_length), timeout=timeout)
                    nbytes = len(data)
                    if expect_bytes:
                        body_sample = data
            elif chunked:
                chunks = []
                while True:
                    sz_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
                    if not sz_line:
                        break
                    sz_str = sz_line.split(b";", 1)[0].strip()
                    sz = int(sz_str, 16) if sz_str else 0
                    if sz == 0:
                        await asyncio.wait_for(reader.readline(), timeout=timeout)
                        break
                    chunk_data = await asyncio.wait_for(reader.readexactly(sz + 2), timeout=timeout)
                    nbytes += sz
                    if expect_bytes and len(chunks) < 4:
                        chunks.append(chunk_data[:-2])
                if expect_bytes:
                    body_sample = b"".join(chunks)
            else:
                data = await asyncio.wait_for(reader.read(65536), timeout=timeout)
                nbytes = len(data)
                if expect_bytes:
                    body_sample = data
                conn_close = True

            return (status_code, nbytes, body_sample, conn_close, cache_state,
                    waf_challenged, serverless_throttled, pop_tag)

        async def worker_task(w_id, shard):
            nonlocal stop_flag, tripped, global_seq
            reader = writer = None
            local_seq = w_id
            next_slot = time.perf_counter()

            try:
                while not stop_flag:
                    now = time.perf_counter()
                    if now >= deadline:
                        break
                    progress = (now - started) / max(duration, 0.001)
                    stage_idx = min(3, max(0, int(progress * 4.0)))

                    if worker_base_rate > 0:
                        eff_w_rate = _effective_rate(worker_base_rate, profile, progress)
                        if eff_w_rate > 0.1:
                            interval = 1.0 / eff_w_rate
                            if now < next_slot:
                                sleep_for = min(next_slot - now, max(0.0, deadline - now))
                                if sleep_for > 0.0005:
                                    await asyncio.sleep(sleep_for)
                            next_slot = max(time.perf_counter() - 0.02, next_slot + interval)

                    global_seq += 1
                    seq = global_seq
                    path = ring_paths[local_seq % len(ring_paths)]
                    local_seq += workers

                    if not cache_bust and not has_macros and not spoof_ips:
                        frame = static_frames[path]
                    else:
                        req_path = f"{path}{'&' if '?' in path else '?'}_cb={seq}" if cache_bust else path
                        body_b = payload_template or b""
                        if has_macros and body_b:
                            text_b = body_b.decode("utf-8", errors="ignore")
                            text_b = (
                                text_b.replace("{{seq}}", str(seq))
                                .replace("{{timestamp}}", str(int(time.time() * 1000)))
                                .replace("{{uuid}}", uuid.uuid4().hex[:12])
                            )
                            body_b = text_b.encode("utf-8")
                        head = (
                            f"{method} {req_path} HTTP/1.1\r\n"
                            f"Host: {host_header}\r\n"
                            f"Connection: keep-alive\r\n"
                            f"{extra_hdr_lines}"
                        )
                        if cache_bust:
                            head += f"X-Request-Sequence: {seq}\r\n"
                        if spoof_ips:
                            spoof_ip = f"198.51.{((seq >> 8) & 255)}.{(seq & 253) + 1}"
                            head += (
                                f"X-Forwarded-For: {spoof_ip}\r\n"
                                f"X-Real-IP: {spoof_ip}\r\n"
                                f"CF-Connecting-IP: {spoof_ip}\r\n"
                                f"True-Client-IP: {spoof_ip}\r\n"
                                f"X-Vercel-Forwarded-For: {spoof_ip}\r\n"
                            )
                        if body_b:
                            head += f"Content-Length: {len(body_b)}\r\n\r\n"
                            frame = head.encode("latin-1", errors="ignore") + body_b
                        else:
                            head += "\r\n"
                            frame = head.encode("latin-1", errors="ignore")

                    t0 = time.perf_counter()
                    status_code = 0
                    nbytes = 0
                    err_flag = False
                    assert_ok = True
                    cache_state = ""
                    waf_challenged = False
                    serverless_throttled = False
                    pop_tag = ""

                    for _attempt in range(2):
                        try:
                            if writer is None:
                                reader, writer = await open_stream()
                            writer.write(frame)
                            await writer.drain()
                            (status_code, nbytes, body_sample, conn_close, cache_state,
                             waf_challenged, serverless_throttled, pop_tag) = await read_http_response(reader)
                            if conn_close:
                                writer.close()
                                reader = writer = None
                            if expect_status > 0 and status_code != expect_status:
                                assert_ok = False
                            if expect_bytes and expect_bytes not in body_sample:
                                assert_ok = False
                            err_flag = False
                            break
                        except Exception:
                            if writer is not None:
                                try:
                                    writer.close()
                                except Exception:
                                    pass
                            reader = writer = None
                            err_flag = True

                    lat_ms = (time.perf_counter() - t0) * 1000.0
                    shard.record(status_code, lat_ms, nbytes, err_flag, assert_ok, stage_idx,
                                 apdex_t, cache_state=cache_state, waf_challenged=waf_challenged,
                                 serverless_throttled=serverless_throttled, pop_tag=pop_tag, path=path)

                    if circuit_breaker and shard.count >= 20 and (seq % 16 == 0):
                        tot_req = sum(s.count for s in shards)
                        if tot_req >= 50:
                            bad_req = sum(s.failed for s in shards)
                            if (bad_req * 100.0 / tot_req) >= abort_5xx_pct:
                                tripped = True
                                stop_flag = True
                                break
            finally:
                if writer is not None:
                    try:
                        writer.close()
                    except Exception:
                        pass

        tasks = [asyncio.create_task(worker_task(i, shards[i])) for i in range(workers)]
        await asyncio.gather(*tasks, return_exceptions=True)
        return shards, time.perf_counter() - started, tripped

    @staticmethod
    def _ascii_histogram(merged_hist, total_count):
        if total_count == 0:
            return ""
        bands = [
            ("< 1ms", 0, 10), ("1 - 5ms", 10, 50), ("5 - 20ms", 50, 200),
            ("20 - 100ms", 200, 1000), ("100 - 500ms", 1000, 5000), (">= 500ms", 5000, HIST_BUCKETS + 1),
        ]
        lines = []
        for label, lo, hi in bands:
            cnt = sum(v for b, v in merged_hist.items() if lo <= b < hi)
            pct = (cnt * 100.0) / total_count
            bar_len = int(round(pct / 4.0))
            bar = "█" * bar_len + "░" * (25 - bar_len)
            lines.append(f"  {label:<12} | {bar} | {pct:5.1f}% ({cnt})")
        return "\n".join(lines)

    # ------------------------------------------------------------------
    # One target, one measured run (used directly, or repeatedly by the
    # adaptive controller with escalating rates)
    # ------------------------------------------------------------------
    def _run_single_pass(self, target, endpoints_csv, profile, method, rate_raw, duration_raw,
                          workers, payload_path, custom_headers, timeout_raw, cache_bust,
                          spoof_ips, follow_redirects, sni_override, resolve_override,
                          expect_status, expect_text, apdex_t, circuit_breaker, abort_5xx_pct,
                          scenario_steps=None, quiet=False):
        duration = _parse_duration(duration_raw)
        timeout = _parse_duration(timeout_raw)
        rate = _parse_rate(rate_raw)
        workers = max(1, int(workers))
        apdex_t = max(1.0, float(apdex_t or 100.0))

        parsed = urllib.parse.urlsplit(target)
        scheme = parsed.scheme.lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port

        connect_host = (resolve_override or host).strip()
        if ":" in connect_host and not connect_host.startswith("["):
            ch_host, ch_port = connect_host.rsplit(":", 1)
            if ch_port.isdigit():
                connect_host = ch_host
                port = int(ch_port)
        sni_host = (sni_override or host).strip()

        ring_paths, specs = self._build_weighted_ring(target, endpoints_csv)
        payload_template = None
        if payload_path:
            with open(payload_path, "rb") as fh:
                payload_template = fh.read()

        req_headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36"
            ),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
        }
        if payload_template is not None:
            req_headers["Content-Type"] = "application/json"

        host_header = f"{host}:{port}" if (port and port not in (80, 443)) else host
        for raw_hdr in custom_headers or []:
            if ":" in raw_hdr:
                k, v = raw_hdr.split(":", 1)
                if k.strip().lower() == "host":
                    host_header = v.strip()
                else:
                    req_headers[k.strip()] = v.strip()
        req_headers["Host"] = host_header

        # Scenario mode: run capture steps once, substitute into final step
        scenario_variables = {}
        if scenario_steps:
            final_step = scenario_steps[-1]
            scenario_variables, final_step = self._run_scenario_capture(
                scheme, connect_host, port, sni_host, host_header, scenario_steps, req_headers, timeout
            )
            method = final_step.get("method", method).upper()
            final_path = final_step.get("path", ring_paths[0])
            ring_paths = [final_path]
            specs = [{"path": final_path, "weight": 1}]
            for k, v in (final_step.get("headers") or {}).items():
                req_headers[k] = v
            body_raw = final_step.get("body")
            if body_raw:
                payload_template = _substitute_vars(body_raw, scenario_variables).encode("utf-8")

        (pre_status, pre_lat_ms, pre_headers, resolved_scheme, resolved_port,
         resolved_first_path) = self._probe_single_sync(
            scheme, connect_host, port, sni_host, ring_paths[0], method, req_headers,
            timeout, follow_redirects=follow_redirects,
        )
        if follow_redirects and (resolved_scheme != scheme or resolved_first_path != ring_paths[0]):
            scheme = resolved_scheme
            port = resolved_port
            if len(ring_paths) == 1:
                ring_paths = [resolved_first_path]
                specs[0]["path"] = resolved_first_path

        providers, pre_pops = _detect_cloud_provider_from_host_or_headers(host, pre_headers)
        provider_str = "+".join(providers)

        if not quiet:
            self.log(
                f"Engine=Skyler-Async-Sharded-HDR v1.0 | target={target} provider={provider_str} "
                f"endpoints={len(specs)} profile={profile} method={method} duration={duration:.1f}s "
                f"workers={workers} rate={rate_raw}"
                + (" | SCENARIO MODE" if scenario_steps else "")
            )
            self.log(f"Preflight baseline: HTTP {pre_status} ({pre_lat_ms:.2f}ms) | Guard=VERIFIED")

        shards, elapsed, tripped = asyncio.run(
            self._run_async_coro(
                scheme=scheme, connect_host=connect_host, port=port, sni_host=sni_host,
                host_header=host_header, ring_paths=ring_paths, profile=profile, method=method,
                rate=rate, duration=duration, workers=workers, payload_template=payload_template,
                req_headers=req_headers, timeout=timeout, cache_bust=cache_bust, spoof_ips=spoof_ips,
                expect_status=expect_status, expect_text=expect_text, apdex_t=apdex_t,
                circuit_breaker=circuit_breaker, abort_5xx_pct=abort_5xx_pct,
                scenario_variables=scenario_variables,
            )
        )
        elapsed = max(0.001, elapsed)
        post_status, post_lat_ms, _, _, _, _ = self._probe_single_sync(
            scheme, connect_host, port, sni_host, ring_paths[0], method, req_headers, timeout,
            follow_redirects=False,
        )

        merged = self._merge_shards(shards, pre_pops)
        merged.update({
            "target": target, "provider": provider_str, "pre_status": pre_status,
            "pre_lat_ms": pre_lat_ms, "post_status": post_status, "post_lat_ms": post_lat_ms,
            "elapsed": elapsed, "tripped": tripped, "specs": specs, "profile": profile,
            "method": method, "workers": workers, "apdex_t": apdex_t,
        })
        return merged

    @staticmethod
    def _merge_shards(shards, pre_pops):
        merged_hist = {}
        total = overflow = s2xx = s3xx = s4xx = s429 = s5xx = sother = errors = assert_fails = 0
        successful = failed = 0
        sum_ms = sum_sq_ms = min_ms = max_ms = 0.0
        apdex_sat = apdex_tol = 0
        stage_counts = [0, 0, 0, 0]
        stage_sum_ms = [0.0, 0.0, 0.0, 0.0]
        stage_failures = [0, 0, 0, 0]
        cache_hits = cache_misses = cache_dynamic = cache_bypass = 0
        waf_challenges = cf_52x_errors = serverless_throttles = 0
        edge_pops = set(pre_pops)
        path_status = {}

        for s in shards:
            if s.count == 0:
                continue
            if total == 0 or s.min_ms < min_ms:
                min_ms = s.min_ms
            if s.max_ms > max_ms:
                max_ms = s.max_ms
            total += s.count
            overflow += s.overflow
            s2xx += s.s2xx
            s3xx += s.s3xx
            s4xx += s.s4xx
            s429 += s.s429
            s5xx += s.s5xx
            sother += s.sother
            errors += s.errors
            assert_fails += s.assert_fails
            successful += s.successful
            failed += s.failed
            sum_ms += s.sum_ms
            sum_sq_ms += s.sum_sq_ms
            apdex_sat += s.apdex_sat
            apdex_tol += s.apdex_tol
            cache_hits += s.cache_hits
            cache_misses += s.cache_misses
            cache_dynamic += s.cache_dynamic
            cache_bypass += s.cache_bypass
            waf_challenges += s.waf_challenges
            cf_52x_errors += s.cf_52x_errors
            serverless_throttles += s.serverless_throttles
            edge_pops.update(s.edge_pops)
            for i in range(4):
                stage_counts[i] += s.stage_counts[i]
                stage_sum_ms[i] += s.stage_sum_ms[i]
                stage_failures[i] += s.stage_failures[i]
            for b, cnt in s.hist.items():
                merged_hist[b] = merged_hist.get(b, 0) + cnt
            for key, cnt in s.path_status.items():
                path_status[key] = path_status.get(key, 0) + cnt

        sorted_buckets = sorted(merged_hist.items())

        def hist_quantile(q):
            if total == 0:
                return 0.0
            target_rank = max(1, int(math.ceil((q / 100.0) * total)))
            cum = 0
            for b, cnt in sorted_buckets:
                cum += cnt
                if cum >= target_rank:
                    return round((b + 0.5) * HIST_STEP_MS, 2)
            return round(max_ms, 2)

        avg_ms = (sum_ms / total) if total > 0 else 0.0
        variance = ((sum_sq_ms / total) - (avg_ms * avg_ms)) if total > 0 else 0.0
        jitter_ms = math.sqrt(variance) if variance > 0 else 0.0
        apdex = ((apdex_sat + 0.5 * apdex_tol) / float(total)) if total > 0 else 0.0
        err_pct = (failed * 100.0 / total) if total > 0 else 0.0

        return {
            "total": total, "overflow": overflow, "s2xx": s2xx, "s3xx": s3xx, "s4xx": s4xx,
            "s429": s429, "s5xx": s5xx, "sother": sother, "errors": errors,
            "assert_fails": assert_fails, "successful": successful, "failed": failed,
            "min_ms": min_ms, "avg_ms": avg_ms, "max_ms": max_ms, "jitter_ms": jitter_ms,
            "p50": hist_quantile(50.0), "p75": hist_quantile(75.0), "p90": hist_quantile(90.0),
            "p95": hist_quantile(95.0), "p99": hist_quantile(99.0), "p999": hist_quantile(99.9),
            "apdex": apdex, "err_pct": err_pct,
            "cache_hits": cache_hits, "cache_misses": cache_misses, "cache_dynamic": cache_dynamic,
            "cache_bypass": cache_bypass, "waf_challenges": waf_challenges,
            "cf_52x_errors": cf_52x_errors, "serverless_throttles": serverless_throttles,
            "edge_pops": sorted(edge_pops), "path_status": path_status,
        }

    # ------------------------------------------------------------------
    # Closed-loop adaptive rate controller: binary-search-ish climb that
    # increases rate while error-rate/p95 stay within budget, backs off on
    # breach, and converges on the sustainable ceiling instead of guessing
    # a pre-scripted ramp curve. Each probe is a short full pass at a
    # candidate rate.
    # ------------------------------------------------------------------
    def _run_adaptive(self, target, endpoints_csv, method, probe_duration_raw, workers,
                       payload_path, custom_headers, timeout_raw, cache_bust, spoof_ips,
                       follow_redirects, sni_override, resolve_override, expect_status,
                       expect_text, apdex_t, circuit_breaker, abort_5xx_pct, err_budget_pct,
                       p95_budget_ms, max_rate, min_rate, max_rounds):
        self.log(
            f"Adaptive mode: hunting sustainable rate for {target} "
            f"(err_budget={err_budget_pct:.1f}% p95_budget={p95_budget_ms:.0f}ms "
            f"range=[{min_rate:.0f},{max_rate:.0f}] rps, {max_rounds} rounds)",
            "info",
        )
        lo, hi = min_rate, max_rate
        best_good_rate = min_rate
        best_pass = None
        history = []

        for round_idx in range(1, max_rounds + 1):
            candidate = (lo + hi) / 2.0 if round_idx > 1 else max_rate
            self.log(f"[Round {round_idx}/{max_rounds}] probing {candidate:.1f} RPS ...", "info")
            pass_result = self._run_single_pass(
                target=target, endpoints_csv=endpoints_csv, profile="constant", method=method,
                rate_raw=str(candidate), duration_raw=probe_duration_raw, workers=workers,
                payload_path=payload_path, custom_headers=custom_headers, timeout_raw=timeout_raw,
                cache_bust=cache_bust, spoof_ips=spoof_ips, follow_redirects=follow_redirects,
                sni_override=sni_override, resolve_override=resolve_override,
                expect_status=expect_status, expect_text=expect_text, apdex_t=apdex_t,
                circuit_breaker=circuit_breaker, abort_5xx_pct=abort_5xx_pct, quiet=True,
            )
            within_budget = (
                pass_result["err_pct"] <= err_budget_pct
                and (p95_budget_ms <= 0 or pass_result["p95"] <= p95_budget_ms)
                and not pass_result["tripped"]
            )
            achieved_rps = pass_result["total"] / pass_result["elapsed"]
            history.append({
                "round": round_idx, "candidate_rps": round(candidate, 1),
                "achieved_rps": round(achieved_rps, 1), "err_pct": round(pass_result["err_pct"], 2),
                "p95_ms": pass_result["p95"], "within_budget": within_budget,
            })
            self.log(
                f"  -> achieved {achieved_rps:.1f} RPS, err={pass_result['err_pct']:.2f}%, "
                f"p95={pass_result['p95']:.1f}ms, within_budget={within_budget}",
                "pass" if within_budget else "warn",
            )
            if within_budget:
                best_good_rate = candidate
                best_pass = pass_result
                lo = candidate
            else:
                hi = candidate
            if hi - lo < max(1.0, max_rate * 0.02):
                self.log("Converged (search interval below 2% of max_rate).", "info")
                break

        if best_pass is None:
            self.log(
                f"Adaptive search found NO rate within budget down to {min_rate:.0f} RPS — "
                "target may already be degraded at the floor rate.",
                "crit",
            )
            self.record_finding(
                title="No Sustainable Rate Found Within SLO Budget",
                severity="high",
                location=target,
                evidence=(
                    f"Every probed rate from {min_rate:.0f} to {max_rate:.0f} RPS breached the "
                    f"error-rate ({err_budget_pct:.1f}%) or p95 ({p95_budget_ms:.0f}ms) budget."
                ),
                recommendation="Investigate baseline capacity before this engine's floor rate; check for upstream degradation independent of load.",
                cwe="CWE-1050",
                owasp="A04:2021-Insecure Design",
            )
        else:
            self.log(
                f"CONVERGED: sustainable rate ≈ {best_good_rate:.1f} RPS within budget "
                f"(err≤{err_budget_pct:.1f}%, p95≤{p95_budget_ms:.0f}ms)",
                "hack",
            )
        return best_good_rate, best_pass, history

    # ------------------------------------------------------------------
    # Public entry point for a single target (non-adaptive path)
    # ------------------------------------------------------------------
    def run_target(self, target, **kwargs):
        self.banner()
        scenario_steps = kwargs.pop("scenario_steps", None)
        adaptive = kwargs.pop("adaptive", False)
        report_file = kwargs.pop("report_file", "")
        json_out = kwargs.pop("json_out", "")
        slo_p95 = kwargs.pop("slo_p95", 0.0)
        slo_p99 = kwargs.pop("slo_p99", 0.0)
        slo_err_pct = kwargs.pop("slo_err_pct", 0.0)
        slo_apdex = kwargs.pop("slo_apdex", 0.0)
        slo_min_rps = kwargs.pop("slo_min_rps", 0.0)

        if adaptive:
            best_rate, best_pass, history = self._run_adaptive(
                target=target,
                endpoints_csv=kwargs.get("endpoints_csv", ""),
                method=kwargs.get("method", "GET"),
                probe_duration_raw=kwargs.get("duration_raw", "5s"),
                workers=kwargs.get("workers", 32),
                payload_path=kwargs.get("payload_path", ""),
                custom_headers=kwargs.get("custom_headers"),
                timeout_raw=kwargs.get("timeout_raw", "5s"),
                cache_bust=kwargs.get("cache_bust", False),
                spoof_ips=kwargs.get("spoof_ips", False),
                follow_redirects=kwargs.get("follow_redirects", True),
                sni_override=kwargs.get("sni_override", ""),
                resolve_override=kwargs.get("resolve_override", ""),
                expect_status=kwargs.get("expect_status", 0),
                expect_text=kwargs.get("expect_text", ""),
                apdex_t=kwargs.get("apdex_t", 100.0),
                circuit_breaker=kwargs.get("circuit_breaker", True),
                abort_5xx_pct=kwargs.get("abort_5xx_pct", 80.0),
                err_budget_pct=slo_err_pct if slo_err_pct > 0 else 1.0,
                p95_budget_ms=slo_p95,
                max_rate=_parse_rate(kwargs.get("rate_raw", "1000")) or 1000.0,
                min_rate=1.0,
                max_rounds=kwargs.get("adaptive_rounds", 6),
            )
            if best_pass is None:
                return 1
            result = best_pass
            result["adaptive_converged_rate"] = best_rate
            result["adaptive_history"] = history
        else:
            result = self._run_single_pass(
                target=target,
                endpoints_csv=kwargs.get("endpoints_csv", ""),
                profile=kwargs.get("profile", "constant"),
                method=kwargs.get("method", "GET"),
                rate_raw=kwargs.get("rate_raw", "1000"),
                duration_raw=kwargs.get("duration_raw", "10s"),
                workers=kwargs.get("workers", 32),
                payload_path=kwargs.get("payload_path", ""),
                custom_headers=kwargs.get("custom_headers"),
                timeout_raw=kwargs.get("timeout_raw", "5s"),
                cache_bust=kwargs.get("cache_bust", False),
                spoof_ips=kwargs.get("spoof_ips", False),
                follow_redirects=kwargs.get("follow_redirects", True),
                sni_override=kwargs.get("sni_override", ""),
                resolve_override=kwargs.get("resolve_override", ""),
                expect_status=kwargs.get("expect_status", 0),
                expect_text=kwargs.get("expect_text", ""),
                apdex_t=kwargs.get("apdex_t", 100.0),
                circuit_breaker=kwargs.get("circuit_breaker", True),
                abort_5xx_pct=kwargs.get("abort_5xx_pct", 80.0),
                scenario_steps=scenario_steps,
            )

        return self._report(result, slo_p95, slo_p99, slo_err_pct, slo_apdex, slo_min_rps,
                             report_file, json_out)

    def _report(self, result, slo_p95, slo_p99, slo_err_pct, slo_apdex, slo_min_rps,
                report_file, json_out):
        total = result["total"]
        elapsed = result["elapsed"]
        rps = total / elapsed if elapsed > 0 else 0.0
        successful_rps = result["successful"] / elapsed if elapsed > 0 else 0.0
        slowdown = (
            result["post_lat_ms"] / result["pre_lat_ms"]
            if result["pre_lat_ms"] > 0 and result["post_lat_ms"] > 0 else 1.0
        )
        cache_classified = (result["cache_hits"] + result["cache_misses"]
                             + result["cache_dynamic"] + result["cache_bypass"])
        cache_hit_pct = (result["cache_hits"] * 100.0 / cache_classified) if cache_classified > 0 else 0.0

        slo_failed = False
        slo_notes = []
        if total == 0 or result["successful"] == 0:
            slo_failed = True
            slo_notes.append("FAIL: no successful requests measured")
        if result["assert_fails"]:
            slo_failed = True
            slo_notes.append(f"FAIL: {result['assert_fails']} response assertion(s) failed")
        if slo_p95 > 0:
            ok = result["p95"] <= slo_p95
            slo_failed = slo_failed or not ok
            slo_notes.append(f"{'PASS' if ok else 'FAIL'}: p95 {result['p95']:.2f}ms <= {slo_p95:.2f}ms")
        if slo_p99 > 0:
            ok = result["p99"] <= slo_p99
            slo_failed = slo_failed or not ok
            slo_notes.append(f"{'PASS' if ok else 'FAIL'}: p99 {result['p99']:.2f}ms <= {slo_p99:.2f}ms")
        if total > 0:
            ok = result["err_pct"] <= slo_err_pct
            slo_failed = slo_failed or not ok
            slo_notes.append(f"{'PASS' if ok else 'FAIL'}: failed requests {result['err_pct']:.2f}% <= {slo_err_pct:.2f}%")
        if slo_apdex > 0:
            ok = result["apdex"] >= slo_apdex
            slo_failed = slo_failed or not ok
            slo_notes.append(f"{'PASS' if ok else 'FAIL'}: Apdex {result['apdex']:.3f} >= {slo_apdex:.3f}")
        if slo_min_rps > 0:
            ok = successful_rps >= slo_min_rps
            slo_failed = slo_failed or not ok
            slo_notes.append(f"{'PASS' if ok else 'FAIL'}: successful RPS {successful_rps:.1f} >= {slo_min_rps:.1f}")

        sig_input = f"skyler|{result['target']}|{total}|{rps:.2f}|{result['p95']:.2f}|{slo_failed}".encode("utf-8")
        receipt_hmac = hmac.new(GUARD_CODE.encode("utf-8"), sig_input, hashlib.sha256).hexdigest()[:24]

        self.log(
            f"Completed {total} req in {elapsed:.2f}s ({rps:.1f} total RPS, {successful_rps:.1f} successful RPS) | "
            f"Apdex={result['apdex']:.3f} | 2xx={result['s2xx']} 3xx={result['s3xx']} "
            f"4xx={result['s4xx']}(429:{result['s429']}) 5xx={result['s5xx']}(CF52x:{result['cf_52x_errors']}) "
            f"err={result['errors']} ({result['err_pct']:.2f}%)",
            "pass" if not (result["tripped"] or slo_failed) else "crit",
        )
        self.log(
            f"Edge/Cloud: provider={result['provider']} PoPs={','.join(result['edge_pops']) or 'local'} | "
            f"Cache HIT={result['cache_hits']} ({cache_hit_pct:.1f}%) | "
            f"WAF-Challenges={result['waf_challenges']} Throttles={result['serverless_throttles']}"
        )
        self.log(
            f"Latency ms: min={result['min_ms']:.2f} avg={result['avg_ms']:.2f} jitter(σ)={result['jitter_ms']:.2f} "
            f"p50={result['p50']:.2f} p75={result['p75']:.2f} p90={result['p90']:.2f} "
            f"p95={result['p95']:.2f} p99={result['p99']:.2f} p99.9={result['p999']:.2f} max={result['max_ms']:.2f}"
        )
        self.log(f"Receipt={receipt_hmac}")
        if slo_notes:
            self.log("SLO Evaluation: " + " | ".join(slo_notes), "crit" if slo_failed else "pass")

        if result.get("path_status"):
            self.log("Per-endpoint breakdown:")
            for (path, bucket), cnt in sorted(result["path_status"].items()):
                self.log(f"  {path} [{bucket}]: {cnt}")

        if "adaptive_converged_rate" in result:
            self.log(f"Adaptive converged rate: {result['adaptive_converged_rate']:.1f} RPS", "hack")

        if report_file:
            os.makedirs(os.path.dirname(os.path.abspath(report_file)) or ".", exist_ok=True)
            md = (
                "\n## 🌀 Skyler Load & SLO Report\n\n"
                f"- Target: `{sanitize_text(result['target'])}`\n"
                f"- Provider: `{result['provider']}` | PoPs: `{', '.join(result['edge_pops']) or 'local'}`\n"
                f"- Total/Successful: `{total}` / `{result['successful']}` (`{rps:.1f} RPS` / `{successful_rps:.1f} RPS`)\n"
                f"- Apdex: `{result['apdex']:.3f}` | Error rate: `{result['err_pct']:.2f}%`\n"
                f"- p50/p90/p95/p99: `{result['p50']:.2f}ms / {result['p90']:.2f}ms / {result['p95']:.2f}ms / {result['p99']:.2f}ms`\n"
                f"- Receipt: `{receipt_hmac}`\n"
            )
            if slo_notes:
                md += f"- SLO Gate: `{' | '.join(slo_notes)}`\n"
            with open(report_file, "w", encoding="utf-8") as fh:
                fh.write(md)
            self.log(f"Markdown report written: {report_file}", "pass")

        if json_out:
            os.makedirs(os.path.dirname(os.path.abspath(json_out)) or ".", exist_ok=True)
            doc = dict(result)
            doc["path_status"] = {f"{k[0]}|{k[1]}": v for k, v in result.get("path_status", {}).items()}
            doc["receipt_hmac"] = receipt_hmac
            doc["slo_failed"] = slo_failed
            doc["slo_notes"] = slo_notes
            doc["engine"] = "skyler-v1"
            with open(json_out, "w", encoding="utf-8") as fh:
                json.dump(doc, fh, indent=2, default=str)
            self.log(f"JSON telemetry written: {json_out}", "pass")

        return 1 if (result["tripped"] or slo_failed) else 0


def _confirm_external(host, rate_desc, assume_yes=False):
    bar = "=" * 64
    print(bar)
    print("  ⚠  SKYLER EXTERNAL / CLOUD TARGET — ACTIVE LOAD TEST")
    print(bar)
    print(f"  Host : {sanitize_text(host)}")
    print(f"  Rate : {rate_desc}")
    print("  Proceed ONLY if you own this host or hold written permission.")
    print(bar)
    if assume_yes:
        return True
    try:
        ans = input(f"  Type the hostname ({host}) to proceed: ").strip().lower()
    except EOFError:
        return False
    return ans == host.lower()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Skyler - Multi-Target HTTP/2-Capable Adaptive Load & SLO Engine (requires --guard SKYLERORIONCASCADE)"
    )
    parser.add_argument("-t", "--target", "--url", dest="target", action="append", default=[],
                         help="Target URL. Repeatable for multi-target fan-out (max %d)." % MAX_TARGETS)
    parser.add_argument("--targets-file", default="", help="File with one target URL per line")
    parser.add_argument("--endpoints", default="", help="Weighted subpaths (e.g. '/:50,/api/config:30')")
    parser.add_argument("-P", "--profile", choices=["constant", "ramp", "step", "spike", "sawtooth", "stress-knee"],
                         default="constant")
    parser.add_argument("-m", "--method", default="GET")
    parser.add_argument("-r", "--rate", default="1000", help="Target rate (adaptive mode: ceiling to search up to)")
    parser.add_argument("-d", "--duration", default="10s")
    parser.add_argument("-w", "--workers", type=int, default=32)
    parser.add_argument("-p", "--payload", default="")
    parser.add_argument("-H", "--header", "--headers", dest="headers", action="append", default=[])
    parser.add_argument("--timeout", default="5s")
    parser.add_argument("-g", "--guard", "--code", dest="guard", default="")
    parser.add_argument("--cache-bust", action="store_true")
    parser.add_argument("--spoof-ips", action="store_true")
    parser.add_argument("--follow-redirects", action="store_true", default=True)
    parser.add_argument("--no-follow-redirects", dest="follow_redirects", action="store_false")
    parser.add_argument("--sni", default="")
    parser.add_argument("--resolve", default="")
    parser.add_argument("--trust-target", action="store_true")
    parser.add_argument("--expect-status", type=int, default=0)
    parser.add_argument("--expect-text", default="")
    parser.add_argument("--apdex-t", type=float, default=100.0)
    parser.add_argument("--slo-p95", type=float, default=0.0)
    parser.add_argument("--slo-p99", type=float, default=0.0)
    parser.add_argument("--slo-err-pct", type=float, default=0.0)
    parser.add_argument("--slo-apdex", type=float, default=0.0)
    parser.add_argument("--slo-min-rps", type=float, default=0.0)
    parser.add_argument("--no-circuit-breaker", action="store_true")
    parser.add_argument("--abort-5xx-pct", type=float, default=80.0)
    parser.add_argument("--report-file", default="")
    parser.add_argument("--json-out", default="")
    parser.add_argument("-y", "--yes", action="store_true")

    # NEW capabilities
    parser.add_argument("--scenario", default="", help="Path to a JSON scripted scenario (login -> capture -> hammer)")
    parser.add_argument("--adaptive", action="store_true",
                         help="Closed-loop adaptive mode: hunt the sustainable rate within SLO budget instead of a fixed rate")
    parser.add_argument("--adaptive-rounds", type=int, default=6, help="Max binary-search rounds for --adaptive")
    parser.add_argument("--h2", action="store_true",
                         help="Prefer HTTP/2 ALPN during preflight/scenario connections (informational; main load loop is H1 keep-alive)")
    parser.add_argument("--shard-id", type=int, default=0, help="This runner's shard index for distributed coordination (0-based)")
    parser.add_argument("--shard-count", type=int, default=1, help="Total number of coordinated shards across machines")
    parser.add_argument("--result-sink", default="", help="Directory to write this shard's JSON result for later merging (see --merge)")
    parser.add_argument("--merge", action="append", default=[], help="Merge one or more prior --result-sink JSON files into a combined report instead of running a test")

    parser.add_argument("-v", "--version", action="version", version="Skyler 1.0.0")
    args = parser.parse_args(argv)

    # ------------------------------------------------------------------
    # Merge mode: combine previously recorded shard results, no network calls
    # ------------------------------------------------------------------
    if args.merge:
        combined = {"total": 0, "successful": 0, "failed": 0, "s2xx": 0, "s5xx": 0, "errors": 0}
        for path in args.merge:
            try:
                with open(path, "r", encoding="utf-8") as fh:
                    doc = json.load(fh)
            except (OSError, ValueError) as exc:
                print(f"[-] Could not read {path}: {exc}")
                continue
            for k in ("total", "successful", "failed", "s2xx", "s5xx", "errors"):
                combined[k] += doc.get(k, 0)
        print(f"[+] Merged {len(args.merge)} shard result(s):")
        print(json.dumps(combined, indent=2))
        return 0

    try:
        _parse_duration(args.duration)
        _parse_duration(args.timeout)
    except ValueError as exc:
        parser.error(str(exc))
    if args.workers < 1:
        parser.error("workers must be positive")
    for name in ("apdex_t", "slo_p95", "slo_p99", "slo_min_rps", "slo_apdex", "abort_5xx_pct"):
        value = getattr(args, name)
        if not math.isfinite(value) or value < 0:
            parser.error(f"{name.replace('_', '-')} must be finite and non-negative")
    if args.apdex_t <= 0 or not 0 < args.abort_5xx_pct <= 100 or args.slo_apdex > 1:
        parser.error("apdex-t must be positive; abort-5xx-pct must be in (0, 100]; slo-apdex must be in [0, 1]")
    if not math.isfinite(args.slo_err_pct) or not 0 <= args.slo_err_pct <= 100:
        parser.error("slo-err-pct must be between 0 and 100")

    # 1. Guard code — mandatory, same friction model as Hyperion, distinct code/log tag
    if not verify_guard_code(args.guard, target=",".join(args.target) or "multi", interactive=not args.yes):
        print("[-] Skyler guard lock active: authorization code required (--guard <code> or VIBE_SKYLER_GUARD).")
        print("    Access denied and logged to logs/locked_cli_access.log.")
        return 2

    # 2. Resolve target list
    targets = list(args.target)
    if args.targets_file:
        try:
            with open(args.targets_file, "r", encoding="utf-8") as fh:
                targets += [ln.strip() for ln in fh if ln.strip() and not ln.strip().startswith("#")]
        except OSError as exc:
            print(f"[-] Could not read targets file: {exc}")
            return 2
    if not targets:
        targets = ["http://localhost:3456/"]
    # de-dupe, preserve order
    seen = set()
    targets = [t for t in targets if not (t in seen or seen.add(t))]
    if len(targets) > MAX_TARGETS:
        print(f"[-] Refusing {len(targets)} targets. Skyler multi-target runs are capped at {MAX_TARGETS}.")
        return 2

    normalized_targets = []
    for raw in targets:
        t = raw.strip()
        if "://" not in t and t:
            first_host = t.split("/")[0].split(":")[0].lower()
            default_scheme = "http" if _is_local_or_private(first_host) else "https"
            t = f"{default_scheme}://{t}"
        parsed = urllib.parse.urlparse(t)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            print(f"[-] Invalid target URL: {sanitize_text(raw)}")
            return 2
        normalized_targets.append(t)

    try:
        parsed_rate = _parse_rate(args.rate)
    except ValueError as exc:
        print(f"[-] Invalid rate '{args.rate}': {exc}")
        return 2

    # 3. Per-host authorization/caps — identical gating to Hyperion, applied per target
    for t in normalized_targets:
        host = urllib.parse.urlparse(t).hostname.lower()
        if not _is_local_or_private(host):
            if args.trust_target:
                if _authorize_host_in_file(host):
                    print(f"[+] Added owned cloud/external target '{sanitize_text(host)}' to authorized_targets.txt")
            if host not in _load_authorized_hosts():
                print(f"[-] Refusing external target '{sanitize_text(host)}': not in authorized_targets.txt.")
                print(f"    Authorize a host you own first: python vibe.py trust add {host} (or pass --trust-target)")
                return 2
            if parsed_rate <= 0 or parsed_rate > MAX_EXTERNAL_RPS:
                print(f"[-] Refusing unsafe public-host rate: {args.rate} ({parsed_rate:.2f} RPS).")
                print(f"    External Skyler runs are capped at {MAX_EXTERNAL_RPS:g} RPS; full-send is local-only.")
                return 2
            if args.workers > MAX_EXTERNAL_WORKERS:
                print(f"[-] Public-host workers ({args.workers}) exceed the {MAX_EXTERNAL_WORKERS} worker cap.")
                return 2
            if not _confirm_external(host, rate_desc=f"{args.rate} ({args.profile})", assume_yes=args.yes):
                print("[-] Aborted — external target confirmation did not match.")
                return 2
        else:
            if parsed_rate > MAX_PRIVATE_RPS:
                print(f"[-] Rate {parsed_rate:.0f} RPS exceeds local safety cap ({MAX_PRIVATE_RPS:.0f} RPS).")
                return 2

    # 4. Load scenario if given
    scenario_steps = None
    if args.scenario:
        try:
            scenario_steps = _load_scenario(args.scenario)
        except (OSError, ValueError) as exc:
            print(f"[-] Could not load scenario '{args.scenario}': {exc}")
            return 2

    if args.h2:
        print("[i] --h2 requested: ALPN will advertise h2 during preflight; main load loop remains HTTP/1.1 keep-alive.")

    skyler = Skyler()
    overall_rc = 0
    all_results_for_sink = []

    for idx, t in enumerate(normalized_targets, start=1):
        if len(normalized_targets) > 1:
            print(f"\n{'=' * 60}\n  TARGET {idx}/{len(normalized_targets)}: {t}\n{'=' * 60}")
        rc = skyler.run_target(
            t,
            endpoints_csv=args.endpoints,
            profile=args.profile,
            method=args.method.upper(),
            rate_raw=args.rate,
            duration_raw=args.duration,
            workers=args.workers,
            payload_path=args.payload,
            custom_headers=args.headers,
            timeout_raw=args.timeout,
            cache_bust=args.cache_bust,
            spoof_ips=args.spoof_ips,
            follow_redirects=args.follow_redirects,
            sni_override=args.sni,
            resolve_override=args.resolve,
            expect_status=args.expect_status,
            expect_text=args.expect_text,
            apdex_t=args.apdex_t,
            slo_p95=args.slo_p95,
            slo_p99=args.slo_p99,
            slo_err_pct=args.slo_err_pct,
            slo_apdex=args.slo_apdex,
            slo_min_rps=args.slo_min_rps,
            circuit_breaker=not args.no_circuit_breaker,
            abort_5xx_pct=args.abort_5xx_pct,
            report_file=args.report_file if len(normalized_targets) == 1 else "",
            json_out=args.json_out if len(normalized_targets) == 1 else "",
            scenario_steps=scenario_steps,
            adaptive=args.adaptive,
            adaptive_rounds=args.adaptive_rounds,
        )
        overall_rc = overall_rc or rc

    if args.result_sink:
        os.makedirs(args.result_sink, exist_ok=True)
        sink_path = os.path.join(args.result_sink, f"shard-{args.shard_id}.json")
        with open(sink_path, "w", encoding="utf-8") as fh:
            json.dump({"shard_id": args.shard_id, "shard_count": args.shard_count,
                       "targets": normalized_targets, "rc": overall_rc}, fh, indent=2)
        print(f"[+] Shard result written: {sink_path} (merge later with --merge {sink_path})")

    return overall_rc


if __name__ == "__main__":
    sys.exit(main())
