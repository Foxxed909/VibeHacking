# 02 — How This Toolkit Is Built

Read the code once, properly. Everything in `03-tools.md` and `04-lab.md` assumes you know
this layer. Line numbers are from the current tree.

---

## 1. Four entry points, one engine

```
vibe.py                 the orchestrator: scan, attack, multi, report, sarif, trust, agent
vb/cli.py               the `vibe` global shim: `vibe ash --url ...` → TOOLS/ash.py
TOOLS/<tool>.py         one hypothesis per file, runnable standalone
claude.py               the agent driver: Claude picks the tools
```

`vibe.py` never imports a tool. It builds an argv and shells out (`run_command`,
`vibe.py:39`). That is deliberate: a crashing tool cannot take down the orchestrator, and
every tool stays independently runnable — which is the difference between a toolkit and a
monolith.

```powershell
py vibe.py ash --url http://127.0.0.1:3456/     # via orchestrator
py TOOLS/ash.py --url http://127.0.0.1:3456/    # identical, standalone
vibe ash --url http://127.0.0.1:3456/           # after .\install_vibe_cli.ps1
```

All three end in the same `main()`. There is no second code path to keep in sync.

---

## 2. `VibeTool` — the contract

Every tool subclasses it (`TOOLS/vibe_core.py:329`). Understand the base class and you
understand 68 tools at once.

```python
class VibeTool:
    def __init__(self, name, description)      # identity, paths, registers
    def log(self, message, type="info")        # console + per-tool session log
    def banner(self)                           # ASCII header
    def safe_request(...)                      # the only HTTP client
    # registers
    def record_finding(...)                    # → logs/findings.jsonl
    def get_surface(self) / update_surface()   # → logs/attack_surface.json
    def save_session(...) / load_session()     # → vibe_session.json
    # baselines (the false-positive killers)
    def baseline_probe(base_url)               # random token path
    def calibrate_soft_404(base_url)           # root + nonsense control path
    def is_soft_404(status, body)
    def is_waf_challenge(status, body, headers)
    # concurrency
    def parallel_requests(tasks, max_workers=20)
```

### 2.1 Identity and paths (`__init__`, line 330)

| Attribute | Default | Override |
| :-- | :-- | :-- |
| `name` | passed by subclass | — |
| `version` | root `VERSION` file | — |
| `session_file` | `vibe_session.json` | `VIBE_SESSION_FILE` |
| `log_dir` | `logs/` | `VIBE_LOG_DIR` |
| `findings_file` | `logs/findings.jsonl` | `VIBE_FINDINGS_FILE` |
| `surface_file` | `logs/attack_surface.json` | `VIBE_SURFACE_FILE` |

The env overrides are not decoration. `live_dashboard.py` sets all four to a temp dir before
spawning tools, so a dashboard demo never pollutes your real engagement register. Same trick
works for you: point `VIBE_LOG_DIR` at `logs/run-2026-12-06/` per engagement.

### 2.2 `safe_request` (line 646)

The single HTTP path. It does five things in a fixed order:

1. **Privacy UA.** If privacy mode is on, `privacy_user_agent(self.name)` plus `DNT: 1`,
   `Sec-GPC: 1`. Off, it uses a stock Chrome UA. Either way your real fingerprint never goes out.
2. **Accept header** — a browser-shaped one, so WAFs do not reject on shape alone.
3. **Auth context.** `auth_context()` (line 216) reads the cookie / UA / extra headers from
   `VIBE_COOKIE`, `VIBE_UA`, `VIBE_HEADERS`, or a JSON file at `VIBE_AUTH_FILE`. This is how
   you test the authenticated surface: capture a session once, export it, forget about it.
4. **Body encoding.** Dict → JSON, `Content-Type: application/json` unless you set one.
5. **`urllib`, not `requests`.** Stdlib only. `timeout` (default 10s) and `follow_redirects`
   are per-call. `follow_redirects=False` routes through a no-redirect opener (line 291) so
   a 302 comes back as a 302 — which is what open-redirect and auth-bypass checks need.

Returns `(status, body_text, headers)` and **never raises**. Status `0` plus the exception
string is the failure value. That means a dead target produces a clean "no findings" run
rather than a traceback — which is also how you can silently get a false negative. Check for
`status == 0` in any run you care about.

`_CaseInsensitiveHeaders` (line 299) exists because real servers lie about header case and
`headers.get("Content-Security-Policy")` should not miss `content-security-policy`.

### 2.3 The findings register (line 435)

```python
self.record_finding(
    title="Weak JWT HMAC Signing Secret ('secret')",
    severity="critical",
    location=url,
    evidence="HMAC signature verified offline against dictionary secret 'secret'.",
    recommendation="Use a cryptographically random 256-bit+ secret or RS256/EdDSA.",
    cwe="CWE-326",
    owasp="A02:2021-Cryptographic Failures",
)
```

Writes one JSON line to `findings.jsonl`, deduped on `(tool, title, location)`, redacted
through `sanitize_data`, and printed as `[FINDING] SEVERITY: title @ location`.

Field contract — `lmx`, `sarif_export` and `live_dashboard` all read exactly this:

| Field | Used by |
| :-- | :-- |
| `tool`, `title`, `location` | dedupe key, everywhere |
| `severity` | `critical` / `high` / `medium` / `low` / `info` — drives SARIF level and the CI gate |
| `evidence` | SARIF message body, dashboard row |
| `recommendation` | the fix text in the report |
| `cwe`, `owasp` | SARIF rule IDs, dashboard grouping |
| `timestamp`, `version` | provenance |

The dedupe matters more than it looks. `attack` runs 32 tools in sequence; without dedupe
one missing header produces nine identical rows and the report becomes unreadable.

### 2.4 The attack-surface graph (lines 488, 508)

A shared JSON document the crawl-phase tools write and the probe-phase tools read.

```python
self.update_surface(endpoints=["/api/user", "/api/chat"], params=["id"])
surface = self.get_surface()      # {"endpoints": [...], "agent_profile": {...}, ...}
```

`agent_profile` is the piece worth knowing: `bot_breaker` stores the winning bypass profile
there (headers, cookie jar, persona), and `hyperion` reads it back at line 978 so a load run
inherits the bypass instead of rediscovering it. That is the graph doing real work — state
carried between tools that never imported each other.

### 2.5 Baselines — how a tool avoids lying (lines 560–645)

This is the most important design decision in the repo and the one most scanners get wrong.

```python
self.calibrate_soft_404(base_url)          # fetch / and /__vibe_baseline_control_9f3a2c1e__
if self.is_soft_404(status, body):         # 200 but it is the app shell → not a finding
    continue
if self.is_waf_challenge(status, body, h): # 403 with "Just a moment..." → not a 403 finding
    continue
```

Three separate traps this closes:

| Trap | What happens without it | Who closes it |
| :-- | :-- | :-- |
| Catch-all routing | SPA returns 200 + shell for `/anything`; every route discovery tool reports 40 "exposed endpoints" | `calibrate_soft_404` + `is_soft_404` |
| WAF interstitial | Cloudflare returns 403 HTML on a blocked request; scanner reports "403 = endpoint exists" | `is_waf_challenge` |
| Enumeration oracle | Login responds in 120ms for unknown users, 400ms for known; no single request proves anything | `timebomb`, `timing_enum` |

`is_catch_all(root_body, control_body, candidate_body)` at line 706 is the comparison. It
normalizes whitespace, caps at 4000 chars, then checks three things in order: identical to
control, identical to root when root is HTML, or one is a prefix of the other in the first
200 chars. Blunt on purpose — a cleverer heuristic produces cleverer false negatives.

---

## 3. Orchestration

### 3.1 `scan` — eight phases, fixed order (`vibe.py:815`)

```
0  bot_breaker        is there a robot gate, and can it be passed
1  ash                domain/DNS/TLS/tech fingerprint
2  cloud_scout        Cloudflare / AWS / Vercel edge architecture
3  vibe_headers       security policy headers
4  ghost              exposed sensitive files
5  nextjs_rsc_audit   CVE-2025-29927, RSC flight, __NEXT_DATA__
6  asymmetric_probe   CPU/DB/LLM cost amplification
7  leep               logic-flow / auth bypass
```

Then it writes the session target and prints where the logs are. `scan` is a *survey*: it
answers "what does this surface look like". It does not confirm exploitation.

### 3.2 `attack` — five phases, 32 tools (`vibe.py:71`)

```
1  Recon & Discovery        bot_breaker ash spider ghost api_finder openapi_scout cloud_scout
2  Headers, Edge, Transport vibe_headers corscan phantom header_inject smuggle_probe waf_evade
3  Auth, Middleware, ACL    nextjs_rsc_audit leep aukdoc jwt_forge axios random_roll
4  Injection & Input        authdoc fuzz_vibe biz_logic redirect traversal_sniper
                            ssrf_probe prompt_injector timebomb
5  Secrets & Data Exposure  asymmetric_probe env_probe deep_extract key_stealer credit_drain
```

Phase 6 (load) is not in that list. It is appended only if the host passes the trust check
(`vibe.py:887`), and it is skipped by `--skip-load`.

The ordering is not arbitrary — later phases consume earlier findings. Recon fills the
surface graph, so `asymmetric_probe` in phase 5 knows which paths exist. `attack` is
stateful across phases even though each tool is a separate process.

### 3.3 `multi` — parallel targets (`vibe.py:299`)

```powershell
py vibe.py multi scan --targets http://127.0.0.1:5500/ http://127.0.0.1:5600/ --jobs 2
py vibe.py multi scan --allow-external --targets https://owned.example --jobs 1
```

Local/private targets run without ceremony. External targets require `--allow-external` and
a typed `I AM AUTHORIZED`, and load/stress is forced off for them regardless of what else
you pass. Each target gets its own `run_dir` so findings do not interleave.

### 3.4 Reporting (`TOOLS/lmx.py`, `TOOLS/sarif_export.py`)

```powershell
py vibe.py report                        # → VIBE_DASHBOARD.html
py vibe.py sarif --fail-on critical      # → reports/vibe.sarif, vibe-junit.xml, findings_summary.json
```

`lmx` reads `findings.jsonl` as the primary source and falls back to grepping session logs
for `CRITICAL`/`HACK` lines — so old runs still appear. `sarif` does the same, then maps each
finding to a SARIF rule via `DEFAULT_TOOL_TAXONOMY` (vibe_core, per-tool CWE/OWASP defaults).
`--fail-on` is the CI gate: exit 1 when any finding meets or exceeds the threshold.

---

## 4. Storage layout — what each artifact is for

```
logs/
  findings.jsonl              the register. Source of truth. Append-only.
  attack_surface.json         cross-tool state: endpoints, params, agent_profile
  <tool>_session.log          console transcript, redacted, one per tool
  locked_cli_access.log       every locked-tool attempt, allowed or refused
  bot_breaker_profile.json    last winning bypass profile
reports/
  vibe.sarif                  → GitHub Advanced Security
  vibe-junit.xml              → Jenkins / GitLab CI
  findings_summary.json       → your own tooling
  senoria_findings.json       → senoria's structured output
vibe_session.json             current target
VIBE_DASHBOARD.html           the executive view
```

Two rules that save you pain:

1. **Never hand-edit `findings.jsonl` between runs.** It is an append-only evidence log. If
   a finding is wrong, fix the tool or delete the whole run and redo it — an edited evidence
   file is worse than no evidence file.
2. **One `VIBE_LOG_DIR` per engagement.** Otherwise target A's findings end up in target B's
   report, and the disclosure goes out wrong.

---

## 5. A request, end to end

Chase one real request through every layer. This is the exercise that makes the rest
obvious.

```
py TOOLS/jwt_forge.py --url http://127.0.0.1:3456/api/admin

  jwt_forge.main()                          argparse
   └ JWTForge().run(url)                    subclass of VibeTool
      ├ self.banner()                       prints header
      ├ self.safe_request(url)              → VibeTool.safe_request
      │   ├ privacy_enabled()? UA + DNT     
      │   ├ auth_context()                  VIBE_COOKIE / VIBE_AUTH_FILE
      │   ├ urllib Request(..., timeout=10)
      │   └ return (status, body, headers)  never raises
      ├ baseline captured (200 vs 401?)     the discriminator
      ├ forge tokens (alg:none, HS256 'secret', kid traversal)
      ├ self.safe_request(..., headers={"Authorization": f"Bearer {t}"})
      ├ status flips 401 → 200?
      │    └ self.record_finding(...)       → logs/findings.jsonl
      └ self.log("[FINDING] CRITICAL: ...") → console + logs/jwt_forge_session.log

  later:
py vibe.py sarif
   └ SARIFExporter._collect_findings(logs/)  reads findings.jsonl
      └ DEFAULT_TOOL_TAXONOMY["jwt forge"]   CWE-347 / A02:2021
      └ reports/vibe.sarif                   rule per CWE, level from severity
```

Every tool in the repo is that shape. Once you can predict the third line, you can read any
of them in two minutes.

---

## 6. Where to look when a tool misbehaves

| Symptom | First place to look |
| :-- | :-- |
| Tool exits 0, prints nothing useful | `logs/<tool>_session.log` — output is there even when the console scrolled |
| "0 findings" on a target you know is broken | `status == 0` in the log means the request failed; check the target is up and the path is right |
| Every route "exposed" | baseline calibration did not fire; check `calibrate_soft_404` ran and what the root/control bodies were |
| Finding missing from the report | it never reached `findings.jsonl`; the tool logged but did not call `record_finding` |
| `AttributeError: ... has no attribute ...` | a tool called a base-class method that does not exist — see [`REPAIRS.md`](REPAIRS.md) and run `py STUDY/audit_tool_api.py` |
| Locked tool refuses in a script | by design; `vb/cli.py:_confirm_locked` fails closed when stdin is not a TTY |

Next: [`03-tools.md`](03-tools.md) — the reference you will actually keep open.
