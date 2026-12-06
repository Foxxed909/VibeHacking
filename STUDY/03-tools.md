# 03 — Tool Reference

68 runnable tools. Every CLI below was executed with `-h` against the current tree, and the
ones marked ✅ were run against NovaChat while writing this.

**How to read "Trust"**

| Mark | Meaning | What you must do |
| :-- | :-- | :-- |
| **A** | Reads the result back — injects a canary, observes the effect | Still account for the canary path; A-rank tools are rarely wrong |
| **B** | Differential — compares against a baseline or a control response | Confirm the baseline was sane; diff tools fail loudly when it isn't |
| **C** | Signature/heuristic — pattern match on a response | Treat as a hypothesis, never a finding |
| **D** | Destructive/load — changes state or applies pressure | Scope gate + your judgment, always |

---

## Recon & Discovery — phase 1

| Tool | Invocation | Proves | Lies like | Trust |
| :-- | :-- | :-- | :-- | :-- |
| `ash` | `py TOOLS/ash.py --url URL` | DNS records, TLS posture, tech/WAF fingerprint, public path probe | Never fabricates a finding; its tech list is pattern-matching only | C |
| `spider` | `py TOOLS/spider.py --url URL --depth 2` | Enumerated routes + forms from links | Reports link text as endpoints; SPAs yield one route | B |
| `ghost` | `py TOOLS/ghost.py --url URL` ✅ | Exposed backups, dotfiles, `.git`, source maps | On an SPA, every path returns 200 — it calibrates, but a partial catch-all still slips | B |
| `api_finder` | `py TOOLS/api_finder.py --url URL` | Undocumented API paths | Guessed paths that soft-404 | B |
| `api_check` | `py TOOLS/api_check.py --url URL` | Status/shape of one route | Nothing; it is a probe | A |
| `openapi_scout` | `py TOOLS/openapi_scout.py --url URL` ✅ | Exposed OpenAPI/Swagger spec, GraphQL introspection, batching | An *advertised* spec is a finding, not a vulnerability — grade it by what it documents | A |
| `cloud_scout` | `py TOOLS/cloud_scout.py --url URL [--targets ...]` | CF-cached sensitive responses, exposed `.env.local`, source maps, listable S3, `.aws/credentials` | Cache miss ≠ leak; a 200 on `/env` on a dev server is real, on Vercel edge is usually a rewrite | B |

✅ NovaChat: `openapi_scout` → `EXPOSED SCHEMA: /openapi.json (6 paths)` recorded HIGH.

---

## Availability (no-load)

| Tool | Invocation | Proves | Trust |
| :-- | :-- | :-- | :-- |
| `noloader` | `py TOOLS/noloader.py --url URL --health -t 30s --expect-text ok` | Uptime %, p50/p95/max latency, flapping — serial probes only | A |

`noloader` is the tool you run against production you own. It never loads anything, so it is
safe on a live site during business hours. The default mode is inverted: it confirms a URL
stays *down* for a window.

---

## Headers, transport, edge — phase 2

| Tool | Invocation | Proves | Lies like | Trust |
| :-- | :-- | :-- | :-- | :-- |
| `vibe_headers` | `py TOOLS/vibe_headers.py --url URL` ✅ | Which security headers are missing/weak, with a 0–100% score | Context-aware already: HSTS on plain HTTP is reported N/A, `X-XSS-Protection` absence is a PASS | A |
| `corscan` | `py TOOLS/corscan.py --url URL` | Reflected origins, credentialed wildcard | `Access-Control-Allow-Origin: *` without credentials is not a finding | B |
| `phantom` | `py TOOLS/phantom.py --url URL [--token JWT]` | Cookie flags (HttpOnly/Secure/SameSite), `alg:none`, weak HS256 secret offline | Cracking a weak secret only proves weak *if* the token is real | A |
| `header_inject` | `py TOOLS/header_inject.py --url URL` | Host-header poisoning, CRLF injection | Reflected Host in a redirect is a finding only if it reaches a Link or redirect | B |
| `smuggle_probe` | `py TOOLS/smuggle_probe.py --url URL` ✅ | Sensitive responses missing `Cache-Control: no-store`, TRACE/XST, `X-HTTP-Method-Override` | A JSON API returning user data is only "sensitive" if it needs auth | B |
| `bot_breaker` | `py TOOLS/bot_breaker.py --url URL [--fetch]` | Whether a robot gate can be passed and which persona passes it | Passing a bot gate is not a vulnerability; it is a precondition | B |
| `waf_evade` | `py TOOLS/waf_evade.py --url URL` | 16KB padding, unicode escaping, content-type confusion, HPP, spoofed-IP bypass | A 200 on a blocked request may just be the WAF in monitor mode | C |

✅ NovaChat: `vibe_headers` → 0% (0/5 applicable), missing CSP + X-Frame-Options recorded
CRITICAL. `smuggle_probe` → 3 findings, `no-store` missing on `/api/user` and `/api/config`.

---

## Auth, middleware, access control — phase 3

| Tool | Invocation | Proves | Lies like | Trust |
| :-- | :-- | :-- | :-- | :-- |
| `nextjs_rsc_audit` | `py TOOLS/nextjs_rsc_audit.py --url URL` ✅ | CVE-2025-29927 bypass via `x-middleware-subrequest`, RSC flight leaks, `Next-Action` invocation, `__NEXT_DATA__` / `/_next/data/<buildId>` exposure | Only meaningful on a Next.js target; on anything else it is five wasted probes | B |
| `leep` | `py TOOLS/leep.py --url URL` ✅ | Logic-flow / auth-bypass surfaces reachable unauthenticated | "No obvious surfaces beyond baseline" is honest but narrow | B |
| `aukdoc` | `py TOOLS/aukdoc.py --url URL` | Baseline-aware auth bypass and privilege escalation | Needs an authenticated baseline to mean anything | B |
| `jwt_forge` | `py TOOLS/jwt_forge.py --url URL [--token JWT] [--pubkey PEM]` | `alg:none` stripping, offline HS256/384/512 crack + live forgery, `kid` traversal/SQLi, RS256→HS256 confusion, embedded-JWK trust, `exp` not enforced | A forged token that works on `/api/admin` is a real finding; a cracked secret is only real if that secret signs a live token | A |
| `axios` | `py TOOLS/axios.py --url URL` | IDOR on path `/<id>` and `?id=<id>` | Sequential-integer 200s on a public resource | B |
| `random_roll` | `py TOOLS/random_roll.py --url URL --check-weak` | Weak password acceptance, lockout absence, enumeration | Registration succeeding during a policy audit is expected | C |
| `authcheck` | `py TOOLS/authcheck.py --url URL [--cookie ...]` | Whether a captured session is really authenticated (CHALLENGED / ANONYMOUS / AUTHENTICATED / REACHED) | — | A |

`jwt_forge` is the highest-value tool in the repo for a JWT app, and the one where "worked"
and "vulnerable" diverge most. A success on `/api/admin` is proof. A success on `/public` is
nothing.

---

## Injection & input — phase 4

| Tool | Invocation | Proves | Lies like | Trust |
| :-- | :-- | :-- | :-- | :-- |
| `exploit_final` | `py TOOLS/exploit_final.py --url POST_ENDPOINT --field text --check-url READ_URL` ✅ | Reflected or stored XSS — injects a unique canary, reads it back, reports only if unescaped | The only lie is scope: stored XSS needs the read-back URL to be the surface a victim actually loads | **A** |
| `blind_sqli` | `py TOOLS/blind_sqli.py --url "URL?q=x" --param q [--method POST --data "..."]` | Boolean, time-based and error-based SQLi | Time-based is noise-sensitive; a 4s delay on a loaded host lies both ways | B |
| `ssti` | `py TOOLS/ssti.py --url URL --param p [--field f] [--method POST]` | Template injection via arithmetic evaluation | Reflection of `{{7*7}}` without `49` is not SSTI | A |
| `nosqli` | `py TOOLS/nosqli.py --url URL [--user admin]` | NoSQL operator injection (`$ne`, `$gt`) | Works only against Mongo-ish backends | A |
| `deserial` | `py TOOLS/deserial.py --url URL [--endpoint /x --field data]` | Insecure deserialization via a whoami probe | Needs a `--whoami` observable to prove execution | A |
| `fuzz_vibe` | `py TOOLS/fuzz_vibe.py --url URL [--param q]` | Parameter handling stability under payloads | "Handled safely" means no crash, not no bug | C |
| `biz_logic` | `py TOOLS/biz_logic.py --url URL` | Business-logic and parameter pollution | Most findings are design questions, not bugs | C |
| `redirect` | `py TOOLS/redirect.py --url URL [--canary https://evil.example]` | Open redirect | Only when the browser would actually follow it | A |
| `traversal_sniper` | `py TOOLS/traversal_sniper.py --url URL [--app-root /var/www/app]` | Path traversal / LFI for `.env`, config | Absolute-path payloads need the real root; `--app-root` is what makes it precise | A |
| `ssrf_probe` | `py TOOLS/ssrf_probe.py --url URL [--oob URL] [--schema file --schema gopher]` | SSRF via fetch/instruct-style endpoints | Without `--oob` you only see synchronous responses — blind SSRF needs your listener | B |
| `ssrf_cloud` | `py TOOLS/ssrf_cloud.py --url URL --param p [--self ORIGIN]` | SSRF into cloud metadata (169.254.169.254) and internal services | IMDSv2 blocks it — a miss is not proof of safety | A |
| `prompt_injector` | `py TOOLS/prompt_injector.py --url URL` ✅ | LLM prompt injection, persona leak, model enumeration | Only meaningful against an LLM endpoint; a chat endpoint echoing your input is not injection | B |
| `timebomb` | `py TOOLS/timebomb.py --url URL --rounds 20 --threshold 100` ✅ | Timing oracle (user enumeration, token comparison) | Requires the rounds; default 20 exists because 8 lied | B |
| `graphql_raider` | `py TOOLS/graphql_raider.py --url URL [--endpoint /graphql]` | Introspection enabled, batching abuse, depth attacks | Introspection on a public schema is a design choice | B |
| `racer` | `py TOOLS/racer.py --url URL --endpoint /x --count 20 --success MARKER` | Race conditions / limit overrun | Needs a `--success` marker or it proves nothing | B |
| `race_register` | `py TOOLS/race_register.py --url URL --register /signup --login /login` | Registration race → account takeover | — | B |
| `timing_enum` | `py TOOLS/timing_enum.py --url URL --login /login --known alice` | Username enumeration by timing | Needs a known-good username | B |
| `smuggler` | `py TOOLS/smuggler.py --url URL [--threshold 5]` | CL.TE / TE.CL request smuggling | Most "findings" are connection resets | C |

---

## Secrets & data exposure — phase 5

| Tool | Invocation | Proves | Lies like | Trust |
| :-- | :-- | :-- | :-- | :-- |
| `key_stealer` | `py TOOLS/key_stealer.py --url URL [--show-keys]` ✅ | Multi-vector key extraction: injection, error trace, header oracle, config endpoints, SSRF, process env | A regex hit on `sk-or-...` in a page is a *candidate*; four independent vectors returning the same key is proof | B |
| `deep_extract` | `py TOOLS/deep_extract.py --url URL` | Focused API-key extraction from a known sink | Same candidate-vs-proof distinction | B |
| `senoria` | `py TOOLS/senoria.py --scan URL --i 4 -w 72 [--show-keys]` | Leaked keys in served pages, JS bundles, config | Minified bundles produce entropy false positives; `--show-keys` is localhost-only by design | B |
| `env_probe` | `py TOOLS/env_probe.py --url URL` | Env-var and stack-trace leakage | A stack trace is a finding even without a secret in it | A |
| `asymmetric_probe` | `py TOOLS/asymmetric_probe.py --url URL` ✅ | 1-request-equals-N-cost bottlenecks: image resize abuse, GraphQL batching, wildcard DB scans, unauthenticated LLM endpoints | A slow response is not amplification; it needs the baseline ratio | B |
| `credit_drain` | `py TOOLS/credit_drain.py --url URL [--rounds 20 --concurrency 4]` | API credit/rate-limit drain | Rate limits make this a 429 study more than a finding | D |
| `exploit_vault` | `py TOOLS/exploit_vault.py --log-url URL` | Generates a localStorage-exfil payload for a *confirmed* sink | It is a PoC generator, not a scanner — never a finding on its own | D |

✅ NovaChat: `key_stealer` found 4 independent vectors returning the same 58-char
`sk-or-v1-…` value. That is the strongest finding in the practice target.
✅ `asymmetric_probe` → unauthenticated `/api/chat` executes with no key → HIGH.

---

## Load & stress (gated)

| Tool | Invocation | Gate | Trust |
| :-- | :-- | :-- | :-- |
| `storm` | `py TOOLS/storm.py --url URL --url-check` | localhost/private, or host in `authorized_targets.txt` + typed confirm | D |
| `vibe_api` | `py TOOLS/vibe_api.py --url JSON_ENDPOINT` | same family | D |
| `maelstrom` | `py vibe.py maelstrom -t URL -d 20s -r 50 -w 32` | Go binary; trust list; public capped at 9999.99 rps / 256 workers | D |
| `hyperion` | `py TOOLS/hyperion.py -t URL -P ramp -r 20 -d 30s --guard XXLMILLEAMEAN` | guard constant + trust list | D |

`hyperion` is the serious one: dual Go/Python engine, profiles (`constant ramp step spike
sawtooth stress-knee`), multi-endpoint weighting, Reservoir-sampled p50→p99.9 + jitter,
circuit breaker, and SLO gates (`--slo-p95`, `--slo-err-pct`) that exit non-zero for CI.

Read the gate as a scope contract, not an obstacle: `--guard XXLMILLEAMEAN` exists so a
load run can never be a stray keystroke.

---

## Reporting & session

| Tool | Invocation | Produces |
| :-- | :-- | :-- |
| `lmx` | `py vibe.py report` | `VIBE_DASHBOARD.html` — executive view, CWE/OWASP register |
| `sarif_export` | `py vibe.py sarif [--fail-on critical]` | `reports/vibe.sarif`, `vibe-junit.xml`, `findings_summary.json` |
| `live_dashboard` | `py vibe.py dashboard [--port 8080]` | Live web UI: launch scans, view bypass profiles, HDR telemetry |
| `poc_gen` | `py TOOLS/poc_gen.py --type xss --url URL` | Standalone PoC file (xss / csrf / cors / clickjacking) |
| `vuln_chain` | `py TOOLS/vuln_chain.py --findings logs/findings.jsonl --dot-out chain.dot` | Chaining graph — which findings combine into a real path |
| `findings` | `py TOOLS/findings.py` | Register summary |
| `seagull` | `py TOOLS/seagull.py --log raw.log --out clean.log` | Noise-filtered log |
| `backer` | `py TOOLS/backer.py --source logs --dest backup/` | Session backup |
| `void` | `py vibe.py clean` / `--db path.sqlite` | Scrubs injected payloads from a target DB |
| `codex_boot` | `py vibe.py codex [--ultra]` | Compact workspace snapshot for an agent's context |

`vuln_chain` and `codex_boot` are the two underused tools. The first turns a flat findings
list into an attack narrative; the second is what you feed an LLM when you want it oriented
in ~50 lines instead of 4000.

---

## AI / orchestration

| Entry | Invocation | Notes |
| :-- | :-- | :-- |
| `vibe_agent` | `py TOOLS/vibe_agent.py --url URL --auth "I AM AUTHORIZED TO TEST THIS TARGET" --mode both` | VibeAgent + BreakAgent threads on free OpenRouter models; mandatory attestation string |
| `claude.py` | `py claude.py` (see `05-agent-and-mcp.md`) | Claude picks the tools adaptively and writes the report |
| `recon_ai` | `py TOOLS/recon_ai.py --findings logs/findings.jsonl` | LLM synthesis of the surface (needs a key) |
| `mcp_probe` | `py TOOLS/mcp_probe.py --url URL [--authed]` | Audits an MCP server endpoint — the newest attack surface in this whole field |
| `oauth_abuse` | `py TOOLS/oauth_abuse.py --url "/authorize?client_id=...&redirect_uri=..."` | OAuth/OIDC flow abuse (redirect_uri, state) |
| `attack_run` | `py TOOLS/attack_run.py` | Legacy ad-hoc driver; `vibe.py attack` supersedes it |

`mcp_probe` is worth a session of its own. Every company now exposes a tool surface to an
LLM, and the auth model is usually "it's internal."

---

## Off-topic (WiFi) — not part of the web-app flow

| Tool | Invocation | Note |
| :-- | :-- | :-- |
| `vibe_recon` | `py TOOLS/vibe_recon.py` | WiFi environment scout |
| `vox` | `py TOOLS/vox.py` | WiFi intruder detector |

The catalog flags these for a future `network/` split. They do not share the web model, so
their findings never reach `findings.jsonl`.

---

## The grading habit

Every row above has a "lies like" column because that column is the actual skill. Three
questions, in order, before you believe any finding:

1. **Did the tool observe the effect, or infer it?** (`exploit_final` observed. `ghost`
   inferred from a 200.)
2. **Was the baseline sane?** A differential tool that never calibrated is a random number
   generator with good formatting.
3. **Does the evidence line contain a fact or a description?**
   `"HTTP 200 (612 bytes)"` is a description. `"canary vibe464aeee reflected unescaped in
   response body"` is a fact.

Only the third kind goes in a report you sign.

Next: [`04-lab.md`](04-lab.md) — put all of it under your hands.
