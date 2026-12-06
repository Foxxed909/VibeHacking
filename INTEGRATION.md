# Branch integration — `solve/integrate-all`

All five diverged branches are merged into one line of history. Base: `main`
(`9fb45da`, 2026-11-28). Result version: **1.3.0**.

## What was merged

| Branch | Tip | Commits | Contribution |
|---|---|---|---|
| `codex/hyperion-measurement-integrity-20261108` | `b4f6948` | 2 | Hyperion response accounting, removed unsupported throughput claims, origin-scoped preflight credentials, Go/Python tests |
| `fix/audit-results-and-artifacts` | `e931c11` | 4 | Structured finding taxonomy, passive JWT findings without raw-token persistence, audit failure propagation |
| `feature/mael-security-divisions-20261115` | `10cf152` | 17 | `MAEL/` divisions (WEBSTRIKE, DOMAINOPS, EXPLOITLAB, CYBERRANGE), `mael_suite.py`, AD ACL control-path graph |
| `fix/main-reporting-and-release-metadata` | `3e10cd7` | 14 | Privacy-aware structured reporting, UTC timestamps outside redaction, session-summary API, artifact isolation |
| `internal` | `a358a80` | 37 | `benchmark` offline source health, `credstuff`, `intruder`, `csrf_forge`, `xxe_raider`, `takeover`, `redteam`, engagement notes, edition setup scripts |

The **`internal`** branch was merged as an *additive* graft, not a textual
three-way merge. It forks 30 commits behind `main`, so its shared-file snapshots
are older than what `main` already carries; taking those hunks would have
regressed the Nov-28 hardening (`jwt_forge`, `ssrf_probe`, `blind_sqli`,
`traversal_sniper`). Its genuinely new files were checked out on top, every
conflict and every deletion was resolved in favour of the integrated `main`, and
`landing.html` — which `internal` would have deleted — was kept.

## Semantic conflicts and how they were settled

**Attack-surface graph (`TOOLS/vibe_core.py`).** `main` persisted discovered
routes, params, and an agent profile (cookies, headers) in the session.
`fix/main-reporting-and-release-metadata` deliberately replaced that with
non-reversible observation counts, because a stored agent profile is reusable
credential material. Both behaviours are now in one contract:

- `update_surface(endpoints=, forms=, jwt_tokens=, tech=, **ignored)` records
  **counts only**, drops `session["surface"]`, and never writes values back.
- `get_surface()` returns the counts. When no counts exist, it falls back to a
  legacy read-only `session["surface"]` map so older session files keep working;
  that fallback is never refreshed.
- Consumers (`asymmetric_probe`, `smuggle_probe`, `hyperion`) already used
  `.get("endpoints") or []` guards, so the counts-only shape degrades cleanly.

**`safe_request`.** Kept the newer `main` signature (`follow_redirects`,
`timeout or 10`) — the reporting branch's older variant dropped redirect control
and the timeout compatibility test still passes against the new one.

**Hyperion on Windows consoles.** The banner glyphs raised `UnicodeEncodeError`
under cp1252 pipes and failed the CLI regression. `hyperion.py` now reconfigures
stdout/stderr to UTF-8 (matching `vibe.py`), and the test decodes with
`encoding="utf-8", errors="replace"`.

## Verification

- `python -m compileall` over `TOOLS/`, `vb/`, `MAEL/`, `tests/`, `everything2/`,
  `app.py`, `vibe.py`, `claude.py` — clean.
- `python -m unittest discover -s tests` — **37 tests, all pass**.
- `vibe.py list` / `vibe.py status` — CLI intact, new tools auto-discovered.
- New high-impact tools added to `vb/locked/manifest.json` and documented in
  `TOOLS/CATALOG.md`.

## Notes

- `VERSION` and `pyproject.toml` both at `1.3.0`; `test_release_metadata_matches`
  enforces the pair.
- Nothing was pushed. The integration lives on local branch `solve/integrate-all`.
- `STUDY/` is untracked working material and is left alone.
