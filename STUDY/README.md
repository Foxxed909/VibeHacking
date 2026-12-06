# VibeHacking — Study Pack

A working curriculum for the toolkit in this repo: what "vibe hacking" actually means,
how this codebase is built, how each tool works, and how to run a full assessment from
recon to a signed-off report.

Everything here was executed against the bundled practice target (`testapp/app.py`,
"NovaChat") on this machine before it was written down. If a command is in this pack, it
ran.

---

## What you can do when you finish

| After | You can |
| :-- | :-- |
| Session 1 | Explain vibe hacking to someone else without hand-waving, and say where it works and where the research says it fails |
| Session 2 | Trace a request through `vibe.py` → tool → `vibe_core` → target, and read `logs/` correctly |
| Session 3 | Pick the right tool for a hypothesis instead of running all 32 |
| Session 4 | Run a full lab assessment on NovaChat and land every planted bug |
| Session 5 | Patch a finding, replay the exact attack, and prove the fix holds |
| Session 6 | Produce the report, the SARIF file, and the CI gate |
| Session 7 | Drive the toolset from an LLM agent (Claude Code / local models) or bring in external MCP tooling |

---

## The pack

| File | Contents |
| :-- | :-- |
| [`01-landscape.md`](01-landscape.md) | The term, the 2025–2026 record, the autonomy ladder, the tool landscape outside this repo |
| [`02-architecture.md`](02-architecture.md) | How this toolkit is wired — `VibeTool`, the request pipeline, the registers, the gates |
| [`03-tools.md`](03-tools.md) | Verified reference for all 68 runnable tools: invocation, what it proves, how it lies |
| [`04-lab.md`](04-lab.md) | Eight graded exercises against NovaChat, plus patch-and-replay and reporting |
| [`05-agent-and-mcp.md`](05-agent-and-mcp.md) | Driving the toolset with an agent; wiring external MCP servers; prompt patterns and failure modes |
| [`06-defense.md`](06-defense.md) | The other side: what this looks like to a defender, and how to harden against it |
| [`REPAIRS.md`](REPAIRS.md) | What was broken in the base class when this pack was written, and what the fix was |

Read 01 and 02 before running anything. 03 is reference — keep it open beside the terminal.

---

## Prerequisites

```powershell
py --version                 # 3.8+ required, this machine has 3.14
cd C:\Users\HP\VibeHacking
py vibe.py list              # 68 tools should list
```

Standard library only. No `pip install`. Go is optional and only needed for
`maelstrom` and `hyperion`'s Go engine.

---

## The one-screen mental model

```
you
 └─ vibe.py <command> [args]           orchestration (scan / attack / multi / report / sarif)
     └─ vb/cli.py                       `vibe <tool>` global shim → dispatches to TOOLS/<tool>.py
         └─ TOOLS/<tool>.py             one hypothesis per tool, subclasses VibeTool
             └─ VibeTool.safe_request   shared HTTP client: privacy UA, auth context,
                 │                        timeout, redirect control, catch-all awareness
                 ├─ record_finding(...)  → logs/findings.jsonl      (the register)
                 ├─ update_surface(...)  → logs/attack_surface.json (the graph)
                 └─ log(...)             → console + logs/<tool>_session.log
```

Three properties matter more than any single tool:

1. **Every tool is a falsifiable claim.** `exploit_final` does not say "possibly XSS"; it
   injects a canary and reads it back. Trust the ones that read back.
2. **The register is the deliverable.** Console output is theatre for you. `findings.jsonl`
   is what `report` and `sarif` and the dashboard consume. A finding that never reaches the
   register did not happen.
3. **Baselines gate everything.** NovaChat is not an SPA, but `ghost`, `api_finder`,
   `openapi_scout` and `nextjs_rsc_audit` all calibrate against a nonsense path first. On a
   real Next.js app, an uncalibrated scanner reports every route as exposed. This is the
   single largest source of false positives in the entire category of tooling.

---

## Ground rules (mechanical, not moral)

The repo enforces its own gates. Learn them because they change what a command does:

| Gate | Where | Behavior |
| :-- | :-- | :-- |
| Load-test allowlist | `authorized_targets.txt` via `vibe.py trust add <host>` | `storm`, `maelstrom`, `hyperion` refuse public hosts not listed. Wildcards rejected on purpose |
| Typed confirmation | `TOOLS/locked/README.md`, `vb/locked/manifest.json` | Locked tools require the exact phrase; refusals are logged to `logs/locked_cli_access.log` |
| Privacy mode | `TOOLS/privacy_guard.py`, `VIBE_PRIVACY_MODE` | Default on. Redacts host, IPs, emails, cookies, tokens, user paths from logs and reports |
| Non-interactive refusal | `vb/cli.py:_confirm_locked` | In a script or agent loop, locked tools fail closed instead of hanging on `input()` |

The lab in this pack never touches any of these — everything runs against `127.0.0.1`.

---

## Fast start

```powershell
cd C:\Users\HP\VibeHacking

# 1. target up
Start-Process py -ArgumentList "testapp/app.py","--port","3456"
Start-Sleep 3

# 2. full audit chain, no load phase
py vibe.py attack http://127.0.0.1:3456/ --skip-load

# 3. receipts
py vibe.py report          # VIBE_DASHBOARD.html
py vibe.py sarif           # reports/vibe.sarif + JUnit + JSON summary
```

Then open `04-lab.md` and do it properly, one hypothesis at a time.
