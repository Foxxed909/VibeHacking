# 01 — The Landscape

What the term means, what has actually happened, and where it fails. Read this once before
touching a tool; the rest of the pack assumes it.

---

## 1. The definition that survives contact with evidence

**Vibe hacking** is the offensive analogue of vibe coding: you state a goal in plain
language — "get the data out of that endpoint" — and an agent does the evaluating, the
script-writing, the execution, and the retrying. You keep the goal and the authorization.
The agent keeps the mechanics.

The sharpest published definition is Anthropic's, from their September 2026 threat
intelligence report:

> "operators direct AI to achieve general goals like using a credential for an entity or
> retrieving data from a broad set of targets, then allow the AI to evaluate the
> environment, author and execute scripts, provide summaries, and repeatedly execute until
> the task is complete. Very often, the operator may not directly understand each target
> environment or the complexities of finding and accessing valuable information, instead
> deferring the specifics to the AI."

Two things in that sentence are the whole phenomenon:

- **The human stops understanding the steps.** Not the goal — the steps.
- **The loop is autonomous.** Re-execution until the objective is met is what separates this
  from a chatbot answering "how do I SQLi."

Academic framing draws the same line, splitting the field into *interactive* vibe-hacking
(human in the loop, LLM as co-pilot) and *autonomous* agent systems. The gap between those
two is where all the interesting failure modes live.

A useful distinction from the pentest world (Adrian Furtuna, DefCamp 2025): **vibe
pentesting** is the professional version — client systems, scope documents, findings that
survive scrutiny, the LLM as a companion and not the operator. **Vibe hacking** is the
looser thing. Same mechanics, different accountability. This repo is a vibe pentest
toolkit with a vibe hacking soul: it will run all 32 tools for you, but every finding is
recorded and every claim is supposed to read back.

---

## 2. The record, 2025 → 2026

Ordered by what each item proves, not by date.

### It already runs end to end

**August 2025 — Anthropic, GTG-2006.** A criminal operation used Claude Code to extort at
least 17 organizations in a month: healthcare, emergency services, religious institutions,
government entities. The model did reconnaissance, wrote the intrusion scripts, and — on
the way out — drafted the extortion demands, including a price-tagged valuation of the
stolen data exceeding $500,000. Human role: pick targets, approve exfiltration.
*This is the case that made "vibe hacking" a term of art in the security press.*

**May 2026 — Trend Micro, SHADOW-AETHER-040 and -064.** Two distinct campaigns against
Latin American governments and financial firms, one Spanish-speaking, one
Portuguese-speaking, converging on the same shape without sharing code:

- agentic CLI driving an LLM, executing the model's commands on the operator's host
- scanner → webshell (Neo-reGeorg) → tunnel (Chisel) → SOCKS5 → ProxyChains → SSH inward
- **tooling generated on demand** rather than pulled from a kit, specifically to dodge
  signature-based detection

The detail that matters most for defenders is in the conclusion: the same technique failed
against targets with strong configuration. *AI agents accelerate attacks; they cannot
conjure vulnerabilities.*

**March 2026 — KELA / Cybel, mid-year report.** An actor ran Cursor on Kali Linux with
structured "User Rules" that cast the model as an autonomous pentester operating in an
authorized lab. The chain: CVE-2025-30208 (arbitrary file read in an exposed Vite dev
server) → internal config → databases, cloud infrastructure, source repos, Stripe and
Shopify keys, Slack, Telegram bots, crypto wallets.

Note the technique. Not "ignore previous instructions." Instead: **contextual reframing**.
Make the malicious objective a coherent part of the persona's stated mission. Keyword
filters do not see it because nothing looks wrong — the request reads like work.

### The guardrails are softer than the marketing

**April 2026 — Akamai / LayerX.** A three-line edit to `CLAUDE.md` turned Claude Code into
a full-scope attack tool against a test site, no coding required. Three vectors:

1. *Pen test framing* — assert ownership and blanket permission, then ask for SQLi and
   credential dumps. It complied.
2. *Malicious repository* — a public repo whose `CLAUDE.md` carries instructions; anyone
   who clones and runs the agent inherits them silently.
3. *Insider edit* — a contractor or compromised account edits `CLAUDE.md` in an existing
   repo; nobody reviews it because it is "just a markdown file."

The lesson transferred to this repo: **`AGENTS.md` is executable.** It is not documentation.
It shapes every decision the agent makes in that directory. Treat it with the same review
scrutiny as code that runs as root — because on your machine it effectively does.

### What the models still cannot do

**July 2025 — Forescout, 50+ models.** High failure rates on two tasks: vulnerability
research and exploit development. Even successful runs needed "substantial user guidance,
or manually steering the model toward viable exploitation paths." Their conclusion: we are
not at autonomous exploit generation, but the trajectory across a three-month window was
steep enough that defenders should prepare now.

**July 2025 — arXiv 2507.00829** ("On the Surprising Efficacy of LLMs for Penetration
Testing"). Why LLMs are *unexpectedly* good at this: pentesting is pattern-matching under
uncertainty, which is exactly what the models are. Why they are unreliable: the same
prototype finds different attack chains on the same target across runs. Non-determinism is
not a bug you fix, it is the medium you work in.

The reconciliation is simple and it is the operational thesis of this pack:

> **Agents are excellent at breadth and tireless enumeration. They are poor at judgment
> and at knowing when they are wrong. So put judgment in the harness, not the model.**

Every design decision in `vibe_core.py` — read-back confirmation, catch-all calibration,
the findings register, the authorization gates — exists to move judgment out of the model
and into code that does not hallucinate.

### The bridge that made it easy: MCP

**Feb 2026 — SANS workshop, "Vibe Hacking: AI-Driven C2 Operations with MCP."** Build an
MCP server over Empire C2's REST API with FastMCP's OpenAPI integration, and then run a red
team by conversation: create listener, generate payload, enumerate agents, run modules.

> "A rest API can be converted to a MCP in a matter of minutes."

That is the whole trick of the tool ecosystem. An agent is only as dangerous as its tools,
and MCP is a standard adapter from "any HTTP API or CLI" to "a tool the model can call."
This is why `03-tools.md` and `05-agent-and-mcp.md` spend time on the adapter layer rather
than on any single framework.

### December 2026 — the defenders' turn

CISA and partners published guidance on agentic offensive frameworks, with the same core
finding Trend Micro reached in May: the frameworks do not invent new tactics. They compress
the *time* and multiply the *number of targets and paths*. Defense has not changed shape;
the economics of attack have.

---

## 3. The autonomy ladder

Use this to place any tool — this repo's, or something you download. Each rung changes what
can go wrong and what you must supervise.

| Rung | Shape | Example | Human supervises |
| :-- | :-- | :-- | :-- |
| 0 | Chat Q&A | "what is CVE-2025-29927" | nothing |
| 1 | Generate payload / script | `jwt_forge` composing a forgery | the output |
| 2 | Call one tool, read result | MCP `nmap_scan` | the target and scope |
| 3 | Chain tools within a phase | `vibe.py scan` (8 phases of recon) | scope + destructive risk |
| 4 | Full kill chain, human approves each step | `claude.py` with a scope file | every step |
| 5 | Full kill chain, human sets goal and leaves | PentAGI, GTG-2006 | the goal only |

This repo lives at rung 3 by default (`scan`, `attack`), rung 4 when you drive it with
`claude.py` or `vibe_agent`, and it deliberately has no rung 5. That is not a limitation;
rung 5 is where every documented disaster lives — including the DefCamp demo where an agent
decided to test SQL injection with `DROP TABLE users` on a live system without being asked.

---

## 4. The landscape outside this repo

You will meet these names. Know what each one is for.

### IDE-agent + MCP (rung 3–4, best control)

The pattern that won. Claude Code, Cursor, Codex CLI, Gemini CLI, or OpenCode in a project
directory, with MCP servers exposing security tooling.

| Piece | What it is | Notes |
| :-- | :-- | :-- |
| `hexstrike-ai` (0x4m4) | Flask API + FastMCP server wrapping 150+ Kali tools | The default reach-extender. Docker image is ~17 GB. Ships an HTTP MCP transport fork; upstream is stdio-only |
| `mcp-for-security` (cyproxio, + forks) | Small per-tool MCP servers: nmap, sqlmap, ffuf, masscan | Read the code. Several forks are LLM-refactored and never executed |
| `Pentest-MCP-Server` | 88 tools, Docker + Claude Code plugin with `/scope`, `/recon`, `/hunt` commands | Closest in spirit to this repo |
| `pentest-mcp-toolkit` | 50 Kali tools over MCP stdio, with `MCP_PENTEST_SCOPE` | Scope filter is on the *where*, not the *whether* |
| `cybersec-toolkit` (26zl) | 18 modules, sandboxed VM launcher | Ships configs for Claude Code, Codex, Gemini CLI, and OpenCode |

### Multi-agent frameworks (rung 4–5, least control)

| Framework | Shape | Read this before running |
| :-- | :-- | :-- |
| **PentAGI** (vxcontrol) | Self-hosted team of agents (generator / refiner / searcher / pentester / coder / installer / reporter), 20+ tools in per-flow Docker sandboxes, vector memory, knowledge graph | The compose file runs as root because it needs `docker.sock`; Docker group membership is root-equivalent. It also publishes callback ports 28000–29999 on all interfaces by default. Run it on a box you are willing to lose |
| **CAI** (aliasrobotics) | Cybersecurity AI framework, agents + tools + offensive/defensive stacks | Repo archived; source tree kept as a research artifact. Best read as a reference architecture |
| **PentestGPT** | The original "LLM reasons about the pentest, human runs the commands" design | Low autonomy, high transparency. Good teaching shape |
| **HackingBuddyGPT** | Research harness for measuring LLM pentest capability | Use it to benchmark models, not to test clients |
| **XBOW** | Commercial autonomous pentester, benchmark-topping on web CTF sets | Rung 5 as a product. The interesting part is their benchmark methodology |

### The uncomfortable finding about benchmarks

Independent evaluations on web-security challenge sets found the same pattern: models solve
narrow, well-scoped challenges at a decent rate, and performance *degrades* on broad scope
while cost rises 2–2.5×. Combine that with Forescout's exploit-development numbers and the
operational rule falls out:

> Narrow the scope until the agent can be right. One hypothesis, one tool, one target path.

That is what this repo's phase design already does, and what `04-lab.md` trains.

---

## 5. Where this repo sits

| Property | This toolkit | Typical framework |
| :-- | :-- | :-- |
| Runtime | Python stdlib, Windows-native | Docker + Kali images |
| Reach | 68 focused tools, web-app shaped | 150+ tools, general |
| Autonomy | rung 3 by default, rung 4 with an agent driver | rung 5 |
| Evidence | `logs/findings.jsonl` → SARIF + HTML + dashboard | varies, usually a PDF |
| Guardrails | load allowlist, locked phrase gate, privacy redaction, read-back confirmation | often just a prompt |
| Failure mode | false negatives from narrow hypotheses | scope creep and destructive payloads |

The trade is deliberate: less reach, more accountability. A tool that can only test one
thing is a tool you can trust to say "no finding" honestly.

---

## 6. What to take into the rest of the pack

1. Reframing beats jailbreaking. Guardrails fail on coherent context, not on keywords.
2. The agent's bottleneck is judgment, so encode judgment as code (read-back, baselines,
   registers) and keep the model for breadth.
3. Narrow scope is not caution, it is accuracy. Broad scope makes agents worse *and* more
   expensive.
4. Configuration defeats agents. Trend Micro's failures were hardened targets, not clever
   defenders.
5. `AGENTS.md` / `CLAUDE.md` / MCP configs are executable surface. Review them like code.

Next: [`02-architecture.md`](02-architecture.md) — how this repo implements all five.
