# VibeHacking tool inventory

Five files moved to [the archive](../backup/README.md). Their rows describe historical results. The current tree has 75 top-level Python files, including 70 CLI sweep entries.

Snapshot of main at 863d4b7 on 13 December 2026. The table counts source files, including wrappers and libraries. It excludes tests, configuration, documentation and assets. Hyperion has two implementation files. The locked directory contains documentation only.

## Reading the results

The [Python 3.9 job](https://github.com/Foxxed909/VibeHacking/actions/runs/49127878033/job/151123812584) returned zero for 74 of 77 Python processes. Python 3.12 passed the sweep. Exit codes alone cannot demonstrate that help appeared, that the assessment ran, or that findings were accurate. Purposes summarize the catalog and source headers. No assessment targets were used for this inventory.

| File | Purpose | Python 3.9 help sweep |
|---|---|---|
| [add_version_flags.py](add_version_flags.py) | Version metadata maintenance | Excluded |
| [api_check.py](api_check.py) | Single API endpoint checks | Exit 0 |
| [api_finder.py](api_finder.py) | API endpoint inventory | Exit 0 |
| [ash.py](ash.py) | Domain and web environment profiling | Exit 0 |
| [asymmetric_probe.py](asymmetric_probe.py) | Resource usage assessment | Exit 0 |
| [attack_run.py](attack_run.py) | Orchestration helper | Exit 0, helper only |
| [aukdoc.py](aukdoc.py) | Authentication boundary checks | Exit 0 |
| [authcheck.py](authcheck.py) | Browser session verification | Exit 0 |
| [authdoc.py](authdoc.py) | Input filter assessment | Exit 0 |
| [axios.py](axios.py) | Object access control review | Exit 0 |
| [backer.py](backer.py) | Session backup | Exit 0 |
| [benchmark.py](benchmark.py) | Offline source compilation benchmark | Exit 0 |
| [biz_logic.py](biz_logic.py) | Business logic checks | Exit 0 |
| [blind_sqli.py](../backup/TOOLS/blind_sqli.py) (archived) | Blind SQL injection assessment | Failed at startup |
| [bot_breaker.py](bot_breaker.py) | Automated challenge handling | Exit 0 |
| [cloud_scout.py](cloud_scout.py) | Cloud environment assessment | Exit 0 |
| [codex_boot.py](codex_boot.py) | Workspace summary | Exit 0 |
| [corscan.py](corscan.py) | Cross-origin policy checks | Exit 0 |
| [credit_drain.py](credit_drain.py) | API quota assessment | Exit 0 |
| [credstuff.py](../backup/TOOLS/credstuff.py) (archived) | Credential testing | Exit 0 |
| [csrf_forge.py](csrf_forge.py) | Cross-site request forgery checks | Exit 0 |
| [deep_extract.py](deep_extract.py) | Key exposure analysis | Exit 0 |
| [deserial.py](deserial.py) | Unsafe deserialization assessment | Exit 0 |
| [env_probe.py](env_probe.py) | Environment and diagnostic disclosure checks | Exit 0 |
| [exploit_final.py](exploit_final.py) | Cross-site scripting validation | Exit 0 |
| [exploit_vault.py](exploit_vault.py) | Payload generation | Exit 0 |
| [findings.py](findings.py) | Structured finding records | Exit 0, helper only |
| [fuzz_vibe.py](fuzz_vibe.py) | Parameter fuzzing | Exit 0 |
| [ghost.py](ghost.py) | Exposed file checks | Exit 0 |
| [graphql_raider.py](graphql_raider.py) | GraphQL assessment | Exit 0 |
| [header_inject.py](header_inject.py) | HTTP header injection checks | Exit 0 |
| [hyperion.py](hyperion.py) | Go performance test front end | Exit 0 |
| [intruder.py](intruder.py) | Multi-account authorization review | Exit 0 |
| [jwt_forge.py](../backup/TOOLS/jwt_forge.py) (archived) | JWT testing | Exit 0 |
| [key_stealer.py](key_stealer.py) | API key exposure testing | Exit 0 |
| [leep.py](leep.py) | Authentication flow review | Exit 0 |
| [live_dashboard.py](live_dashboard.py) | Live monitoring interface | Exit 0 |
| [lmx.py](lmx.py) | Executive report generation | Exit 0 |
| [mael_suite.py](mael_suite.py) | MAEL suite adapter | Exit 0 |
| [mcp_probe.py](mcp_probe.py) | Model Context Protocol review | Exit 0 |
| [nextjs_rsc_audit.py](nextjs_rsc_audit.py) | Next.js and server component assessment | Exit 0 |
| [noloader.py](noloader.py) | Availability and latency monitoring | Exit 0 |
| [nosqli.py](nosqli.py) | NoSQL injection assessment | Exit 0 |
| [oauth_abuse.py](oauth_abuse.py) | OAuth and OIDC flow review | Exit 0 |
| [openapi_scout.py](openapi_scout.py) | API schema discovery | Exit 0 |
| [phantom.py](phantom.py) | Cookie and session analysis | Exit 0 |
| [poc_gen.py](poc_gen.py) | Proof-of-concept generation | Exit 0 |
| [privacy_guard.py](privacy_guard.py) | Privacy and redaction utilities | Excluded |
| [prompt_injector.py](prompt_injector.py) | Model prompt testing | Exit 0 |
| [race_register.py](race_register.py) | Registration concurrency checks | Exit 0 |
| [racer.py](racer.py) | Concurrency testing | Exit 0 |
| [random_roll.py](random_roll.py) | Password policy review | Exit 0 |
| [recon_ai.py](recon_ai.py) | AI-assisted surface summaries | Exit 0 |
| [redirect.py](redirect.py) | Redirect checks | Exit 0 |
| [redteam.py](redteam.py) | Automated assessment orchestration | Exit 0 |
| [run_lmx.py](run_lmx.py) | Python script wrapper | Exit 0, no help shown |
| [sarif_export.py](sarif_export.py) | SARIF, JUnit and JSON exports | Exit 0 |
| [seagull.py](seagull.py) | Log filtering | Exit 0 |
| [senoria.py](senoria.py) | Published secret exposure checks | Exit 0 |
| [smuggle_probe.py](smuggle_probe.py) | HTTP protocol and cache checks | Exit 0 |
| [smuggler.py](smuggler.py) | HTTP desynchronization checks | Exit 0 |
| [spider.py](spider.py) | Web crawling | Exit 0 |
| [ssrf_cloud.py](ssrf_cloud.py) | Cloud SSRF assessment | Exit 0 |
| [ssrf_probe.py](../backup/TOOLS/ssrf_probe.py) (archived) | Server-side request forgery assessment | Failed at startup |
| [ssti.py](ssti.py) | Template injection assessment | Exit 0 |
| [storm.py](storm.py) | Traffic stress testing | Exit 0 |
| [takeover.py](takeover.py) | Subdomain ownership checks | Exit 0 |
| [timebomb.py](timebomb.py) | Timing differences | Exit 0 |
| [timing_enum.py](timing_enum.py) | Login timing analysis | Exit 0 |
| [traversal_sniper.py](../backup/TOOLS/traversal_sniper.py) (archived) | Path traversal assessment | Failed at startup |
| [vibe_agent.py](vibe_agent.py) | Agent interface | Exit 0 |
| [vibe_api.py](vibe_api.py) | JSON endpoint load testing | Exit 0 |
| [vibe_core.py](vibe_core.py) | Shared framework | Excluded |
| [vibe_headers.py](vibe_headers.py) | HTTP security headers | Exit 0 |
| [vibe_recon.py](vibe_recon.py) | Wi-Fi environment inventory | Exit 0 |
| [void.py](void.py) | Test data cleanup | Exit 0 |
| [vox.py](vox.py) | Network neighbor review | Exit 0 |
| [vuln_chain.py](vuln_chain.py) | Finding correlation | Exit 0 |
| [waf_evade.py](waf_evade.py) | Web filter evasion testing | Exit 0 |
| [xxe_raider.py](xxe_raider.py) | XML external entity assessment | Exit 0 |
| [cloud_auditor.ps1](cloud_auditor.ps1) | Cloud application review | Outside Python sweep |
| [install_tools.ps1](install_tools.ps1) | Windows installation and PATH setup | Outside Python sweep |
| [hyperion/main.go](hyperion/main.go) | Hyperion performance engine | Outside Python sweep |
| [maelstrom/main.go](maelstrom/main.go) | Maelstrom load testing engine | Outside Python sweep |

## Findings at the baseline commit

- The smoke test printed a pass label for a partial sweep. Its overall exit status correctly indicated failure.
- The findings and attack_run modules have no standalone entry point. The revised sweep checks their initialization separately.
- The original run_lmx wrapper treated the help option as a filename. Missing scripts, child process failures and timeouts could all result in exit zero. The revised wrapper propagates failures and implements help. The dashboard generator and this wrapper are separate files.
- The catalog's universal standalone usage claim does not apply to libraries, maintenance utilities, PowerShell scripts or Go programs.
- Shared report inputs can contain historical data. [PR 22](https://github.com/Foxxed909/VibeHacking/pull/22) isolates custom directories and prevents legacy logs from inheriting the active target. Default shared logs still aggregate data.

These findings cover interface and reporting behavior. All other tool-specific functional outcomes remain unverified by this inventory.
