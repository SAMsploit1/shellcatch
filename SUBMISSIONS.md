# Wazuh community submissions log

Running record of contributions for the Wazuh Ambassador program.

Repo: https://github.com/SAMsploit1/shellcatch
Site: https://samsploit1.github.io/shellcatch/

| Date | Type | Title | Link / location | Status |
|------|------|-------|-----------------|--------|
| 2026-10-24 | Detection content | Web-to-shell detection (PHP & Node.js) | [detections/web-to-shell](detections/web-to-shell) | Published — rules, lab, tests, INSTALL, live dashboard screenshots |
| 2026-10-24 | Write-up / site | Catching the moment a web app becomes a shell | [site](https://samsploit1.github.io/shellcatch/) · [source](content/blog-web-to-shell.md) | Published on GitHub Pages — republish on dev.to/Medium optional |
| 2026-10-27 | Revision | Ambassador review feedback addressed (9 points) | [details](#review-feedback--2026-10-27) | Pushed 2026-10-27; site live; PR #122 synced (5c0090e, runtests 40/40) |
| 2026-10-24 | Upstream PR | Web-to-shell integration for `wazuh/integrations` | [PR #122](https://github.com/wazuh/integrations/pull/122) | Open — awaiting review |
| 2026-11-05 | Detection content + write-up | web-to-shell migrated to Wazuh 5.0 (Sigma rules, correlation monitors, tested on rc2) | [detections/web-to-shell/wazuh5](detections/web-to-shell/wazuh5) · [draft post](content/blog-wazuh5-migration.md) | Published 2026-11-05 — [post](https://samsploit1.github.io/posts/wazuh5-migration.html); 27/27 on 5.0.0 final (2026-12-27) |
| 2026-11-06 | Ops content | wazuh-selfmon: Wazuh self-monitoring pack (probe, canary, out-of-band alerts, rules 100800-100819) | [detections/wazuh-selfmon](detections/wazuh-selfmon) | Built; 22/22 logtest, 7 fault scenarios reproduced on Azure 4.14.9; Published 2026-11-06 — [post](https://samsploit1.github.io/posts/wazuh-selfmon.html) · repo 35f653b |
| 2026-11-17 | Detection content + write-up | Hunting the Optimizely JavaScript supply-chain attack with Wazuh | [PR #131](https://github.com/wazuh/integrations/pull/131) · [write-up](https://samsploit1.github.io/posts/optimizely-wazuh.html) | Open upstream. Wazuh 4.14.10 manager lab passed 9/9 fixture checks and produced two live rule 100980 alerts. |
| 2026-11-18 | Detection content + write-up | Finding Java4Shell patch priorities with Wazuh | [repo](https://github.com/SAMsploit1/java4shell-wazuh) · [write-up](https://samsploit1.github.io/posts/java4shell-wazuh.html) | Published; upstream PR #132 closed at the user's request; Ambassador portal submission pending |
| 2026-12-14 | Detection content + lab + write-up | Did NemesIIS get in? Detecting CVE-2026-142748 exploitation with Wazuh | [repo](https://github.com/SAMsploit1/nemesiis-wazuh) · [write-up](https://samsploit1.github.io/posts/nemesiis-wazuh.html) | Published 2026-12-14 (blog PR #6); repo public; 32/32 logtest; 4 clean-room lab rebuilds; Ambassador portal: AM-887, Published |
| 2026-12-27 | Lab + write-up | One platform, full visibility: building a SOC on Wazuh 5.0 | [repo](https://github.com/SAMsploit1/wazuh-only-soc) · [write-up](https://samsploit1.github.io/posts/wazuh-soc.html) · [rules](detections/web-to-shell/wazuh5) | Published 2026-12-27; Wazuh 5.0.0 in Docker: inventory, CIS and vulnerability detection, 15 rules, 4 correlation monitors; Ambassador portal: AM-913, submitted 2026-12-27 |

---

## Contribution 1 — Web-to-shell detection

**Type:** Detection content / ruleset + technical write-up
**Platform:** Wazuh 4.14 (stock decoders; should hold across 4.x)
**Repo:** https://github.com/SAMsploit1/shellcatch
**Article:** https://samsploit1.github.io/shellcatch/
**MITRE ATT&CK:** T1505.003, T1059.004, T1190, T1105, T1140, T1546

**Description (short):**
Open-source Wazuh ruleset that detects web runtimes (PHP-FPM, mod_php, Node.js)
spawning processes — the common endpoint of webshells, OS command injection, and
RCE such as the React2Shell class. It combines three detection layers (auditd
process execution, web-access-log payloads, and real-time FIM for webshell
drops), all mapped to MITRE ATT&CK. Ships with a self-contained vulnerable lab, a
42-case test suite (30 at first publish) validated against a live `wazuh-manager` logtest engine, a
step-by-step install guide, and a Medium-style write-up.

**Description (one-liner):**
A validated three-layer Wazuh detection for web-to-shell attacks (PHP & Node.js)
— webshells, command injection, and RCE — with a Docker lab, a 42-case test
suite, and a published write-up.

**What's included:** `web_to_shell_rules.xml` (IDs 100500–100599), auditd rules,
agent `ossec.conf` snippet, Docker lab (vulnerable PHP + Node apps), 42-case
logtest suite + Docker runner, INSTALL.md, live dashboard screenshots, blog post,
GitHub Pages site.

**Evidence:** 42/42 logtest cases pass (30/30 at first publish) on a clean container; FIM verified live;
17 real alerts across all three layers shown in the Threat Hunting dashboard.

## Contribution 2 — Upstream PR to `wazuh/integrations`

**Type:** Upstream contribution (detection content + dashboard)
**PR:** https://github.com/wazuh/integrations/pull/122
**Branch:** `SAMsploit1/integrations` → `feat/web-to-shell-detection`
**Opened:** 2026-10-24

Repackages contribution 1 as `integrations/web_to_shell/` in Wazuh's own
community repository — the live target, since `wazuh/wazuh-ruleset` was
archived in September 2024 and the 4.x XML ruleset now lives in `wazuh/wazuh`
while `wazuh/integrations` takes community rules, SCA, active response and
dashboards.

**New work beyond contribution 1:**
- `web_to_shell.ini` — the 28 cases rewritten for Wazuh's own core ruleset test
  tool (`ruleset/testing/runtests.py`), 28/28 on a clean 4.14.8 container.
  Generated by `build_cases.py --ini` so it can't drift from the ruleset.
- `dashboards/web_to_shell.ndjson` — 8 visualizations, a saved search and the
  dashboard, built and exported from a live 4.14.4 stack. References the stock
  `wazuh-alerts-*` index pattern rather than shipping its own.
- README rewritten to the repository's mandatory template, with the required
  provenance and maintenance block.

**Not included:** the vulnerable lab apps (deliberately exploitable code in the
Wazuh org's repo seemed unwelcome) — linked from Sources instead. A screenshot
of the new dashboard is ready but not committed.

## Review feedback — 2026-10-27

Ambassador reviewer's change requests on contribution 1, and what changed:

1. **auditd lineage wording.** Now says SYSCALL carries `ppid`/`pid`/`comm`/`exe`
   but not the parent's name, and Wazuh can't join the PID across events.
2. **b32 + execveat.** The shipped rules already had `b32`; added `-S execveat` to
   all four lines. Tests cover execveat and the 32-bit table. The rules were not
   loaded on a live kernel (Docker Desktop blocks audit netlink).
3. **FIM `restrict` claim.** Re-tested on 4.14.8 with discriminating file names.
   `restrict` is sregex (OS_Match), not OS_Regex: `.php$` is a literal dot and
   `\.php$` matches only a real backslash. That's documented behaviour, so no
   GitHub issue. The article was reworded and the results table added.
4. **"Ships no rule".** Softened; links the Jan 2023 Wazuh web-shell blog and
   the PoC guide; lists what the pack adds.
5. **PHP mail() + other FPs.** New rule 100511 (level 3) for the default
   sendmail call, anchored so `;id` still alerts. Tuning section covers
   ImageMagick, wkhtmltopdf, git hooks, Composer, cron (auid tip).
6. **Severity ordering.** New rule 100523 (level 12) for inline interpreter code
   (`-c`/`-e`/`-r`, incl. `node -e`). The bare-interpreter rule stays at 10, with
   the reasoning given.
7. **Layer 2 limits.** Documented POST-body and encoding limits. Found real
   shadowing by stock 31104/31106 (`cmd=wget%20…` landed on 31106); the
   layer-2 rules now chain off them too.
8. **Lab warning.** Added to the article, README, INSTALL and setup-victim.sh.
9. **React2Shell.** Cites CVE-2025-55182 (Dec 2025) and says the detection catches
   post-exploitation, not the CVE. Publish/update dates added to the post.

## Contribution 4 — web-to-shell on Wazuh 5.0 (2026-11-05)

**Type:** Detection content migration + technical write-up + upstream bug reports
**Platform:** Wazuh 5.0.0-rc2 (all-in-one + 5.0 agent, Ubuntu 24.04), Azure lab `rg-wazuh5-lab`

The 4.x pack ported to the 5.0 content model as a rules-only custom
integration (`web-to-shell`) over the standard auditd, wazuh-fim and
apache-http integrations.

- 15 Sigma rules (from 19 XML rules), 4 Alerting correlation monitors
  (count, ordered sequence, distinct-count, first-seen)
- `w2s.py`: deploy/promote/test/detector/monitors over the Content Manager API
- 26 test cases with fixtures captured from live events; 26/26 via
  `logtest/detection`; every rule fired on the live detector; negatives silent
- `attack-sequence.sh` raised all 4 monitor alerts within 2 minutes
- Three rc2 Sigma-backend issues found, root-caused from the compiled queries,
  drafted in [upstream/issues-5.0-rc2-sigma-backend.md](upstream/issues-5.0-rc2-sigma-backend.md)
  (not filed yet)
- Fixed `lab/setup-victim.sh` on Ubuntu 24.04 (picked the unversioned
  `php-fpm.sock` symlink)

**Next:** file the issues; possibly a fix PR to `wazuh-indexer-security-analytics`;
add `integrations/web_to_shell` 5.0 content next to PR #122; publish the post.

## Contribution 5 — wazuh-selfmon (2026-11-06)

**Type:** Operational content (monitoring probe + rules + installer) + write-up to come
**Platform:** Wazuh 4.14.9 all-in-one, Ubuntu 24.04, Azure lab `vm-wazuh-lab` (France Central)

Wazuh watching Wazuh, built from four real outages where every service said
`active` while events were being lost. A stdlib-Python probe on its own systemd
timer (outside the manager's process tree) checks daemons by process, analysisd/remoted/UDP
loss, wazuh-db RSS, indexer health/watermarks/blocks/ISM, and runs an
end-to-end canary that names the stalled stage. CRITICALs also go out-of-band
via webhook. Optional rate-limited repair.

- 22/22 logtest cases (every rule, plus a frequency rule and a negative case)
- 7 fault scenarios reproduced live, each detected, notified and reported as recovered
- Findings worth the write-up: the stock unit is `RemainAfterExit=yes`, so it
  reports `active` with every daemon SIGKILLed and `Restart=on-failure` can't
  work; a watchdog repairing from its own oneshot unit gets its repaired
  daemon SIGTERMed by systemd 13 s later (cgroup); `only-future-events no` makes
  outage-time alerts arrive after recovery; unattended-upgrades/needrestart
  restarts the manager

**Next:** review [draft post](content/blog-wazuh-selfmon.md); dashboard + screenshots; decide whether to offer it to
`wazuh/integrations` (needs the README template), but only when Vigan says so.


## Contribution 6 — Optimizely campaign CSP detection (2026-11-17)

**Type:** Wazuh ruleset, reproducible lab, and community write-up
**Upstream:** [wazuh/integrations #131](https://github.com/wazuh/integrations/pull/131)
**Code:** [Optimizely CSP integration](https://github.com/SAMsploit1/integrations/tree/feat/optimizely-csp-detection/integrations/optimizely_csp)
**Write-up:** [Hunting the Optimizely JavaScript supply-chain attack with Wazuh](https://samsploit1.github.io/posts/optimizely-wazuh.html)

Rule 100980 alerts on CSP reports naming any of the 12 published campaign domains or their subdomains. The lab used Wazuh manager image 4.14.10, reported revision `rc2`. All nine fixture checks passed. A separate file-ingestion test produced two level-10 alerts for enforced and report-only violations. The article includes three images of captured manager output. Browser delivery to a production CSP collector was outside the test.

## Pipeline / ideas

- Port the ruleset to the Wazuh 5.0 Engine (YAML) and write up the migration —
  5.0.0-rc1 is tagged and the XML format is on its way out. `wazuh/integrations`
  already has a `caddy_integration_wazuh_v5.0beta` as a worked example.
- Alert integration (Discord / Telegram / ntfy) — crowded category, low
  differentiation
- SCA policy for an app with no stock CIS coverage — could fold into the
  `web_to_shell` integration's `sca/` slot (web-server hardening: PHP
  `disable_functions`, writable webroot, `www-data` shell)


## MCP activity lab — reviewer revision (2026-11-16)

Farouk Musa's four review requests addressed in `mcp-wazuh-lab` and the
`SAMsploit1.github.io/posts/mcp-wazuh-evidence.html` publication source:

- Real-deployment telemetry guidance: SDK tool wrappers, gateways/proxies,
  desktop/IDE logs, normalization and Wazuh agent file collection.
- Wazuh-owned credential-path policy for file reads and transfer source paths;
  application sensitivity labels no longer drive matching.
- Broader Unix shell paths plus Python `-c` and Node `-e`/`--eval` rules.
- ATT&CK tags: T1552.001, T1059.004, T1048 (loopback-only lab analogy),
  T1059.006 and T1059.007. MCP range: 110500–110505.

Validation: XML and 66 static policy regressions passed. The revised runner
passed 70/70 cases on Wazuh 4.14.10 in a disposable two-core GitHub Codespace:
48 positive detections and 22 negative controls. All events decoded as JSON;
positive levels and ATT&CK IDs were verified from raw output. Evidence and source
hashes are in `mcp-wazuh-lab/results/2026-11-16/`. Containers and the test
Codespace were deleted after retrieval. Historical eight-case results are labeled.
Status: published on 2026-11-16. Code and evidence merged through
[SAMsploit1/mcp-wazuh-lab#1](https://github.com/SAMsploit1/mcp-wazuh-lab/pull/1);
article merged through [SAMsploit1.github.io#1](https://github.com/SAMsploit1/SAMsploit1.github.io/pull/1).
GitHub Pages deployment succeeded; the [live article](https://samsploit1.github.io/posts/mcp-wazuh-evidence.html)
was verified against the merged source. No reply was sent to the reviewer.
Independent host telemetry and end-to-end ingestion remain open.

## Java4Shell runtime exposure triage (2026-11-18)

- **Upstream submission:** [wazuh/integrations#132](https://github.com/wazuh/integrations/pull/132), verified open. Head `SAMsploit1:feat/java4shell-exposure` at `a9550f7`.
- **Scope:** CVE-2026-114938 runtime inventory and patch prioritization. Rules 112938–112940 use vendor build status, workload-visible CPU prerequisites, and verified mitigation state.
- **Validation:** Wazuh 4.14.10 manager (internal revision rc2), 9/9 synthetic Logtest cases, five quiet controls. Disposable Codespace deleted. Live agent ingestion and runtime inventory collection remain unverified.
- **Write-up:** Draft in the Heimdall workspace at `java4shell-wazuh-writeup.md`. Publication and Ambassador portal submission are pending.
- **Publication:** The upstream PR was closed at the user's request. The [standalone repo](https://github.com/SAMsploit1/java4shell-wazuh) and [technical write-up](https://samsploit1.github.io/posts/java4shell-wazuh.html) are live. Ambassador portal submission is pending.

## NemesIIS exploitation detection (2026-12-14)

- **Scope:** CVE-2026-142748, pre-auth RCE in ASP.NET on .NET Framework under IIS (patched 2026-12-08, CISA KEV 2026-12-09). 17 rules (114271–114296) across IIS W3C requests, Sysmon Event 1 and 11, and request/process correlation in both arrival orders. Stock decoders only.
- **Code:** [SAMsploit1/nemesiis-wazuh](https://github.com/SAMsploit1/nemesiis-wazuh), public, `main` branch.
- **Lab:** runs on any Wazuh 4.x manager and any Windows machine with IIS (`install-prereqs.ps1`, `setup-endpoint.ps1`, `run-emulation.ps1`, `tests/alerts.py`); Docker-only path for the rules; optional one-command AWS version that runs the same scripts. The PoC is a harmless telemetry emulator, deliberately not a working exploit.
- **Validation:** Wazuh 4.14.11. 32/32 Logtest cases on a manager and in Docker. Four clean-room rebuilds from the docs; the last started from a bare Windows Server 2022 machine and fired 11 NemesIIS rules live. 15/17 rules fired live across runs; 114282 and 114285 are Logtest-only. Wazuh claims in the post checked against the v4.14.11 source; the 31108 ordering confirmed with `wazuh-logtest -v`.
- **Write-up:** [Did NemesIIS get in? Detecting CVE-2026-142748 exploitation with Wazuh](https://samsploit1.github.io/posts/nemesiis-wazuh.html), published 2026-12-14 via [blog PR #6](https://github.com/SAMsploit1/SAMsploit1.github.io/pull/6). Ambassador portal: AM-887, Published.
