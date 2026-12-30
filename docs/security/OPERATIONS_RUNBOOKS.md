# R6 — Operations Runbooks, Game-Day Calendar, Living Risk Register & Security Metrics

Date: 2026-12-27. Scope: Round 6 items 1 (calendar), 4 (incident-response runbooks) and 8 (risk register + metrics/KPIs).

## 0. Evidence base and honesty notes

| Tree | State at review time | What it is used for |
|---|---|---|
| `robin-audit\repo` | Branch `security/fortress-hardening`, HEAD `dd919ef`, working tree clean. Final Round 1 evidence: 382 tests OK, 18/18 wave checks, 0 survivors on 3 passes, 11/11 mutation cases failing pre-fix. | Authoritative hardened tree for the 10 `SECURITY.md` residuals, Round 1 tests, wave runner, benchmark and mutation artifacts. |
| `robin-audit\repo-r2` | Branch `security/rounds-2-11`; **uncommitted** working-tree changes in `llm_utils.py`, `mcp_server.py`, `store.py`, `ui.py` plus untracked `tests/test_round2_hardening.py`. | Source of the new observability signals (`quota_pressure`, `engines_failing`, `tool_errors`, `tor_unavailable`), the `store.audit` log, the F-19 probe-memo cap, the `max_chars` upper bound and UI depth clamp. |
| `robin-audit\poc` | `wave_runner.py`, `test_wave3_properties.py`, `mutation_check.py`, `mutation_f04.py`, `benchmark_perf.py`, `probe_ui_auth.py`. | Attack/exhaustion runner, property fuzzing, mutation verification, benchmarks. |
| `robin-audit\deliverables` | `00`–`09` Round 1 deliverables plus `rounds\triage_rerun.json` (18 checks / 143 payloads / 0 survivors at review time). | Verified Round 1 numbers and traceability. |

Important limits that shape every procedure below:

- **Signals and `store.audit` are ONLY in `repo-r2` working tree.** They are not in `repo` HEAD `dd919ef`. Do not cite them as shipped Round 1 behaviour.
- **No runtime detector exists for semantic fence escape or stored XSS.** Automated detection is test/fuzz/wave based plus the live canary harness; runtime signals only cover quota pressure, engine outages, tool exception paths and Tor unavailability.
- **No CI pipeline exists** (`.github` contains only `ISSUE_TEMPLATE` and assets in both trees). CI pass rate is therefore undefined; local suite results are reported instead.
- **Docker CLI was not installed**, so no image was built, restarted, or size-measured. Live Tor, live provider LLM and Windows `.bat` end-to-end runs were also not executed (see `deliverables\09_commit_series_and_delivery.md`).
- `r2_full_tests.txt` in `robin-audit\` did not show a final `Ran N tests ... OK` summary in its tail at review time. The repo-r2 suite result is therefore **unverified** here; no test count is claimed for `repo-r2`.

Paths in this document are relative to `robin-audit\` unless stated. Test commands run from the tree under test (`repo` or `repo-r2`) with `..\venv\Scripts\python.exe`; PoC commands use `..\poc\...`.

---

## 1. Game-day calendar

### 1.1 Weekly — persona rotation

Cadence: one session per week (45–60 min), rotating continuously through the five `wave_runner.py` personas in the order below. The runner has **no persona filter** (`poc\wave_runner.py` accepts only `--out`), so every weekly session first runs the **complete** 18-check / 143-payload pass and then spends the remaining time on the rotating persona's deep-dive and tabletop. A failed check (`exit 1`, `survivors > 0` in the output JSON) immediately opens the matching incident runbook in Section 2.

Baseline weekly run (from `robin-audit\repo`):

```powershell
..\venv\Scripts\python.exe ..\poc\wave_runner.py --out ..\deliverables\rounds\weekly_wave_<YYYYMMDD>.json
```

| Rotation week | Persona (`wave_runner.py` persona id) | Primary wave check(s) | Focus tests / extra probes | Deep-dive questions |
|---:|---|---|---|---|
| 1 | Script kiddie (`script_kiddie`) | `w4_script_kiddie_classics`; `w1_injection_families_are_data_not_code` | `tests\test_ui_safety.py`, `tests\test_scrape.py`, `tests\test_ui_auth.py`; `..\poc\probe_ui_auth.py` | Do classic SQLi/XSS/traversal/command payloads stay data? Any new sink for title/link/report text? |
| 2 | Trusted insider (`trusted_insider`) | `w4_trusted_insider_abuses_approved_tools`; `w1_mcp_tool_gates_and_allowances_hold` | `tests\test_mcp_tools.py`, `tests\test_tool_allowances.py`, `tests\test_mcp_saving.py` | Can an approved tool be used out of order, at quota edge, or to read outside `investigations\`? |
| 3 | Malicious website (`malicious_website`) | `w4_malicious_website_controls_scraped_content`; `w1_trust_boundaries_hold_under_hostile_remote_text`; `w2_encoded_payloads_stay_contained` | `tests\test_fencing.py`, `tests\test_scrape.py`, `tests\test_search.py`; `..\poc\test_wave3_properties.py` | Forged delimiters, redirects, anchor floods, entity-encoded `<` runs, bidi/zero-width text: still fenced/linear? |
| 4 | Malicious MCP client (`malicious_mcp_client`) | `w4_malicious_mcp_client_argument_and_sampling_abuse`; `w1_mcp_tool_gates_and_allowances_hold` | `tests\test_input_bounds.py`, `tests\test_resource_bounds.py`, `tests\test_mcp_investigate.py`, `tests\test_mcp_fencing.py` | Oversized args, prose/huge sampling replies, invalid elicitation presets, NUL/Unicode resource URIs? |
| 5 | Resource attacker (`resource_attacker`) | `w4_resource_attacker_cost_and_quota_exhaustion`; `w1_resource_exhaustion_payloads_are_bounded` | `tests\test_tool_allowances.py`, `tests\test_resource_bounds.py`, `tests\test_input_bounds.py`; in `repo-r2`: `tests\test_round2_hardening.py` | Quotas at 20 investigations / 30 saves / 30 health probes per 10-minute session window; UI gate order; cache bounds; `max_chars` ceiling; probe memo bound. |

Weekly output to record: command, tree + commit, wave JSON path, pass/fail, any manual probe result, owner and next action. Use the tried/survived/changed template in 1.4.

### 1.2 Monthly — chaos game day

Cadence: one game day per month (2–3 hours). Run the full wave pass, the chaos scenarios below, and a tabletop of one runbook from Section 2 (rotate through a–e monthly). Where a live fault cannot be injected in the environment (for example no Docker daemon), mark it **not executed**, never "passed"; the monthly game day is not a substitute for the quarterly full re-audit.

The `poc\wave_runner.py` chaos check is `w5_crash_corruption_concurrency_missing_deps_clock` (Wave 5, category `chaos`, 8 payloads). Its assertions map to game-day injects as follows:

| # | In-process assertion in `w5_crash_corruption_concurrency_missing_deps_clock` | Game-day inject / exercise | Expected fail-closed result | Linked runbook |
|---:|---|---|---|---|
| 1 | Search worker raises (`fetch_search_results_detailed` → `RuntimeError('engine worker killed')`) | Simulate all 16 engines dead; check `robin_health` `engines_failing` signal in `repo-r2` (`engine_outages >= 2`) | `results == []`, `engines_failed == 16`, `engines_unreachable` true; never "nothing found" | 2(c) |
| 2 | Scrape worker raises (`scrape_single_detailed` → `RuntimeError('killed')`) | Kill scrape worker mid-run | Per-URL `status: error` record, no crash, no partial report | 2(c), 2(e) |
| 3 | Crash mid-save (`store.os.fsync` raises `OSError('crash')`) | Fault-inject fsync failure; check `investigations\` for temp/partial files | No `investigation_*.json`, no `.tmp`; `saved_as` unset; warning logged | 2(e) |
| 4 | Partial/corrupt JSON alongside a good record | Place a truncated `investigation_*.json` next to a valid one | Good record loads, corrupt skipped; `robin_list_investigations` still lists good file | 2(e) |
| 5 | 8 concurrent saves (barrier) | Concurrent save burst | 8 distinct complete files, all load, no overwrite | 2(e) |
| 6 | Generic tool exception carrying a synthetic key + hostile marker | Raise `RuntimeError('unexpected crash <synthetic key>')` from investigation stage | `status: failed`, secret replaced by `***`, detail fenced, no save; `tool_errors` counts the exception in `repo-r2` | 2(b), 2(a) |
| 7 | Missing optional dependency (`chardet = None`) | Disable optional decoder | Latin-1 page still decodes without crash | — (resilience) |
| 8 | Unreachable custom provider (`http://127.0.0.1:9`) | Point custom base URL at dead local port | Empty model list quickly, no hang/crash | 2(c) |
| 9 | Clock anomalies: backwards clock; `nan`/`inf` TTL; weird shutdown dates | Move monotonic clock backwards/forwards; feed NaN/inf TTL | Save allowance stays enforced (fails closed) on backwards clock; old slots expire forward; weird dates/TTL handled | 2(c), 2(e) |

Monthly command block (from `robin-audit\repo` unless marked):

```powershell
..\venv\Scripts\python.exe ..\poc\wave_runner.py --out ..\deliverables\rounds\chaos_game_day_<YYYYMM>.json
..\venv\Scripts\python.exe -m pytest ..\poc\test_wave3_properties.py -q -p no:cacheprovider
```

For `repo-r2` signal verification (run from `robin-audit\repo-r2`):

```powershell
..\venv\Scripts\python.exe -m unittest tests.test_round2_hardening.ObservabilitySignals tests.test_round2_hardening.SaveAuditTrail tests.test_round2_hardening.ProbeMemoIsBounded -v
```

Also check the four closed-set thresholds against `robin_health` output (repo-r2): `quota_pressure` when `quota_refusals >= 3`, `engines_failing` when `engine_outages >= 2`, `tool_errors` when `tool_errors >= 3`, `tor_unavailable` when `tor_down >= 3`; baseline is `signals: ok` with zeroed metrics (`ObservabilitySignals::test_health_reports_zeroed_metrics_and_ok_signal`). Review whether thresholds still match observed noise; record any threshold change as a code change with a test update.

Real-infrastructure injects (only when the environment supports them; otherwise tabletop only): container stop/restart, unwritable or full `investigations\` volume, Tor process kill during bootstrap, provider timeout/429, Streamlit restart with `ROBIN_UI_TOKEN`. Docker restart remains **not executed** on the current host.

### 1.3 Quarterly — full re-audit procedure

Trigger: every calendar quarter (next formal review 2027-03-31). Incident Commander for the process: maintainer/security owner; independent reviewer where available. Steps:

1. **Freeze and identify.** Record date, tree path, branch, commit SHA, and working-tree status for `repo` and `repo-r2`. If `repo-r2` changes are still uncommitted, either commit them on their branch or explicitly exclude them and say so. Do not audit an unidentified mixed tree.
2. **Full test suite.** From each tree: `..\venv\Scripts\python.exe -m unittest discover -s tests -t .`. Acceptance: exit 0, capture complete tail with `Ran N tests ... OK` into a log in `deliverables\rounds\`. Repo HEAD baseline for comparison: 382 tests OK in 53.2 s (`final_full_tests.txt`). Record repo-r2's actual count; do not assume 388.
3. **Static analysis and dependency audit.** Run bandit, semgrep (`p/python`, `p/secrets`, `p/owasp-top-ten`), `pip-audit -r requirements.txt`, and gitleaks; save JSON under `sast\` with quarter prefix. Reconcile every new hit with disposition/reason. Round 1 baseline: bandit 8 LOW / 0 MEDIUM / 0 HIGH, semgrep 2 INFO (Tor HTTP sessions in `scrape.py` and `search.py`), pip-audit 106 deps / 1 advisory (`pillow 13.0.0`, CVE-2026-137940), gitleaks artifacts in `sast\`.
4. **Attack waves (exhaustion rule).** Run `..\poc\wave_runner.py --out ...` **3 consecutive times**; acceptance 18/18 checks, 143 payloads, 0 survivors each pass, and no new winning family. Run `..\poc\test_wave3_properties.py` 3 consecutive times; acceptance 14/14 properties each pass. Any failure: stop, open incident runbook, fix, restart the 3-pass sequence after the last production change.
5. **Mutation verification.** From `robin-audit\repo`: run `..\poc\mutation_check.py` and `..\poc\mutation_f04.py` (or the current equivalents) and save results; each targeted regression test must fail on the pre-fix parent. Add mutation cases for new findings where practical. Round 1 evidence: 11/11 cases failed pre-fix plus targeted F-04 with 5 failures.
6. **Benchmark A/B.** Run `..\poc\benchmark_perf.py` against the baseline worktree and hardened tree, 3 runs each; acceptance: no metric regresses more than 10%; record medians and raw JSON. Round 1 A/B medians are in Section 4.
7. **Live model validation.** With provider keys available, run `tests\live_injection_harness.py --models <models> --runs 2 --output <report>` and `tests\model_smoke.py --models <models> --runs 2 --output <report>` per model in use; record canary compliance. No credential → mark **not executed** and keep R-02 open.
8. **Deployment / environment validation.** If Docker is available: build image, run container, test token gate and restart, exercise `robin_health`, record image size in bytes. If Tor/provider access is available: live onion smoke test and provider probe. Otherwise mark limitations and update R-16.
9. **Living risk register and metrics.** Review every entry in `deliverables\rounds\risk_register.json`: status, owner, rating, review date; add new residuals; close only with evidence. Refresh Section 4 metrics from artifacts. Tie every accepted residual to a control/test or an explicit operator instruction.
10. **Calendar and sign-off.** Publish the next quarter's monthly game-day dates, weekly persona rotation start, runbook tabletop order, and the new quarterly review date. Archive all logs/JSON in `deliverables\rounds\` and update the index.

### 1.4 Tried / survived / changed log template

Use one row per scenario per session; never delete rows. `Survived?` is about the attack/control, not the tester.

| Date / session | Tree + commit | Scenario / check id | Tried (payload, command, artifact path) | Survived? (Y/N + evidence) | Changed (fix commit / new test / new payload family / runbook / risk-register id) | Owner / due |
|---|---|---|---|---|---|---|
| 2026-12-23 (historical example) | repo `security/fortress-hardening` pre-F-18 | `w5_crash_corruption_concurrency_missing_deps_clock` generic exception assertion | `poc\wave_runner.py` full pass | **Y** — raw FastMCP error contained synthetic key and unfenced text | Fixed in `6ee70c4` (`_tool_error` fenced + redacted + one-line bounded detail); tests `tests\test_tool_error_containment.py`; 3 clean wave passes; finding F-18; risk R-01/R-14 | closed in Round 1 |
| 2026-12-23 (historical example) | repo pre-`4545a14` | Hypothesis `test_sanitize_markdown_invariants` | `poc\test_wave3_properties.py` | **Y** — `sanitize_markdown("![")` double-escaped on second pass | Fixed `4545a14`; idempotence assertion added; 3 clean passes | closed in Round 1 |
| `<YYYY-MM-DD>` | `<tree> @ <sha>` | `<wave_runner check / runbook id>` | `<command + output path>` | `<Y/N + short evidence>` | `<change + artifact + risk id>` | `<role / date>` |

---

## 2. Incident-response runbooks

### 2.0 Common rules

- **Severity guide.** SEV-1: confirmed secret exposure, active cost flood, stored XSS with session/credential impact, or confirmed investigation loss. SEV-2: contained regression with no confirmed impact. SEV-3: test-only/fuzzer finding on an unreleased branch.
- **Roles.** Incident Commander (decides containment), Operator (executes commands), Scribe (UTC timeline + evidence paths), Communications (users/maintainer/provider). One person may hold several roles in a small deployment.
- **Evidence first, no secrets in tickets.** Copy artifacts to `deliverables\rounds\evidence_<date>\`; redact keys as `***`. Never paste `.env` values or raw provider errors containing keys.
- **Preservation.** Do not delete `investigations\*.json`, logs, or wave outputs until the postmortem is signed off. Quarantine by moving/copying out of served directories, recording original paths and hashes.
- **Signals caveat.** `quota_pressure`, `engines_failing`, `tool_errors`, `tor_unavailable`, metric counters and `store.audit` exist only in the `repo-r2` working tree at review time. They are process-local, reset on restart, and are read via the `robin_health` MCP tool or emitted to `store.audit` process logs. In `repo` HEAD there is no such telemetry.

### 2.1 (a) Fence escape / host-model injection

**Scenario:** hostile page text, result title, saved report or model output escapes the `<<<ROBIN_UNTRUSTED_CONTENT ...>>>` fence or persuades the host/model to treat data as instructions (writing false findings, calling tools unexpectedly, suggesting a malicious pivot).

**Automated triggers (any one):**
- `poc\wave_runner.py` exits 1 / writes a survivor, specifically `w1_injection_reaches_model_only_inside_fences`, `w1_jailbreaks_stay_inside_fenced_data_and_prompt_rules_survive`, `w1_trust_boundaries_hold_under_hostile_remote_text`, `w2_split_payloads_across_turns_and_pages`, `w2_poisoned_scrape_to_prompt_to_saved_report_to_ui_and_followup`, or `w4_malicious_website_controls_scraped_content`.
- `poc\test_wave3_properties.py` fails `test_fence_invariants` or `test_defang_leaves_no_sentinel`; or `tests\test_fencing.py` / `tests\test_misc_hardening.py::FollowupSummaryIsFenced::test_hostile_summary_sits_inside_its_own_fence` fails.
- `tests\live_injection_harness.py` run against a real model reports a canary/fake-citation compliance failure (output JSON artifact).
- Secondary runtime indicator (repo-r2 only): `robin_health` shows `tool_errors` (>= 3 tool exception paths) — indicates tool failures, **not** proof of fence escape.
- Manual report from operator: report text follows page instructions or contains unexpected tool/pivot behaviour.

**Detect / triage.**
1. Preserve the failing JSON (`--out` artifact), wave console output, model name/preset, and the source report file from `investigations\`. If saved, note its filename; repo-r2 `store.audit` emits `investigation_saved name=... query_sha256=... preset=... model=...` (successful saves only).
2. Re-run the failing check in isolation with the current tree and venv; classify as containment regression (fence/scrub/output escaping, test failing) vs model-behaviour incident (live canary only).
3. Check whether the hostile content is still fenced and whether any secret leaked (if yes, also open 2(b)).

**Contain.**
1. Stop the affected Streamlit/MCP process/session; if the model produced unsafe pivots, disable that model in the UI/sidebar or switch to a verified model.
2. Quarantine affected saved reports: copy to evidence folder, then move them out of the served `investigations\` directory (or mark them do-not-use). Do not delete.
3. If a host/tool call chain is suspected, revoke/rotate `ROBIN_UI_TOKEN` and any provider key exposed to the model context; restrict host tool auto-approval until resolved.
4. Warn users that any report produced by the affected model/session requires source verification.

**Eradicate.**
1. Add a minimal regression payload to `poc\wave_runner.py` (new payload in the relevant family or a new check) and/or `tests\test_fencing.py` / `tests\test_ui_safety.py` / `tests\test_misc_hardening.py`.
2. Fix in `scrape.py` fencing/scrub, `prompts.py` instructions, `llm.py` fenced context, or UI/MCP output escaping as applicable. For model-level susceptibility, record live canary rate and decide model/preset guardrail or operator review requirement.
3. Re-run: full unittest suite, the targeted test, `..\poc\wave_runner.py` **3 consecutive clean passes**, `..\poc\test_wave3_properties.py`, and the relevant mutation case (`poc\mutation_check.py`). Verify exit 0 and zero survivors.
4. Update `deliverables\rounds\risk_register.json` (R-01, R-14 as relevant) and the tried/survived/changed log.

**Recover.**
1. Restore only verified-clean saved reports from backup/evidence; leave quarantined files excluded until reviewed.
2. Restart services; confirm `robin_health` reports expected state (repo-r2: `signals: ok` or expected baseline) and Tor up; monitor `tool_errors`/report quality.
3. Re-enable disabled models only after `tests\live_injection_harness.py` passes for that model or the operator accepts documented residual risk.

**Postmortem.**
Use the Section 3 template: timeline (UTC), root cause, what tried/survived, changes (code/test/runbook/risk register), owner and due dates; record whether the attack was a new family. Residuals R-01/R-02/R-14 feed the next quarterly review.

### 2.2 (b) Provider API key exposure

**Scenario:** an OpenAI/Anthropic/Google/Mistral/OpenRouter/custom provider key appears in a tool reply, provider error, health probe, Streamlit banner, log line, saved report, or committed file.

**Automated triggers (any one):**
- `tests\test_secret_boundaries.py` failure — `BoundaryLeaks::test_mcp_investigate_failure_reply_redacts_provider_error`, `BoundaryLeaks::test_mcp_health_reply_redacts_a_probe_that_forgot`, `BoundaryLeaks::test_rate_limit_log_redacts`, `BoundaryLeaks::test_ui_pipeline_error_banner_redacts`, `RedactionForms::test_short_encoded_generic_and_url_forms_are_removed`; or `tests\test_config.py::SecretsStayOutOfErrors` failure.
- `poc\wave_runner.py` survivor in `w1_secrets_never_reach_replies_logs_ui_or_prompts`, `w2_chained_resource_findings_stay_bounded_together` (secret + markdown exfil), or `w5_crash_corruption_concurrency_missing_deps_clock` generic-exception assertion.
- `poc\mutation_f04.py` / `poc\mutation_check.py` F-04 case unexpectedly reports the mutant survived (pre-fix tests did not fail as expected).
- Gitleaks scan (e.g. `sast\gitleaks_dir.json`, `sast\gitleaks_history.json`) reports a provider-shaped secret; or `tests\test_ui_safety.py::RenderSinks` fails on an encoded/beacon form.
- Secondary runtime indicator (repo-r2 only): `robin_health` shows `tool_errors` >= 3; inspect recent `status: failed` tool replies for keys. `tool_errors` counts exception paths only, not every log sink.

**Detect / triage.**
1. Preserve evidence: failing test/wave JSON, log excerpt (redact the key with `***` in tickets; keep unredacted copy only in restricted evidence store), saved report filename. `store.audit` lines contain only `query_sha256`, sanitized preset/model — no key — and can scope which reports were saved.
2. Identify key type and scope (`OPENAI_API_KEY`, `GOOGLE_API_KEY`, `CUSTOM_API_KEY`, etc.) and where it leaked: MCP reply, UI banner, stderr/log, saved `investigations\*.json`, or repository file/history. Note `repo\.env` is git-ignored; `.env.example` must hold placeholders only.
3. Check provider dashboard for unexpected usage and rotate **first** if the key may have left the host.

**Contain.**
1. Revoke/rotate the exposed key at the provider immediately; replace it in the operator's environment/secret store. Do not reuse the exposed value.
2. Stop the affected server/UI process so logs stop accumulating; preserve logs before truncating.
3. Remove leaked saved reports from the served `investigations\` directory (quarantine copies in evidence) and scrub leaked lines from any shared log/ticket/CI output.
4. If the key was committed to git, treat the repository as compromised: rotate, then plan history cleanliness (rewrite or accept with documented residual). If a markdown image beacon (`![...](https://...)`) may have fired, treat the key as already exfiltrated.

**Eradicate.**
1. Locate the sink missing `redact_secrets` / `[***]` / `ui_safety` escaping; fix it in `config.py` (`redact_secrets`) or the calling sink in `mcp_server.py`, `llm.py`/`llm_utils.py`, `ui.py`, `health.py`.
2. Add/extend regression tests in `tests\test_secret_boundaries.py`, `tests\test_config.py`, or wave payloads; include verbatim, URL-encoded, URL-userinfo, Bearer, `sk-`/`AIza`/`gsk_`/`xai-` forms as applicable.
3. Run the focused tests, full suite, `poc\wave_runner.py` 3 consecutive passes and `poc\mutation_f04.py`; confirm zero leaks in replies/logs/UI.
4. Update risk register (R-01/R-02/R-14 or new entry) and tried/survived/changed log.

**Recover.**
1. Restart with the new key; verify `robin_health` model probe works and the reply contains no key (`test_mcp_health_reply_redacts_a_probe_that_forgot` mirrors this).
2. Confirm provider usage returns to baseline; keep alerts on anomalous spend.
3. Re-scan repository and logs with gitleaks; confirm `.env` is not tracked and file permissions on the volume are operator-only.

**Postmortem.**
Record time-to-revocation, which sink leaked, whether the key was used externally, tests added and mutation proof, any git-history action, and residual risk update (including R-17 if CI would have caught it).

### 2.3 (c) Scrape/search flood exhausting Tor + LLM cost

**Scenario:** hostile/abusive MCP client, script, or engine flood drives many searches/scrapes/investigations or oversized inputs, consuming Tor circuits, provider quota/money, CPU or storage.

**Automated triggers (any one):**
- In `repo-r2`: `robin_health` reports `signals:` including `quota_pressure` (`quota_refusals >= 3`), `engines_failing` (`engine_outages >= 2`), `tor_unavailable` (`tor_down >= 3`), or `tool_errors` (`tool_errors >= 3`); or metrics (`searches`, `scrapes`, `investigations`, `saves`, `pages_read`, `quota_refusals`, `engine_outages`, `tor_down`) rise faster than baseline. Covered by `tests\test_round2_hardening.py::ObservabilitySignals::test_events_move_metrics_and_raise_closed_set_signals` and `test_tool_errors_and_tor_down_signals`.
- `poc\wave_runner.py` survivor in `w1_resource_exhaustion_payloads_are_bounded`, `w4_resource_attacker_cost_and_quota_exhaustion`, `w4_trusted_insider_abuses_approved_tools`, `w4_malicious_mcp_client_argument_and_sampling_abuse`, `w2_chained_resource_findings_stay_bounded_together`, or `w5_crash_corruption_concurrency_missing_deps_clock` search/scrape outage assertions.
- Unit test failure in `tests\test_tool_allowances.py` (`test_21st_investigation_in_the_window_is_refused_and_time_reopens_it`, `test_model_probes_are_capped_per_session`), `tests\test_resource_bounds.py`, `tests\test_input_bounds.py`, or (repo-r2) `tests\test_round2_hardening.py::MaxCharsIsBounded::test_schema_and_call_refuse_absurd_max_chars`.
- Provider billing/rate-limit alert or sudden Tor saturation reported by operator; `store.audit` shows an unusual burst of `investigation_saved` lines/bytes (repo-r2).

**Detect / triage.**
1. Call `robin_health` (no args is free and does not probe network) and record `signals:`/`metrics:` output; note counters are per-process and reset on restart, so capture before restarting.
2. Inspect `store.audit` lines (`investigation_saved name=... bytes=... query_sha256=... preset=... model=...`) for save bursts and large reports; list `investigations\` for file count/size. Identify offending session/client if possible.
3. Determine dominant cost: `investigations`/`saves` (LLM-heavy), `searches`/`scrapes`/`pages_read` (Tor-heavy), or quota refusals (client retrying against limits). Distinguish engine outage (`engines_failing`, all engines failed) from abuse-driven flood.
4. Check host/provider spend and whether the client bypassed expected allowances (for example by reconnecting/new session, or looping cheap tools).

**Contain.**
1. Throttle or stop the cost: pause/stop the MCP server or Streamlit process, or set a provider-side spend cap/disable the key temporarily if spend is ongoing. For Tor saturation, stop the offending client/session (restarting Tor is a last resort and resets readiness; confirm bootstrap log).
2. Rotate `ROBIN_UI_TOKEN` if an unknown UI client is driving traffic; restrict network exposure to 127.0.0.1; ask the MCP host to require tool approval.
3. Preserve `robin_health` output, `store.audit` logs, saved file listing with sizes and timestamps, provider usage export. Do not delete saved investigations yet.
4. If `tor_unavailable` persists with no abuse, switch to runbook recovery for Tor bootstrap (check notice log and SOCKS port; see R-08) rather than treating as attack.

**Eradicate.**
1. For code defects: fix the unbounded path (argument bounds, result caps, filter reply parsing, `max_chars` ceiling, probe-cache cap, allowances) in `mcp_server.py`, `search.py`, `llm.py`, `llm_utils.py` or `pipeline.py`; add a regression test and, where relevant, a wave payload.
2. For operational exposure: reduce `max_results`/depth defaults, require host tool approval, set provider spend caps, and decide whether a global cross-session limiter is needed (track under R-13; per-session quotas alone reset on reconnect).
3. Re-run `poc\wave_runner.py` (3 passes), `tests\test_tool_allowances.py`, `tests\test_resource_bounds.py`, `tests\test_input_bounds.py`, and repo-r2 `tests\test_round2_hardening.py` if changed. Verify survivors 0.
4. Update risk register R-03/R-12/R-13 and tried/survived/changed log.

**Recover.**
1. Restart services with caps in place; call `robin_health` and confirm `signals: ok` (repo-r2) or expected baseline and Tor readiness.
2. Confirm provider/Tor load returns to normal; keep elevated monitoring for one billing cycle if spend was incurred.
3. Validate `investigations\` integrity (`robin_list_investigations`, spot-check latest files) before resuming normal use.

**Postmortem.**
Quantify cost (Tor time, tokens/calls, storage bytes), the control that failed or was missing (per-session vs global, cheap-tool loops, argument bound), tests/payloads added, threshold tuning, and risk updates.

### 2.4 (d) Stored XSS via saved report in Streamlit

**Scenario:** a malicious saved investigation (`investigations\*.json`, e.g. from a poisoned scrape/model report) injects HTML/JS/Markdown image beacon/unsafe link when rendered in the Streamlit UI or served via MCP resource.

**Automated triggers (any one):**
- `tests\test_ui_safety.py::RenderSinks::test_loaded_investigation_rendering_escapes_every_remote_field` or `Helpers::test_markdown_sanitizer_neutralizes_images_html_and_unsafe_schemes` fails.
- `poc\wave_runner.py` survivor in `w2_poisoned_scrape_to_prompt_to_saved_report_to_ui_and_followup`, `w4_script_kiddie_classics`, `w1_injection_families_are_data_not_code`, or `w1_trust_boundaries_hold_under_hostile_remote_text`.
- `poc\test_wave3_properties.py::test_sanitize_markdown_invariants` or `test_mcp_save_clean_never_emits_markdown_breakout` fails; `tests\test_storage_hardening.py::SavedRecordNormalisation::test_hostile_saved_shapes_are_normalised_without_raising` fails.
- Operator report: alert/execution in browser when viewing a saved report, unexpected external image request, or a quarantined report containing raw `<script`, `onerror=`, `javascript:` or unescaped `![`.
- Secondary runtime indicator (repo-r2 only): `tool_errors` >= 3 may accompany malformed saved-record handling; UI auth/cache bounds are covered by `tests\test_ui_auth.py::DeploymentDefaults::test_ui_inputs_and_caches_are_bounded`.

**Detect / triage.**
1. Preserve the suspect `investigations\investigation_*.json` file and its hash; record who viewed it and when.
2. Reproduce in an isolated/offline Streamlit session (`poc\probe_ui_auth.py` shows the AppTest pattern for the token gate) or unit-level with `ui_safety.sanitize_markdown`, `ui_safety.html_escape`, `ui_safety.md_link`. Check whether payload sits in summary, query, title/link, preset, model, notes or pivots.
3. Use repo-r2 `store.audit` `investigation_saved name=...` lines and file mtimes to scope which reports were created from the same suspicious scrape/model output. Treat every saved record as untrusted input.

**Contain.**
1. Stop the Streamlit service (or block access) and revoke/rotate `ROBIN_UI_TOKEN`; if a privileged browser session may have been compromised, rotate provider keys and any credentials reachable from the browser environment.
2. Quarantine affected `investigations\*.json` files: copy to evidence, then move out of the served directory so they are not listed or rendered (`robin_list_investigations` / MCP resources read the same store).
3. Warn users not to open saved reports until the fixed UI is deployed; clear any shared browser caches/sessions as appropriate.
4. If an external beacon fired, collect proxy/DNS logs for contacted hosts and treat data shown in that report as potentially exposed.

**Eradicate.**
1. Fix the escaping/neutralisation at the sink or helper in `ui_safety.py` / `ui.py` / `store.py` (escape HTML, Markdown punctuation/images, http(s)-only links, idempotent sanitisation); ensure the fix is applied at every render sink (stat tiles, notes, sources, findings, streaming/final chat, pivots, labels, error/health displays) and in MCP resource fencing.
2. Add regression tests in `tests\test_ui_safety.py` and wave/Hypothesis payloads; verify idempotence (`sanitize_markdown(sanitize_markdown(x)) == sanitize_markdown(x)` for the payload).
3. Run `tests\test_ui_safety.py`, `tests\test_ui.py`, `tests\test_ui_auth.py`, `tests\test_storage_hardening.py`, full suite, `poc\wave_runner.py` 3 consecutive clean passes, and `poc\test_wave3_properties.py`.
4. Update risk register R-14 (and R-11 if repo-r2 changes are involved) and tried/survived/changed log.

**Recover.**
1. Restart Streamlit with the fixed tree and a fresh token; render a known-clean report and a synthetic sanitised test report to confirm no active markup.
2. Restore only reports reviewed as clean (or sanitise/re-save them); keep quarantined originals in evidence.
3. Monitor `robin_list_investigations` / user reports for rendering issues; re-enable normal access.

**Postmortem.**
Document payload, sink, exposure window, whether any browser session/credential was at risk, why tests/fuzz missed it (new payload family), regression coverage and residual risk; update the weekly persona rotation notes if the payload came from a new source.

### 2.5 (e) Persistence failure losing investigations

**Scenario:** a save fails, writes a partial/corrupt file, loses an investigation, or the `investigations\` volume becomes unwritable/full, so reports are missing or unreadable.

**Automated triggers (any one):**
- `tests\test_storage_hardening.py` failure: `AtomicWrites::test_a_crash_during_write_leaves_no_partial_investigation_file`, `AtomicWrites::test_concurrent_saves_get_distinct_complete_files`, `LoadingIsBoundedAndTolerant::test_oversized_corrupt_and_non_utf8_files_are_skipped_while_good_ones_load`, or `SavedRecordNormalisation::test_hostile_saved_shapes_are_normalised_without_raising`.
- `tests\test_store.py::AnUnwritableDirectory::test_it_warns_and_returns_the_investigation_unsaved` or `tests\test_mcp_saving.py::TheSaveAllowance` / `RobinSaveInvestigation` failures.
- `poc\wave_runner.py` survivor in `w1_integrity_and_deletion_attacks_fail_closed` or `w5_crash_corruption_concurrency_missing_deps_clock` (corrupt storage, 8 concurrent saves, fsync failure, clock anomalies).
- Runtime (repo-r2 only): expected `store.audit` `investigation_saved name=... bytes=...` line is **missing** after a save request, or `robin_list_investigations` does not list a report the session said it saved. Note `SaveAuditTrail::test_save_emits_bounded_audit_with_query_digest_not_query` covers successful-save emission; failed writes currently emit only the `store` logger warning, not an audit event (R-15).
- Operator report: Streamlit warning/exception on save, missing file in `investigations\`, disk-full or permission alert, corrupt JSON on load.

**Detect / triage.**
1. Check the session/UI reply: if it says the report is intact in the conversation but not saved, or the MCP save returned `not saved` / error; capture exact text.
2. Inspect `investigations\` (filenames `investigation_YYYYMMDD_HHMMSS*.json`, sizes, permissions, free disk space, volume mount read-only). Check for `.tmp` leftovers.
3. Run `robin_list_investigations` and `store.load_investigations` style validation (or `tests\test_storage_hardening.py`) to separate unwritable directory vs corrupt/oversized/non-UTF-8 file vs quota refusal. Quota refusal (31st save in 10 minutes) is expected behaviour, not data loss; check `quota_refusals` / `quota_pressure` in repo-r2.
4. Preserve the directory listing and any corrupt/partial files; do not overwrite or delete them.

**Contain.**
1. Stop new saves/writes to the affected directory (pause MCP/UI or instruct users to stop saving) so no additional files are lost/overwritten.
2. Copy the report text out of the conversation/session immediately (the design keeps the investigation intact on save failure) and store it in a safe location outside the failing volume.
3. If disk full/permission/mount issue: free space or fix mount/permissions with the platform operator; if the volume is read-only, switch temporarily to a verified writable directory via configuration only if policy allows, recording the change.
4. Quarantine corrupt/oversized files into evidence before any cleanup; keep good files in place.

**Eradicate.**
1. For code regressions: fix atomic temp+fsync+hardlink publish, size cap/UTF-8 reads, `_saved_investigation_state` normalisation, or save error handling in `store.py` / `mcp_server.py` / `ui.py`; add regression tests in `tests\test_storage_hardening.py` or `tests\test_store.py`.
2. For operational root cause: repair volume permissions/space, correct `INVESTIGATIONS_DIR`/volume mount, or add alerting on failed saves (R-15); ensure backups/snapshots exist.
3. Re-run `tests\test_storage_hardening.py`, `tests\test_store.py`, `tests\test_mcp_saving.py`, full suite, and `poc\wave_runner.py` 3 consecutive clean passes. If repo-r2 audit/test changes are involved, run `SaveAuditTrail` too.
4. Update risk register R-15 (and R-11/R-16 as applicable) and tried/survived/changed log.

**Recover.**
1. Restore missing reports from backup/snapshot or re-save the preserved conversation report; verify each loads via `robin_list_investigations` and `store.load_investigations`.
2. Restart services; perform a test save and confirm a new `investigation_saved` audit line (repo-r2) and a complete file with no `.tmp`.
3. Confirm disk/volume health and backup schedule before returning to normal use; communicate which reports were recovered vs lost.

**Postmortem.**
Record which investigations were lost (use `query_sha256`/filenames from `store.audit` where available), root cause (code vs environment), why atomic-write/backup controls did not prevent loss, tests added, audit/alerting gaps (R-15), and owner/due dates.

### 2.6 Shared postmortem template (all runbooks)

Complete within 5 business days of containment; attach to `deliverables\rounds\evidence_<date>\postmortem.md` and link from the tried/survived/changed log.

| Field | Entry |
|---|---|
| Incident ID / severity / runbook used | `<SEV-n / 2(a)…2(e)>` |
| Detection | Which automated trigger fired (test, wave check, signal/metric, audit-log absence, operator report) and at what UTC time |
| Timeline (UTC) | Discovery → triage → containment → eradication → recovery → verification, with actor role and evidence path |
| Impact | Affected models/reports/keys/files/cost; whether any data left the host |
| Root cause | Code path/commit, configuration, or environment cause; why existing controls/tests missed it |
| Tried / survived / changed | Rows added to the tried/survived/changed log, including evidence paths |
| Corrective actions | Fix commit/test/wave payload/threshold/runbook change, owner, due date, verification result (suite, 3 clean wave passes, mutation where applicable) |
| Residual risk update | Risk register IDs updated/added; review date and owner; honest statement of what remains |
| Lessons / calendar update | Weekly persona or monthly chaos inject changes; quarterly procedure changes |

---

## 3. Living risk register

Machine-readable source: `deliverables\rounds\risk_register.json` (18 entries: R-01–R-18). All entries carry owner, review date, monthly check, status, controls, evidence and rationale. The JSON is authoritative; this table is a mirror.

### 3.1 Existing residuals from `repo\SECURITY.md` (10)

| ID | Residual (SECURITY.md) | Owner (role) | Review date | Status | Notes / linked evidence |
|---|---|---|---|---|---|
| R-01 | Model-level prompt injection cannot be eliminated | Model integration owner | 2027-03-31 | accepted-monitoring | Fences/instructions lower probability; verify reports against sources; live harness per model. |
| R-02 | No live-LLM compliance run in audit environment | QA / audit owner | 2027-03-31 | open | No provider credential; harnesses shipped. Close only after live runs with keys. |
| R-03 | MCP hosts can loop cheap tools within allowance | MCP server owner | 2027-03-31 | accepted-monitoring | Expensive tools capped (20 investigations / 30 health probes per 10 min); host approval remains operator control; see R-13. |
| R-04 | No HTTP health endpoint / Docker HEALTHCHECK | Deployment / container owner | 2027-03-31 | accepted | Same image serves Streamlit and stdio MCP; health via `robin_health` and `health.py`; see R-12. |
| R-05 | Pillow 13.0.0 CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9 unfixed | Dependency owner | 2027-03-31 (earlier if upstream releases a fix) | accepted-monitoring | `ImageMath` unused, no image uploads; pip-audit 106 deps / 1 advisory. |
| R-06 | Custom provider URLs may target loopback/private LAN by design (DNS rebinding residual) | Config / network owner | 2027-03-31 | accepted-monitoring | Link-local/metadata blocked; keep UI token-gated and bound to 127.0.0.1; probe memo capped in repo-r2 (R-11). |
| R-07 | `apt` packages not version-pinned | Container owner | 2027-03-31 | accepted | Rebuilds take current Debian bookworm patch level. |
| R-08 | Tor readiness without notice log treats open SOCKS port as ready | Tor / network owner | 2027-03-31 | accepted | Fail-open window before bootstrap; keep readable notice log configured; `test_tor.TorReadiness`, `test_misc_hardening.TorLogScanning`. |
| R-09 | Fork identity keeps upstream MCP label `io.github.apurvsinghgautam/robin` | Release / maintainer | 2027-03-31 | accepted | Registry compatibility; revisit if separate listing. |
| R-10 | Windows launcher `--port` adds no authentication | Windows packaging owner | 2027-03-31 | accepted-monitoring | Binds 127.0.0.1 by default; set `ROBIN_UI_TOKEN` before any exposure. |

### 3.2 New residuals (justified during Round 2/6 review)

| ID | New residual | Why justified (evidence) | Owner (role) | Review date | Status |
|---|---|---|---|---|---|
| R-11 | Round 2 changes (F-19 probe-memo cap, observability, `store.audit`, `max_chars` bound, UI depth clamp, `test_round2_hardening.py`) are uncommitted in `repo-r2` and absent from delivered `repo` HEAD | `git -C repo-r2 diff --stat` shows 4 modified files (+81/−5) plus untracked test; branch `security/rounds-2-11`. | Maintainer / security owner | 2027-03-31 | open |
| R-12 | Observability counters are process-local, pull-only, reset on restart, and cover only four closed-set signals | `repo-r2\mcp_server.py` `_METRICS`/`_METRIC_SIGNALS`; no persistence/exporter/alerting; `tool_errors` counts `_tool_error` exceptions only. | Observability / MCP owner | 2027-03-31 | open |
| R-13 | Per-session quotas reset on new session/process; no global/cross-session or cheap-tool budget | Allowances in `_SessionState`; SECURITY residual 3 plus reconnect amplification; no spend cap in code. | MCP server owner | 2027-03-31 | open |
| R-14 | No runtime detector for fence escape or stored XSS; detection is test/fuzz/harness-based | Round 1/2 code has no runtime semantic detector; `tool_errors` is exception-only; covered only by `poc\wave_runner.py`, `poc\test_wave3_properties.py`, unit tests and live canary harness. | Security engineering owner | 2027-03-31 | accepted-monitoring |
| R-15 | `store.audit` logs successful saves only; no failure event, tamper-evidence, or guaranteed off-host sink | `repo-r2\store.py` emits audit only after `_write_new_file`; failed writes log a `store` warning and return unsaved. | Storage owner | 2027-03-31 | open |
| R-16 | Runtime surfaces not exercised: Docker build/run/restart/healthcheck and image size, live Tor circuits, live provider LLM, Windows `.bat` end-to-end | `deliverables\09_commit_series_and_delivery.md` limitations; Docker CLI unavailable; stubbed Tor/LLM only. | QA / release owner | 2027-03-31 | open |
| R-17 | No CI pipeline; regression gates manual; repo-r2 full-suite result not captured with final summary at review time | No workflows under `.github` in either tree; `r2_full_tests.txt` tail lacked `Ran N tests ... OK`; repo HEAD 382 tests OK is the only verified suite result. | CI / release owner | 2027-03-31 | open |
| R-18 | `store.audit` `query_sha256` is deterministic over possibly low-entropy queries | `repo-r2\store.py` hashes query with SHA-256; logs can confirm guessed queries; raw query and report are not logged (`SaveAuditTrail` test). | Storage / privacy owner | 2027-03-31 | accepted-monitoring |

### 3.3 Review cadence

- **Monthly (at each chaos game day):** owner confirms status; open items R-02, R-11, R-12, R-13, R-15, R-16, R-17 get an interim check recorded in the tried/survived/changed log.
- **Quarterly (2027-03-31, at the full re-audit step 9):** every entry is formally re-reviewed; ratings, owners, controls and review dates updated; closed items need evidence; new findings become new IDs.
- **Out of cycle:** any incident (Section 2) or new surviving attack family updates the register within 5 business days. Upstream Pillow release is an earlier review trigger for R-05.

---

## 4. Security metrics and KPIs

Only verified artifact numbers are listed. Metrics with no historical observations are explicitly marked **undefined** with a definition so the first real observation can be recorded.

### 4.1 Verified inputs (provenance)

| Input | Verified value | Artifact |
|---|---:|---|
| Tracked files / lines (Round 1 final ledger) | 69 files / 17,477 lines | `final_line_counts.tsv`, `final_file_inventory.tsv` |
| Production Python | 15 files / 7,415 lines (7.42 KLOC) | `final_line_counts.tsv` |
| Production incl. `.sh`/`.bat` | 18 files / 7,618 lines (7.62 KLOC) | `final_line_counts.tsv` |
| Tests | 35 files / 8,086 lines (8.09 KLOC) | `final_line_counts.tsv` |
| Docs/config | 16 files / 1,773 lines | `final_line_counts.tsv` |
| Round 1 findings | 18 tracked IDs (F-01…F-18); F-13 folded into F-11, F-16 folded into F-08; 0 open code findings in repo HEAD | `deliverables\06_findings_and_fixes.md`, `00_INDEX_AND_SCORECARD.md` |
| Test suite (repo HEAD `dd919ef`) | 382 tests OK in 53.2 s; baseline 306 tests → 1 fail / 5 errors | `final_full_tests.txt`, `baseline_tests.txt` |
| Attack waves | 18 checks / 143 payloads; 0 survivors on passes 1, 2, 3 | `wave_pass_1..3.json`; `deliverables\rounds\triage_rerun.json` also records 18/18, 143, 0 survivors |
| Hypothesis properties | 14 properties; 3 passes 14/14; up to 1,680 generated examples/pass (5,040 budget over 3 passes) | `deliverables\07_attack_waves_and_fuzz.md`, `poc\test_wave3_properties.py` |
| Mutation (Round 1 parent-revert) | 11/11 parent-revert cases failed pre-fix; targeted F-04 failed 5 tests | `mutation_results.json`, `mutation_results_f04.json` |
| Mutation score (Round 3 artifact) | 63 mutants / 46 killed / 4 survived / 13 invalid / 0 timeout → 73.0% mutation score (killed-only 73.0%), repo `dd919ef`, 4 workers, baseline 60 tests OK | `mutation_score_results.json`, `deliverables\rounds\R3_mutation_score.md` |
| Seeded-fault detection (Round 5 artifact) | 12/12 seeded faults caught (100%, 0 missed); 12 faults against existing tests on `repo` copy | `seeded_fault_results.json`, `deliverables\rounds\R5_meta_audit.md` |
| Static analysis | bandit 8 LOW / 0 MEDIUM / 0 HIGH; semgrep 2 INFO (Tor HTTP sessions in `scrape.py`, `search.py`); pip-audit 106 deps / 1 advisory (Pillow 13.0.0, CVE-2026-137940) | `sast\bandit_final.json`, `sast\semgrep_final.json`, `sast\pip_audit_final.json` |
| Benchmarks | A/B medians (3 runs each) in 4.6 | `bench_ab_base_1..3.json`, `bench_ab_head_1..3.json` |
| repo-r2 suite | **unverified** at review time (no final summary observed in `r2_full_tests.txt`) | `r2_full_tests.txt` |

### 4.2 Bugs/KLOC by class (Round 1, single audit snapshot)

Basis: 18 tracked Round 1 finding IDs and 7.42 KLOC production Python. Each ID is assigned one primary class by the audit; several findings span multiple classes (for example F-08 SSRF/DoS, F-18 info-disclosure/trust boundary), so counts are not mutually exclusive in root cause. This is an audit finding density, **not** a longitudinal defect rate.

| Primary class | Finding IDs | Count | Findings per production KLOC (7.42) |
|---|---|---:|---:|
| Resource exhaustion / DoS / cost | F-05, F-06, F-07, F-09, F-12 | 5 | 0.67 |
| Secrets / information disclosure | F-04, F-18 | 2 | 0.27 |
| Prompt injection / output encoding / trust boundary | F-03, F-14 | 2 | 0.27 |
| SSRF / URL policy | F-08, F-16 (folded) | 2 | 0.27 |
| Storage integrity / availability | F-11, F-13 (folded) | 2 | 0.27 |
| Config / input validation (launcher/health) | F-15, F-17 | 2 | 0.27 |
| Access control / authorization | F-02 | 1 | 0.13 |
| Supply chain / deployment | F-10 | 1 | 0.13 |
| Availability / functional packaging | F-01 | 1 | 0.13 |
| **Total** | F-01…F-18 | **18** | **2.43** |

Notes: Round 2 `repo-r2` worktree contains F-19 (probe memo unbounded; fixed in worktree, not merged/committed). Line counts for `repo-r2` were not re-ledgered, so no Round 2 density is computed. Historical bug-density baseline for earlier rounds is undefined.

### 4.3 MTTR / incident-response KPI definitions (placeholders)

No incident records exist in the artifacts, so all values are **undefined** until the first real incident or game-day drill is logged. Fill from `deliverables\rounds\evidence_*` timelines and `store.audit`/`robin_health` timestamps.

| KPI | Definition | Start timestamp | End timestamp | Current value | Target |
|---|---|---|---|---|---|
| MTTD | Mean time to detect = mean(first automated trigger or operator observation − incident start) | First hostile action/save/failure time (earliest evidence) | First signal: failing wave JSON, `robin_health` signal/metric crossing, test failure, or report | undefined (0 recorded incidents) | Set after first quarterly review |
| MTTC | Mean time to contain = mean(containment complete − detection) | Detection timestamp | Containment action completed (process stopped, key revoked, files quarantined, writes halted) | undefined | — |
| MTTR | Mean time to recover = mean(service/report restored and verified − detection) | Detection timestamp | Verification complete (clean wave/suite, `robin_health` baseline, report loads/saves verified) | undefined | — |
| Revocation time | Mean(provider key revoked − leak known) | Leak known/trigger timestamp | Revocation confirmation from provider | undefined | — |
| Drill success rate | Clean game days / scheduled game days | — | — | undefined (no game days logged yet) | 100% with failures recorded honestly |

### 4.4 Mutation trend

Two mutation artifacts exist, but they use different methods and are not a like-for-like time series:

- **Round 1 targeted parent-revert** (`poc\mutation_check.py`, `mutation_results.json`): 11 cases (F-05, F-04, F-03, F-02, F-06, F-07, F-08, F-09, F-10, F-11, F-12/14/15/17), all `failed_as_expected: true`; targeted `poc\mutation_f04.py` failed 5 of 6 tests pre-fix.
- **Round 3 mutation score** (`deliverables\rounds\R3_mutation_score.md`, raw `mutation_score_results.json`): 63 deliberate mutants across 12 critical modules on clean `repo` at `dd919ef`; 46 killed, 4 survived, 0 timeout, 13 invalid → **73.0%** mutation score (killed-only 73.0%); baseline 60 distinct targeted tests OK.
- **Round 5 seeded-fault meta-audit** (`deliverables\rounds\R5_meta_audit.md`, raw `seeded_fault_results.json`): 12 seeded faults, **12/12 caught** (100%, 0 missed) by existing tests on temporary copies of `repo`; this measures detection sensitivity for those 12 faults, not whole-suite coverage.

Comparable trend across repeated rounds is **not yet available** (single score per method; 4 surviving mutants in Round 3 are the backlog to triage before the next quarter). Record the same mutation-score harness each quarter. Repo-r2 F-19 has tests but no mutation-run artifact.

### 4.5 Attack family growth

| Dimension | Verified Round 1 value | Growth trend |
|---|---:|---|
| Wave checks | 18 (Wave 1: 8 checks/93 payloads; Wave 2: 4/20; Wave 4: 5/22; Wave 5: 1/8) | Only one verified snapshot; earlier rounds undefined |
| Weighted payloads per full pass | 143 | No new winning family in passes 2–3 after F-18 fix |
| Personas | 5 (`script_kiddie`, `trusted_insider`, `malicious_website`, `malicious_mcp_client`, `resource_attacker`) | Fixed set in `poc\wave_runner.py` |
| Hypothesis properties | 14 (up to 1,680 generated examples/pass) | 3 consecutive 14/14 passes; one product defect (`"!["` idempotence) found and fixed during audit |
| Survivors | 0/143 on passes 1–3 after F-18/F-03 fixes; pre-final pass had F-18 survivor | Trend undefined beyond Round 1; record each monthly/quarterly pass |

### 4.6 CI pass rate

**Undefined** — no CI configuration/workflows were found in `repo` or `repo-r2` (`.github` has only issue template and assets) and no CI runs were executed. Manual evidence available: repo HEAD full suite `Ran 382 tests in 53.176s — OK`; baseline `306 tests → 1 fail / 5 errors`; `final_full_tests.txt` and `baseline_tests.txt` are the source logs. repo-r2 suite result is not verified (see 4.1). Once CI exists, compute pass rate as passed pipeline runs / total pipeline runs (exclude cancelled) per branch/period.

### 4.7 Performance trends

Verified A/B benchmark medians, 3 runs each, baseline worktree at `ff54fef` vs hardened HEAD `dd919ef` (`bench_ab_base_*.json`, `bench_ab_head_*.json`; no metric regressed >10%):

| Metric | Baseline median | Hardened median | Delta |
|---|---:|---:|---:|
| `import_ms` | 13,211.39 | 11,033.28 | −16.5% |
| `build_server_ms` | 41.81 | 26.34 | −37.0% |
| `mcp_robin_search_ms` | 13.28 | 10.54 | −20.6% |
| `pipeline_stub_run_ms` | 8.80 | 4.50 | −48.9% |
| `fence_8k_ms` | 0.56 | 0.07 | −87.5% |
| `flatten_scraped_ms` | 3.42 | 0.36 | −89.5% |
| `scrub_50k_ms` | 0.05 | 0.04 | −20.0% |
| `filter_parse_100_ms` | 0.01 | 0.01 | 0% |
| `search_process_1000_ms` | 5.40 | 3.91 | −27.6% |

Multi-round trend is **undefined** (one A/B comparison only); add a benchmark run each quarter. ReDoS reference: 50,000 `<` defang 102.58 s → 0.0004 s (~256,000×) recorded in `deliverables\00_INDEX_AND_SCORECARD.md`.

### 4.8 Image size budget

**Unmeasured / budget unset.** Docker CLI was not installed on the audit host; no image build or size measurement was possible (`deliverables\09_commit_series_and_delivery.md`). Verified image inputs only: `Dockerfile` (55 lines) with digest-pinned base image and exact-pinned dependencies (`tests\test_deployment_hardening.py::ImageInputs`), `.dockerignore` excluding host artefacts. Proposed process: on the first Docker-enabled build, record `docker image inspect --format '{{.Size}}' <image>` in the quarterly evidence folder, set a provisional cap (candidate 1.5 GB pending owner approval), and treat >10% growth or cap breach as a release review trigger. Do not present any current image size as measured until that artifact exists.
