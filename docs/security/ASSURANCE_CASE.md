# R9 — GSAE Assurance Case, Residual-Risk Register & Certification Summary

**Decision: MAPPED — NOT CERTIFIED.**

- **Audit date:** 2026-12-27
- **Target baseline:** `repo/` on branch `security/fortress-hardening` at commit
  `dd919ef026b7a57c8e18170280678eff82da7277` (clean working tree), 20 commits on
  top of `main` `7a303a13d37d8400ea98de640b3c4449cb6c2b22`.
- **Evidence cut-off:** 2026-12-27, using the artifact versions present at
  finalization (R3: 92.1%, 5 survivors; local live validation: core checks PASS;
  wave rerun: 18/18). Paths are relative to `robin-audit/` unless stated.
- **Verdict basis:** the controls are mapped to tests, waves, mutation checks,
  static analysis and benchmarks; they are **not** certified for live-model,
  container-runtime or live-Tor operation because those validations were not
  executed. Local MCP/Streamlit/scale checks and a core live validation passed,
  but no live LLM inference, Docker container run or live onion search is
  claimed here.
- **Evidence-boundary warning:** `repo-r2/` is a linked worktree on branch
  `security/rounds-2-11` that advanced beyond the audited baseline with commits
  `7e53b0a`, `102f4b2`, `a02f22d`, `6d1e906` (HEAD), plus later working-tree
  edits to `.dockerignore`, `robin_windows.py`, `setup-windows.bat` and an
  untracked `.gitattributes` from the Round 5 platform audit. Its
  `r2_full_tests.txt` (`Ran 388 tests ... OK`) is an earlier post-baseline
  snapshot, not a result for the current tree and **not** part of the audited
  `repo@dd919ef` snapshot. Observations that depend on `repo-r2` or later
  rounds are labelled supplemental below.

---

## 1. GSAE assurance case

### 1.1 Goal

**G1 — Robin contains untrusted dark-web content and degrades safely.**

Robin is a defensive OSINT tool that reads attacker-controlled pages, search
results and model/provider output over Tor and presents analyses to an operator
or a semi-trusted MCP host. The goal is that untrusted content cannot obtain
code execution, host control, secret disclosure or unbounded resource use, and
that failures close safely rather than silently producing unsafe or misleading
results.

### 1.2 Context and assumptions

| ID | Context / assumption |
|---|---|
| C1 | Single-operator deployment. The operator controls the host, `.env`/environment, Tor executable and the saved-investigations volume. These are trusted inputs. |
| C2 | The MCP host/agent is semi-trusted: it runs on the operator's machine, but its own model can be prompt-injected by page text. Host-level tool approval remains an operator control. |
| C3 | Scraped pages, titles/links, search-engine pages, provider catalogues, model output, saved records and DNS answers for custom provider URLs are untrusted. |
| C4 | The audited artifact is `repo@dd919ef` only. The later `repo-r2` branch (`7e53b0a`..`6d1e906` plus working-tree edits), Round 2/5 hardening, and any later edits require a fresh evidence closure before being included in this case. |
| C5 | Out of scope: compromise of the OS, Python/Streamlit runtime, Tor binary or upstream LLM provider; stolen API keys; physical access; host-level denial of service; model providers' own training/system-prompt behaviour beyond Robin's prompts. |

### 1.3 Strategies

The goal is decomposed into six strategies. Each argument names the claim it
supports and the evidence nodes from Section 2.

#### S1 — Containment of untrusted content

Untrusted text is stripped of hiding characters, defanged and fenced before it
reaches a model or host; model-derived text is re-treated as untrusted at UI,
MCP and storage boundaries.

- **A1.1 (Fence integrity).** Scraped text, titles, search results, follow-up
  summaries and model reports are scrubbed and wrapped in untrusted-content
  delimiters; forged/look-alike delimiters are defanged in linear time, and the
  fenced layout is asserted structurally. **Evidence:** commits `3810885`,
  `e3cc01e`, `4545a14`, `dd919ef`; `repo/scrape.py`, `repo/llm.py`,
  `repo/prompts.py`; `repo/tests/test_fencing.py` (notably
  `FencesCannotBeForged.test_no_body_source_or_suffix_can_forge_a_delimiter`,
  `FencesCannotBeForged.test_defanging_a_long_angle_run_is_linear_and_still_defangs`,
  `EveryModelInputIsFenced.test_every_hostile_string_the_real_pipeline_sends_a_model_is_fenced`);
  `repo/tests/test_misc_hardening.py` (`FollowupSummaryIsFenced.test_hostile_summary_sits_inside_its_own_fence`);
  `repo/tests/test_mcp_investigate.py` (`TheReplyIsFenced`). **E01–E04, E12, E17.**
  *Status:* verified for the tested structural invariants; the full live
  pipeline uses the same functions, but no live model run was executed.
- **A1.2 (UI/text sinks).** Remote/model/saved fields rendered by the Streamlit
  UI are HTML- and Markdown-escaped; raw HTML and Markdown images are
  neutralised; only `http(s)` link destinations survive; escaping is idempotent.
  **Evidence:** commit `bb20f9c` plus `4545a14`, `dd919ef`;
  `repo/ui_safety.py`, `repo/ui.py`;
  `repo/tests/test_ui_safety.py` (`Helpers`, `RenderSinks`) and
  `repo/tests/test_storage_hardening.py::SavedRecordNormalisation`; wave check
  `w2_poisoned_scrape_to_prompt_to_saved_report_to_ui_and_followup` in
  `deliverables/rounds/triage_rerun.json`. **E04, E12.**
- **A1.3 (Saved-record containment).** Saved investigations are shape-checked,
  bounded, UTF-8-only, atomic, fenced as MCP resources, and re-escaped at the
  UI. Raw scraped page text is not persisted. **Evidence:** commit `1b42328`
  (`F-11`); `repo/store.py`, `repo/mcp_server.py`, `repo/ui.py`;
  `repo/tests/test_storage_hardening.py`
  (`LoadingIsBoundedAndTolerant`, `AtomicWrites`, `SavedRecordNormalisation`),
  `repo/tests/test_mcp_saving.py` (`SavedInvestigationsAsResources`),
  `repo/tests/test_mcp_fencing.py` (`TheToolReplies`). **E12, E13.**
- **A1.4 (Residual).** Fences constrain *where* content sits; they do not make
  a model immune to persuasion. A page inside a valid fence can still persuade
  a model to write false findings or suggest a malicious pivot. No runtime
  detector verifies semantic obedience, and no live model-compliance artifact
  exists. This is risk **R9-01** and acceptance gap **R9-02**. **E16, E17.**
  *Not a confirmed code-level fence escape in `dd919ef`.*

#### S2 — Least agency

Robin exposes a small read-oriented MCP surface, gates expensive or dangerous
actions, and bounds caller input and stored data.

- **A2.1 (No ambient code execution).** The nine served tools offer no shell,
  no filesystem path parameter, no arbitrary write verb and no eval/exec sink.
  **Evidence:** `repo/mcp_server.py` (`TOOL_NAMES` and tool definitions);
  `repo/tests/test_mcp_tools.py::TheServedSurface.test_nine_tools_are_served_each_with_a_description`
  and `test_no_tool_offers_a_write_verb_or_a_path_parameter`;
  `deliverables/03_coverage_static_ledger.md` static checklist; commit
  `546fe6a` and earlier surface tests. **E03, E13.**
- **A2.2 (Scrape/filter and URL gates).** `robin_scrape` accepts only ids
  returned by the session's `robin_filter` step; clearweb URLs require explicit
  `allow_clearweb=true`; session ids are isolated; status words and HTTP codes
  are checked against closed sets; non-onion URLs are refused by default.
  **Evidence:** `repo/mcp_server.py`, `repo/scrape.py`;
  `repo/tests/test_mcp_tools.py`
  (`ResultIdsBelongToOneSession.test_each_session_scrapes_only_its_own_results`,
  `RobinScrape.test_search_ids_scrape_only_once_robin_filter_kept_them`,
  `RobinScrape.test_explicit_urls_need_no_search_and_clearweb_needs_opting_in`);
  `repo/tests/test_mcp_fencing.py::TheToolReplies.test_scrape_status_words_and_http_codes_are_validated`;
  `repo/tests/test_scrape.py::OnlyOnionHostsAreFetchedByDefault`;
  commit `2d0dcdc`. **E13, E14.**
- **A2.3 (Bounded caller/resource inputs).** Schema and runtime bounds cover
  MCP arguments, pipeline inputs, search/scrape result volumes and filter reply
  parsing; storage is capped at 4 MiB per record. **Evidence:** commit
  `546fe6a`, `2d0dcdc`, `1b42328`; `repo/tests/test_input_bounds.py`
  (`McpArgumentsAreBounded.test_two_megabyte_query_is_refused_before_search`,
  `PipelineInputsAreBounded`), `repo/tests/test_resource_bounds.py`
  (`EngineFloodsAreCapped`, `ModelReplyExplosionIsBounded`),
  `repo/tests/test_mcp_tools.py::TheScrapeCap`; waves `dos`,
  `tool_mcp_abuse`, `persona:resource_attacker` in `wave_pass_1.json`–`3.json`.
  **E04, E13.**
- **A2.4 (Per-session allowances).** Expensive MCP actions are reserved before
  their first await in a per-session sliding window: 20 investigations and 30
  health probes per 10 minutes; saves are capped at 30 per 10 minutes; failed
  or early paths release slots. **Evidence:** commit `341828e`;
  `repo/mcp_server.py` (`_SessionState`, `MAX_INVESTIGATIONS_PER_WINDOW`,
  `MAX_HEALTH_PROBES_PER_WINDOW`, `MAX_SAVES_PER_WINDOW`);
  `repo/tests/test_tool_allowances.py`
  (`InvestigationAllowance.test_21st_investigation_in_the_window_is_refused_and_time_reopens_it`,
  `HealthProbeAllowance`), `repo/tests/test_mcp_saving.py::TheSaveAllowance`;
  wave checks `w4_resource_attacker_cost_and_quota_exhaustion`. **E04, E13.**
- **A2.5 (Residual).** Cheap tools (`robin_search`, `robin_filter`,
  `robin_refine`, `robin_scrape` within argument bounds) have no per-session
  cap or global spend budget; allowances are per session and reset on reconnect
  or process restart. A host can still loop them. Host-level tool approval is
  the remaining control. This is **R9-06** (and watchlist item W2). **E16.**

#### S3 — Fail-closed behaviour

Network, parsing, storage, authentication and error paths default to refusal or
a bounded safe result rather than open access or raw failure text.

- **A3.1 (Tor and egress policy).** Searches, scrapes and engine health checks
  use hardened `socks5h://127.0.0.1:9050` sessions with `trust_env=False`,
  manual same-policy redirects, a 5-hop limit, byte caps and clearweb opt-in;
  non-onion URLs are refused absent explicit opt-in. **Evidence:** commits
  `ee50094`, `ecc5880`; `repo/search.py`, `repo/scrape.py`;
  `repo/tests/test_tor.py`
  (`EverySessionIsATorSession.test_every_fetch_path_sends_through_tor`,
  `TorReadiness.test_the_probe_needs_an_open_port_and_a_bootstrapped_log`),
  `repo/tests/test_scrape.py` (`OnlyOnionHostsAreFetchedByDefault`,
  `RedirectsAreCheckedOnEveryHop`, `BodiesAreCappedOrLeftUnread`),
  `repo/tests/test_search.py::ResultsAreDedupedThenCappedPerHost`; wave checks
  `w1_injection_families_are_data_not_code`, `w4_malicious_website_controls_scraped_content`.
  **E04, E12, E14.**
- **A3.2 (Provider-probe SSRF/size policy).** Custom/provider catalogue fetches
  validate scheme, length, whitespace/control/backslash and userinfo; refuse
  literal link-local/metadata hosts; follow at most three same-origin redirects
  with re-validation each hop; reject declared/streamed bodies over 2 MiB; parse
  only JSON from capped bytes; failures return an empty list. **Evidence:**
  commit `ee50094` + `2cb9c9f`; `repo/http_safe.py`, `repo/llm_utils.py`,
  `repo/model_registry.py`; `repo/tests/test_http_safe.py`
  (`UrlValidation.test_ambiguous_and_internal_urls_are_refused`,
  `BoundedFetch.test_cross_origin_redirect_is_refused`,
  `BoundedFetch.test_streamed_oversize_is_cut_at_the_cap`,
  `BoundedFetch.test_declared_oversize_is_refused_from_the_header`, provider
  probe caller-wiring tests); wave `w1_injection_families...`. **E04, E14.**
  *Residual:* literal checks do not resolve hostnames; see **R9-05**.
  The supplemental Round 5 platform audit (`deliverables/rounds/R5_platform_network_human.md`,
  same `http_safe` design in the follow-on tree) additionally records that
  `bounded_get_json` uses bare `requests.get` with default env-proxy/CA/.netrc
  trust, alternate IPv4/IPv6-ULA forms and DNS names are not blocked, and
  `http://` OpenRouter/custom endpoints are accepted. Those are additional
  credible facets of R9-05, not findings evaluated in 00–09.
- **A3.3 (Secret redaction and error containment).** Provider errors are
  redacted at every log/UI/MCP sink; unexpected tool exceptions are converted
  to a bounded fenced error with the secret replaced; an unprobed health slot is
  released; rate-limit warnings are redacted. **Evidence:** commits `da63297`,
  `6ee70c4`; `repo/config.py`, `repo/llm.py`, `repo/llm_utils.py`,
  `repo/health.py`, `repo/mcp_server.py`, `repo/ui.py`;
  `repo/tests/test_secret_boundaries.py` (`RedactionForms`, `BoundaryLeaks`),
  `repo/tests/test_tool_error_containment.py` (all six tests), wave
  `w1_secrets_never_reach_replies_logs_ui_or_prompts`, `w5` generic-exception
  check. **E04, E14.** *Qualification:* supplemental R11 probes on `repo@dd919ef`
  found two remaining baseline gaps: `llm.py` retry/pivot redaction calls omit
  `cfg`, so non-common-shape keys leak in logs (`R11-F2`); provider-controlled
  model-name fields are fenced but not redacted in model listing, health echo,
  investigate details and saved records (`R11-F3`). See `R9-04` and Q11.
- **A3.4 (Auth, storage and outage fail-closed).** The container UI requires a
  token, generating one before Streamlit if unset and failing closed if token
  generation fails; Windows launches loopback-bound; corrupt/oversize/non-UTF-8
  saved files are skipped; atomic write protects reports on crash; an engine
  outage is reported as `engines_unreachable`, not “no results”; Tor not ready
  returns `tor_bootstrapping` without searching. **Evidence:** commits
  `fbfc4d6`, `1b42328`, `e3cc01e`, `6ee70c4`; `repo/entrypoint.sh`,
  `repo/ui.py`, `repo/store.py`, `repo/search.py`, `repo/mcp_server.py`;
  `repo/tests/test_ui_auth.py`
  (`TokenGate.test_set_token_blocks_everything_until_the_right_token_is_entered`,
  `DeploymentDefaults.test_container_ui_generates_and_exports_a_token_before_streamlit`),
  `repo/tests/test_storage_hardening.py::AtomicWrites`,
  `repo/tests/test_mcp_tools.py::RobinSearch.test_an_outage_never_reads_as_an_empty_dark_web`,
  `repo/tests/test_mcp_investigate.py::TheStatuses.test_an_engine_outage_in_the_real_pipeline_is_reported_as_one`,
  `repo/tests/test_mcp_tools.py::TorBootstrapping`. **E12, E14.**
  *Residuals:* no-log Tor readiness (**R9-07**), DNS-rebinding/private target
  via custom URLs (**R9-05**), and unexecuted Docker runtime (**R9-03**).

#### S4 — Detection and observability

Robin makes security-relevant failures visible at test time and through its
health tool, without leaking secrets into that output.

- **A4.1 (Test- and health-time detection).** `robin_health` reports Tor and
  model/engine probe states with secrets redacted; unexpected tool errors are
  contained and counted in tests; search outage status distinguishes failed
  engines from empty results; static/secret scans are reconciled. **Evidence:**
  `repo/tests/test_mcp_tools.py::RobinHealthAndModels.test_health_reports_tor_and_a_models_probe`,
  `repo/tests/test_mcp_fencing.py::TheToolReplies.test_health_fences_what_the_provider_said`,
  `repo/tests/test_tool_error_containment.py`, `repo/tests/test_secret_boundaries.py`;
  `deliverables/05_sast_reconciliation.md`; `sast/bandit_final.json`,
  `sast/semgrep_final.json`, `sast/pip_audit_final.json`. **E04, E10, E14.**
- **A4.2 (Limits — honest gap).** At `dd919ef` there is no runtime semantic
  detector for fence escape or stored XSS; detection is test/fuzz/wave/live-
  harness based. There is no Dockerfile `HEALTHCHECK` and no app-level HTTP
  health endpoint covering Tor/providers; `robin_health` is an MCP tool, while
  Streamlit's built-in `/_stcore/health` only checks the web process (it returned
  HTTP 200 in `live_validation_evidence.json`). Audit logging (`store.audit`)
  and `signals:`/`metrics:` lines exist only in the later `repo-r2` branch,
  not in `repo@dd919ef`. **Evidence:** `repo/SECURITY.md`,
  `repo/Dockerfile`, `deliverables/rounds/live_validation_evidence.json`,
  `deliverables/rounds/R6_operations_runbooks.md`, `deliverables/rounds/risk_register.json`.
  **E16, E18, E19.** This is **R9-08** and **R9-02**.

#### S5 — Supply-chain and build integrity

Build inputs are constrained so the image contains only expected code and
dependencies, with an explicit accepted residual rather than an unexamined
advisory.

- **A5.1 (Image input control).** The base image is digest-pinned; runtime is
  non-root UID 1000; direct Python dependencies are exact-pinned; `.dockerignore`
  excludes `.env`, virtualenvs, Tor state, logs, caches and tests while keeping
  `.env.example` and the runtime logo; Streamlit telemetry/run-on-save are off;
  the Tor SOCKS port is unpublished. **Evidence:** commit `ecc5880`;
  `repo/Dockerfile`, `repo/requirements.txt`, `repo/.dockerignore`,
  `repo/.streamlit/config.toml`; `repo/tests/test_deployment_hardening.py`
  (`ImageInputs.test_base_image_is_pinned_by_digest`,
  `ImageInputs.test_every_requirement_is_exactly_pinned`,
  `ImageInputs.test_build_context_excludes_host_artefacts_but_keeps_runtime_needs`),
  `repo/tests/test_packaging.py`; `deliverables/01_recon_baseline.md`. **E01,
  E15.**
- **A5.2 (Dependency/advisory reconciliation).** `bandit_final.json` has 8 LOW
  results (all dismissed with reasons); `semgrep_final.json` has 2 INFO hits
  (Tor HTTP sessions, dismissed as required); `pip_audit_final.json` has 106
  dependencies and exactly one advisory: Pillow 13.0.0 CVE-2026-137940 /
  GHSA-rr9w-vmjp-9cg9 with no fixed upstream version, accepted because
  `ImageMath` and image uploads are unused. **Evidence:**
  `deliverables/05_sast_reconciliation.md`; `sast/bandit_final.json`,
  `sast/semgrep_final.json`, `sast/pip_audit_final.json`; `repo/SECURITY.md`.
  **E10, E16.**
- **A5.3 (Residual).** `apt` packages in the Docker build are not version-pinned
  and `pip install --upgrade pip` is unpinned; Pillow's transitive advisory
  remains unfixed upstream; the fork keeps the upstream MCP server label
  `io.github.apurvsinghgautam/robin` in `Dockerfile` and `server.json`. No
  Docker build/run, image vulnerability scan, SBOM or image-size artifact exists
  in the evidence set. **E16, E18, E19.** Risks **R9-03, R9-09, R9-10**;
  fork-label identity is watchlist **W7**. Supplemental gitleaks output (`sast/gitleaks_dir.json`: 4 hits;
  `sast/gitleaks_history.json`: 2 hits) is limited to `.env.example`
  placeholders and test fixtures (`test_tool_error_containment.py` synthetic
  `sk-live-F18SECRET...`, `test_config.py` model-name string); it is not yet
  reconciled in `05_sast_reconciliation.md` and is not claimed as a clean scan.

#### S6 — Operations and assurance process

The audit leaves reproducible evidence, known limits and a risk-review process
so that what is mapped is not mistaken for what is certified.

- **A6.1 (Regression and verification strength).** The committed tree has 382
  test methods; `final_full_tests.txt` records `Ran 382 tests ... OK`; the
  baseline log recorded 306 tests with 1 failure and 5 errors. Parent-revert
  mutation checks record 11/11 cases failing pre-fix plus targeted F-04
  (5 failures), and `triage_rerun.json` records an independent 18/18 wave rerun
  with 143 payloads and 0 survivors. Supplemental R3 mutation scoring is 58
  killed / 5 survived / 0 invalid / 0 timeout out of 63 (92.1%), and R5
  seeded-fault detection is 12/12. **Evidence:** `final_full_tests.txt`,
  `baseline_tests.txt`, `wave_pass_1.json`–`3.json`,
  `deliverables/rounds/triage_rerun.json`, `mutation_results.json`,
  `mutation_results_f04.json`, `deliverables/rounds/mutation_score_results.json`,
  `deliverables/rounds/R3_mutation_score.md`,
  `deliverables/rounds/seeded_fault_results.json`,
  `deliverables/rounds/R5_meta_audit.md`. **E02, E04, E06–E08.**
- **A6.2 (No performance regression in the tested environment).** Same-condition
  A/B median results show no metric regressing more than 10%; the worst delta is
  0% on `filter_parse_100_ms`, and every other median is faster. **Evidence:**
  `bench_ab_base_1.json`–`3.json`, `bench_ab_head_1.json`–`3.json`;
  recomputed medians in Section 2 (E09). **E09.**
- **A6.3 (Explicit limits and process).** Delivered documentation records skipped
  live LLM, Docker, live Tor and batch-file tests; R6 provides runbooks, a
  living risk register and a quarterly procedure. A later local validation pass
  (`deliverables/rounds/live_validation.md`,
  `live_validation_evidence.json`) exercised the real MCP stdio flow through
  save/list/read, Streamlit smoke and 1,000/2,000-record scale corpora; it
  still had no Docker, Tor listener or provider key. No CI workflow exists in
  `repo@dd919ef` under `.github` (later `repo-r2` commit `102f4b2` adds one,
  outside this baseline); `verify_all.ps1` is a draft helper that prefers
  `repo-r2` and writes logs. **Evidence:** `deliverables/08_reaudit_and_live.md`,
  `deliverables/09_commit_series_and_delivery.md`,
  `deliverables/rounds/live_validation.md`,
  `deliverables/rounds/live_validation_evidence.json`,
  `deliverables/rounds/R6_operations_runbooks.md`,
  `deliverables/rounds/risk_register.json`, `repo/.github/` (only issue template
  and asset), `verify_all.ps1`. **E01, E16, E17, E18, E19.**

---

## 2. Evidence register

**Status key:** *Verified* = file/log exists and its numbers were checked for
this case; *Reported* = claim appears in a deliverable with a test/harness but
no raw run artifact found; *Supplemental* = exists now but post-dates 00–09 or
is outside the committed baseline; *Open* = validation absent.

- **E01 — Target tree and delivery state (Verified).** `repo/` clean at
  `dd919ef026b7a57c8e18170280678eff82da7277`; 20 commits on `main`
  `7a303a13d37d8400ea98de640b3c4449cb6c2b22`; 69 tracked files;
  `patch-series/0001..0020-*.patch` (20 files);
  `deliverables/09_commit_series_and_delivery.md`; `final_file_inventory.tsv`.
- **E02 — Baseline and final test logs (Verified).**
  `baseline_tests.txt` (`Ran 306 tests ... FAILED (failures=1, errors=5)`);
  `final_full_tests.txt` (`Ran 382 tests in 53.176s ... OK`); baseline failure
  causes explained in `deliverables/01_recon_baseline.md`. Test-method count in
  `repo/tests/test_*.py` is 382.
- **E03 — Coverage, threat model and data-flow mapping (Verified as audit
  documents).** `deliverables/02_threat_model.md` (8 components × STRIDE),
  `deliverables/03_coverage_static_ledger.md` (69 files / 17,477 lines),
  `deliverables/04_data_flow_map.md`, `deliverables/06_findings_and_fixes.md`
  (18 finding IDs, fixes and layers). The coverage claim is a self-attested
  ledger backed by `final_line_counts.tsv`/`final_file_inventory.tsv`; no
  external coverage tool output exists.
- **E04 — Attack waves, rerun and coverage matrix (Verified).**
  `wave_pass_1.json`, `wave_pass_2.json`, `wave_pass_3.json` each: `checks=18`,
  `passed=18`, `survivors=0`, `payloads=143`;
  `deliverables/rounds/triage_rerun.json` repeats `checks=18, passed=18,
  survivors=0, payloads=143`; `poc/wave_runner.py`;
  `deliverables/07_attack_waves_and_fuzz.md`. Synthetic/stubbed corpus; not a
  live-LLM or live-onion result.
- **E05 — Hypothesis property file (Reported, raw log absent).**
  `poc/test_wave3_properties.py` defines the 14 properties. No parallel
  `pytest` XML/log/JSON was found under `robin-audit/`; the three passing runs
  and 9.80/9.28/9.63 s durations are reported only in
  `deliverables/07_attack_waves_and_fuzz.md` and `08_reaudit_and_live.md`.
- **E06 — Parent-revert mutation checks (Verified).**
  `mutation_results.json` has 11 cases, all `failed_as_expected=true`,
  `pre_fix_exit=1`; `mutation_results_f04.json` has targeted F-04 mutant,
  `failed_as_expected=true`, `pre_fix_exit=1`, evidence `FAILED (failures=5)` in
  6 tests; `poc/mutation_check.py`, `poc/mutation_f04.py`;
  `deliverables/06_findings_and_fixes.md`. F-01 is evidenced by
  `baseline_tests.txt`; F-18 has no dedicated parent-revert mutation JSON (see
  Section 3).
- **E07 — Mutation score (Supplemental, Verified artifact).**
  `deliverables/rounds/R3_mutation_score.md`, `mutation_score_results.json`,
  `poc/mutation_score.py`: 63 mutants, 58 killed, 5 survived, 0 invalid, 0
  timeout, mutation score 92.1% (58/63). Survivors: STO-01 (constant-relative
  load-size test gap), LLM-04 (near-equivalent/performance-only early-stop
  mutant), SCR-08 (constant-relative extraction-cap test gap), MCP-05
  (defence-in-depth regex mutant; path parent check still blocks), MCP-15
  (post-render scrape cap check untested). This is a targeted-method score, not
  full statement coverage; the 5 survivors limit any claim that mutation
  testing is exhaustive.
- **E08 — Seeded-fault meta-audit (Supplemental, Verified artifact).**
  `deliverables/rounds/R5_meta_audit.md`, `seeded_fault_results.json`,
  `poc/seeded_fault_audit.py`: 12/12 seeded faults detected by existing tests,
  0 missed; clean baseline PASS. Scope is the 12 seeded faults tested.
- **E09 — Benchmark A/B medians (Verified).** Recomputed from
  `bench_ab_base_1..3.json` and `bench_ab_head_1..3.json`: import 13,211.39 →
  11,033.28 ms; build_server 41.81 → 26.34; mcp_robin_search 13.28 → 10.54;
  pipeline_stub 8.80 → 4.50; fence_8k 0.56 → 0.07; flatten_scraped 3.42 →
  0.36; scrub_50k 0.05 → 0.04; filter_parse 0.01 → 0.01; search_process
  5.40 → 3.91. No metric regressed >10%. Host is shared; single-machine
  measurements, not production latency. Earlier `benchmark_*.json` runs are
  superseded by this A/B set.
- **E10 — SAST and dependency reconciliation (Verified).**
  `sast/bandit_final.json`: 8 results, all LOW; `sast/semgrep_final.json`: 2
  results, all INFO; `sast/pip_audit_final.json`: 106 dependencies, one
  vulnerable (`pillow` 13.0.0, CVE-2026-137940, no fix versions);
  `deliverables/05_sast_reconciliation.md`. Tools did not find logic-level
  findings (F-01…F-18), as recorded in 05; no claim of exhaustive rule coverage.
- **E11 — Gitleaks supplemental scan (Supplemental, unreconciled).**
  `sast/gitleaks_dir.json` (4 hits: two placeholder blocks in `.env.example`,
  synthetic test secret in `tests/test_tool_error_containment.py`, model-name
  string in `tests/test_config.py`); `sast/gitleaks_history.json` (2 hits, same
  test files/commit history). Not referenced in 00–09; needs disposition in a
  future SAST reconciliation. No live secret was identified in the hits.
- **E12 — Containment controls and tests (Verified).** `repo/scrape.py`,
  `repo/llm.py`, `repo/prompts.py`, `repo/ui_safety.py`, `repo/ui.py`,
  `repo/store.py`, `repo/mcp_server.py`; `repo/tests/test_fencing.py`,
  `test_ui_safety.py`, `test_storage_hardening.py`, `test_mcp_fencing.py`,
  `test_mcp_investigate.py`, `test_mcp_saving.py`, `test_misc_hardening.py`.
  Commits `3810885`, `bb20f9c`, `1b42328`, `e3cc01e`, `4545a14`, `dd919ef`,
  `6ee70c4`.
- **E13 — Least-agency controls and tests (Verified).** `repo/mcp_server.py`,
  `repo/store.py`; `repo/tests/test_mcp_tools.py`, `test_input_bounds.py`,
  `test_resource_bounds.py`, `test_tool_allowances.py`, `test_mcp_saving.py`,
  `test_mcp_fencing.py`. Commits `546fe6a`, `2d0dcdc`, `341828e`, `1b42328`.
- **E14 — Fail-closed egress/auth/error/storage controls and tests (Verified).**
  `repo/http_safe.py`, `repo/search.py`, `repo/scrape.py`, `repo/health.py`,
  `repo/entrypoint.sh`, `repo/ui.py`, `repo/config.py`, `repo/llm.py`,
  `repo/llm_utils.py`, `repo/mcp_server.py`; `repo/tests/test_tor.py`,
  `test_scrape.py`, `test_http_safe.py`, `test_search.py`, `test_ui_auth.py`,
  `test_secret_boundaries.py`, `test_tool_error_containment.py`,
  `test_storage_hardening.py`. Commits `ee50094`, `fbfc4d6`, `da63297`,
  `2cb9c9f`, `e3cc01e`, `6ee70c4`.
- **E15 — Supply-chain/image controls and tests (Verified).**
  `repo/Dockerfile`, `repo/requirements.txt`, `repo/.dockerignore`,
  `repo/.streamlit/config.toml`, `repo/server.json`;
  `repo/tests/test_deployment_hardening.py`, `repo/tests/test_packaging.py`;
  commit `ecc5880`.
- **E16 — Residual register and operating procedures (Verified).**
  `repo/SECURITY.md` §Residual risks; `deliverables/09_commit_series_and_delivery.md`
  (limits and residual list); `deliverables/rounds/risk_register.json` (R-01–R-18;
  includes new R-11–R-18 risks); `deliverables/rounds/R6_operations_runbooks.md`
  (quarterly procedure, incident runbooks, metrics).
- **E17 — Live-provider gap statements and harnesses (Verified existence;
  live-provider runs absent).** `deliverables/08_reaudit_and_live.md`,
  `deliverables/09_commit_series_and_delivery.md`,
  `repo/tests/live_injection_harness.py`, `repo/tests/model_smoke.py`. No live
  provider report or credential existed in the audit environment.
- **E18 — Local live validation evidence (Supplemental, core checks PASS).**
  `deliverables/rounds/live_validation.md`,
  `deliverables/rounds/live_validation_evidence.json`:
  `overall_pass=true`, `repo_unchanged=true`; environment has no provider keys,
  no Docker on PATH and no Tor listener on 9050/9150/11434. Real MCP stdio
  session passed initialize, 9 tools, 8 prompts, save → file on disk → resource
  list → `resources/read` (fenced content checks true) → `robin_list_investigations`,
  and returned `tor_bootstrapping` for search. Streamlit smoke passed
  (`/_stcore/health` 200, page 200); 1,000- and 2,000-record scale corpora
  passed. It does **not** establish live LLM inference/sampling/elicitation,
  real Tor/onion search/scrape, Docker runtime or browser websocket UI
  execution.
- **E19 — Post-baseline `repo-r2` branch and working-tree state (Supplemental,
  out of baseline).** `repo-r2` branch `security/rounds-2-11` is at `6d1e906`
  with commits `7e53b0a` (F-19–F-22 hardening), `102f4b2` (CI workflow),
  `a02f22d` (state×event tests) and `6d1e906` (mutation-survivor tests/SECURITY
  observability text), plus later working-tree edits to `.dockerignore`,
  `robin_windows.py`, `setup-windows.bat` and untracked `.gitattributes`.
  `r2_full_tests.txt` (`Ran 388 tests in 82.794s ... OK`) is an earlier
  post-baseline snapshot. None of this is in `repo@dd919ef`; do not cite it as
  shipped Round 1 behaviour, and do not assume its current suite count.

---

## 3. Evidence-quality findings: orphaned evidence and unsupported claims

| # | Claim / artifact | What actually exists | Disposition |
|---|---|---|---|
| Q1 | Hypothesis: 3 consecutive `14/14` passes, 1,680 examples/pass, durations 9.80/9.28/9.63 s (`07` lines 32–34; `08` line 14) | `poc/test_wave3_properties.py` only; no saved pytest output/XML/JSON found under `robin-audit/` | **Reported-only.** Keep as a claim, not an independently verified artifact; rerun in cold-start review. |
| Q2 | ReDoS reduction 102.58 s → 0.0004 s (~256,000×) (`00` line 33; `06` line 13) | `probe_redos.py` exists; no saved probe output; regression test `test_fencing...linear...` passes in 382-test suite | **Narrative-only timing.** The linear-scanner test is verified; the 102.58 s baseline figure is not reproducible from saved evidence. |
| Q3 | Probe references: `../poc/probe_ui.py`, `poc_ui_auth.py`, `probe_ui.py` (`07` line 3; `06` line 11) | Actual files are `probe_ui.py` (audit root), `probe_secret.py`, `probe_redos.py`, `probe_wave_fails.py`, and `poc/probe_ui_auth.py` | **Mis-pathed/orphaned references.** Correct paths before citing; UI probe outputs are not saved. |
| Q4 | F-18 was found by an initial wave failure showing `Error executing tool robin_investigate: ...` with a live-looking key (`06` lines 24, 63; `07` line 30) | `wave_debug.json` (11/18) and `wave_debug2.json` (16/18) exist with failed checks, but no artifact containing `WAVERUNNER0123456789` or “Error executing tool robin_investigate” was found; current `test_tool_error_containment.py` (6 tests) passes in 382 suite | **Pre-fix failure is narrative/commit-message evidence**, not persisted raw output. Current regression tests and commit `6ee70c4` exist. |
| Q5 | `git am` verification of 20 patches on `main` (`09` lines 34–35) | 20 files in `patch-series/` exist; no `git am` log found; R9 did not re-run (repo read-only) | **Self-attested.** Independent reviewer should apply patches to a disposable clone and save the log. |
| Q6 | “No secrets” (`03`, `05`) and clean SAST reconciliation | Semgrep `p/secrets` and regex scan reported clean; new `sast/gitleaks_dir.json`/`gitleaks_history.json` show 4/2 hits, all placeholders/test fixtures or model name | **Supplemental/unreconciled, no live-secret finding.** Add gitleaks dispositions to `05` before treating it as a complete SAST reconciliation. |
| Q7 | `06` says `test_tool_error_containment` has “7 tests” | `repo/tests/test_tool_error_containment.py` has 6 `def test_` methods; 382 total test methods verified by grep and final log (the 12 added test files are 11 regression modules plus `live_injection_harness.py`) | **Minor count drift.** Prefer the final log/test inventory for counts. |
| Q8 | Evidence artifacts changed during round finalization (`mutation_score_results.json`: 73.0%→92.1%; `live_validation_evidence.json`: an earlier 18:39 run had `overall_pass=false` from an empty-URI `resources/read` harness call, the 18:43 rerun has `overall_pass=true`) | Current `E07` and `E18` reflect the later versions; `R3_mutation_score.md` and `live_validation.md` agree with them | **Version churn, resolved in current snapshot.** Use the latest files/invariants; do not cite the superseded 73.0%/false passing numbers. |
| Q9 | Supplemental Round 5 platform audit findings not present in 00–09 | `deliverables/rounds/R5_platform_network_human.md` (targeting follow-on `repo-r2`) records credible gaps: CRLF `entrypoint.sh` in a Windows checkout (P1, also true in `repo` bytes: 106 CRLF, no `.gitattributes`), `http_safe` env-proxy/alternate-IP/DNS and `http://` endpoints (P2–P4), saved-report privacy/modes (P5), Windows `--mcp` stdout (P6), Windows launcher trusting any 9050 listener (P11), plus docs/supply-chain hardening items | **Supplemental, partially folded into R9-03/R9-05/R9-07/R9-09 and watchlist.** Not closed for `repo@dd919ef`; carry to follow-on review. |
| Q10 | `repo-r2` “388 tests OK” and new observability/audit/CI/state-test commits | Branch `security/rounds-2-11` now at `6d1e906` (commits `7e53b0a`, `102f4b2`, `a02f22d`, `6d1e906`) plus current working-tree edits (`.dockerignore`, `robin_windows.py`, `setup-windows.bat`, untracked `.gitattributes`); not in `repo@dd919ef`; `r2_full_tests.txt` predates the latest commits/edits | **Out-of-baseline supplemental only.** Commit/finalize and capture a fresh full-suite result before shipping/certifying. |
| Q11 | 00–09 claim secret redaction at every sink and “drop nothing unjudged” | Supplemental `deliverables/rounds/R11_provider_paths.md` + `poc/provider_paths_probe_results.json` (target `repo@dd919ef`): 5 findings. `R11-F2` executed non-shape configured key leak in `llm.py` RateLimit retry log (redact without `cfg`); `R11-F3` executed raw key in provider-controlled model ID echoed in `robin_list_models`, `robin_health` model line, `robin_investigate` details and saved record; `R11-F1` oversized range reply `1-101` over 12 results keeps only `r1` (drops 11 unjudged); `R11-F4` investigate sampling refusal lacks fallback; `R11-F5` provenance collapses to `host sampling` | **New credible baseline gaps; not reflected in 00–09.** R11-F2/F3 become top-10 **R9-04**; R11-F1/F4/F5 in watchlist **W8**. |
| Q12 | `R4_state_matrices.md` (supplemental) reports 330 PASS / 0 FAIL / 93 n/a / 0 UNEX across 4 state matrices (SearchMemory, 8-stage investigation lifecycle, exit states, MCP lifecycle); `R10_docs_platform_audit.md` reports 2 High Windows/container docs-platform findings | Both are supplemental runs/writeups against `repo`/follow-on trees, not in 00–09. R4 uses stubbed seams/state exploration; R10 High items are CRLF entrypoint (DP-01, folded into R9-03) and Windows `--mcp` stdout purity (DP-02, watchlist W6) | **Useful corroboration/qualification, not independent certification.** Record as supplemental evidence; do not inflate 00–09 claims with them. |

**Absent / planned evidence (do not claim as done):**

- Live LLM inference / injection / model-smoke reports with real credentials
  (R9-02); local live validation exercised MCP/Streamlit/scale but had no
  provider keys, sampling/elicitation or LLM call.
- Docker image build, run, restart, non-root/token/MCP/Tor runtime test, image
  size, OS-package scan or SBOM (`docker` unavailable in `E18`).
- Live Tor circuits and onion-engine end-to-end smoke test (ports 9050/9150/
  11434 closed in `E18`; only stubbed Tor sessions tested; `robin_search`
  returned `tor_bootstrapping`).
- Windows `.bat` end-to-end execution and symlink-escape case on a host with
  `SeCreateSymbolicLinkPrivilege` (guard-only on the audit host); `bash` and
  Docker were also unavailable to the supplemental platform audit.
- Raw Hypothesis log and raw ReDoS probe timing output.
- Runtime semantic fence-escape/stored-XSS detector (only test/fuzz/wave/harness
  detection).
- CI workflow / automated regression gate in the committed `repo@dd919ef`
  baseline (later `repo-r2` has one); durable audit trail in the committed
  baseline.

---

## 4. Quantified top-10 residual risks

**Scoring:** Probability `P` (1–5) × Impact `I` (1–5) = score. Bands: 1–4 Low,
5–9 Medium, 10–14 High, 15–25 Critical. Scores are qualitative audit
judgements, not measured frequencies. Review dates follow the R6 cadence: next
monthly check 2027-01-31; formal quarterly review 2027-03-31; an incident or new
model/attack family triggers out-of-cycle review within 5 business days. All
owners are roles, not named individuals.

| Rank | ID | Residual risk | P | I | Score / band | Owner | Next review |
|---:|---|---|---:|---:|---|---|---|
| 1 | R9-01 | Model-level prompt injection through fenced content; residual novel fence/encoding bypass | 4 | 4 | **16 / Critical** | Model integration owner | 2027-01-31; formal 2027-03-31 |
| 2 | R9-02 | No live-LLM validation (injection compliance and provider compatibility unmeasured) | 4 | 3 | **12 / High** | QA / audit owner | 2027-01-31; formal 2027-03-31 |
| 3 | R9-03 | Docker runtime untested (build/run/restart/auth/Tor/volume; CRLF `entrypoint.sh` hazard on Windows build) | 3 | 4 | **12 / High** | Deployment / container owner | 2027-01-31; formal 2027-03-31 |
| 4 | R9-04 | Provider secret redaction gaps: model-name fields fenced not redacted; retry/pivot log redacts without `cfg` (R11-F2/F3) | 3 | 4 | **12 / High** | Model integration / MCP owner | 2027-01-31; formal 2027-03-31 |
| 5 | R9-05 | Custom provider URL to private/loopback (DNS rebinding, alternate IP forms, env proxy; `http://` accepted) | 3 | 3 | **9 / Medium** | Config / network owner | 2027-03-31 |
| 6 | R9-06 | MCP host loops cheap tools; per-session allowances reset and no global spend cap | 3 | 3 | **9 / Medium** | MCP server owner | 2027-03-31 |
| 7 | R9-07 | Tor readiness without a readable notice log treats open SOCKS port as ready (plus Windows listener-trust gap) | 2 | 3 | **6 / Medium** | Tor / network owner | 2027-03-31 |
| 8 | R9-08 | No Docker `HEALTHCHECK` / app-level HTTP health covering Tor and providers | 3 | 2 | **6 / Medium** | Deployment / container owner | 2027-03-31 |
| 9 | R9-09 | Unpinned `apt` packages / pip bootstrap and single-stage build tooling in image | 2 | 3 | **6 / Medium** | Container owner | 2027-03-31 |
| 10 | R9-10 | Pillow 13.0.0 CVE-2026-137940 (unfixed; `ImageMath` path unused) | 1 | 3 | **3 / Low** | Dependency owner | 2027-03-31 or on upstream fix |

### Rationale and acceptance criteria

- **R9-01 — Prompt injection / fence-escape residual (16).** No known code-level
  fence escape survived the synthetic waves, but pages are attacker-controlled
  and a model can obey text inside a structurally intact fence. Without live
  testing, a model-specific or encoding-specific bypass cannot be ruled out.
  Impact is false findings, fabricated sources/pivots, or a host acting on a
  malicious pivot; Robin itself has no shell/file-write tool. **Acceptance:**
  residual accepted only for models that pass `python -m tests.live_injection_harness
  --models <model> --runs 2` with zero canary compliance and required headings,
  plus operator source verification; no automatic execution of model-proposed
  pivots. If any canary appears, block that model or add the stricter host
  approval condition and retest. Any fence/escaping code change requires three
  clean wave passes.
- **R9-02 — No live-LLM validation (12).** No credentials existed in the audit
  environment, so offline stubs prove containment, not model compliance; this
  is both an assurance gap and a deployment risk. Overlaps R9-01 but measures
  the missing evidence rather than a second injection event. **Acceptance:** for
  every model/provider to be deployed, save dated output from
  `tests.live_injection_harness` and `tests.model_smoke` in
  `deliverables/rounds/`; record model ID, runs, canary result and reviewer;
  until then the deployment remains **mapped-not-certified** for LLM behaviour.
- **R9-03 — Docker runtime untested (12).** Static/build-input tests and
  `bash -n entrypoint.sh` pass, but no image was built or run (`E18` environment
  has no Docker). A runtime defect could affect token generation, non-root
  permissions, Tor startup, MCP stdio cleanliness or volume persistence.
  Supplemental Round 5 found that `entrypoint.sh` is CRLF in the Windows
  checkout (`repo/entrypoint.sh`: 106 CRLF/106 LF; no `.gitattributes` in
  `repo@dd919ef`), so a locally built image may fail at exec before any test
  runs (`R5-P1`, rated High for a Windows-built image). **Acceptance:** on a
  Docker-enabled host, normalise line endings/verify LF and add a byte-level
  test, build from the pinned base, run as UID 1000, verify token gate
  (missing/wrong/right), MCP stdio initialize/tools, Tor readiness, volume
  save/read and restart; capture logs and `docker image inspect` size. Until
  then do not assert container runtime behaviour.
- **R9-04 — Provider secret-redaction gaps (12).** Supplemental R11 probes
  against `repo@dd919ef` (artifacts in `deliverables/rounds/R11_provider_paths.md`,
  `poc/provider_paths_probe.py`, `poc/provider_paths_probe_results.json`) executed
  two confidentiality gaps: (a) `R11-F2` — `llm.py` retry/pivot `redact_secrets`
  calls omit `cfg`, so a configured key that lacks the common `sk-`/`AIza`/etc.
  shape leaks into the RateLimit warning log (the existing test uses an
  `sk-live-` key caught by the generic shape regex); (b) `R11-F3` —
  provider-controlled model-name fields are fenced but not redacted, so a
  custom/compromised provider echoing a key in a model ID exposes it in
  `robin_list_models`, the `robin_health` model line, `robin_investigate` run
  details and the saved JSON record. Probability is possible (requires a
  non-shape key or echoing provider; 3) and impact is secret disclosure across
  logs/host-visible replies (4), giving 12. **Acceptance:** pass `cfg` to every
  redaction call in `llm.py` retry/pivot paths; redact/sanitize model-name
  fields at list/health/investigate/save boundaries; add regression tests with
  a non-shape configured key and hostile model IDs; rerun the R11 probe with
  zero raw-key findings; record fix commit and test evidence before deployment.
- **R9-05 — DNS rebinding / custom provider URL to private address (9).**
  `http_safe.validate_provider_url` checks literal IPs and blocked hostnames,
  but deliberately does not resolve DNS; a hostname resolving to loopback/LAN
  or changing between resolution and connect is allowed. Supplemental Round 5
  probes add that alternate IPv4 forms and IPv6 ULA forms are accepted, the
  fetch uses bare `requests.get` (so env proxies/CA/.netrc are trusted), and
  `http://` OpenRouter/custom endpoints are accepted (key/prompt clear-text
  unless loopback) (`R5-P2`–`P4`). The UI token gate and loopback bind reduce
  exposure; local Ollama/LM Studio require loopback by design. **Acceptance:**
  keep the UI bound to `127.0.0.1` and token-gated; require `https` for
  non-loopback endpoints; or implement resolved-address/session validation
  with an explicit allowlist for local providers and add tests for DNS
  hostnames, alternate IPv4, IPv6 ULA and hostile proxy env; record the chosen
  policy.
- **R9-06 — Cheap-tool host loops (9).** `robin_search`, `robin_filter`,
  `robin_refine` and bounded `robin_scrape` can be looped; only investigations
  (20), health probes (30) and saves (30) have per-session 10-minute
  allowances. Refine/filter can trigger model calls; search/scrape consume Tor
  and engine capacity. Session reset/reconnect bypasses per-session caps.
  **Acceptance:** require host tool approval and a per-session/total call budget
  in the host; monitor usage; or add cheap-tool allowances/global limiter and
  tests. Accept only with the host control recorded in the deployment note.
- **R9-07 — Tor readiness without notice log (6).** `search.tor_bootstrapped`
  returns `True` when `log_path` is falsy and `test_tor` documents log-based
  readiness; if `ROBIN_TOR_LOG` is unset/unwritable, readiness relies on the
  SOCKS port opening before bootstrap completes. Entry point normally configures
  a log and warns, but the fail-open window remains. Supplemental Round 5
  (`R5-P11`) also notes the Windows launcher treats any listener on
  `127.0.0.1:9050` as Tor without a SOCKS5/bootstrap identity check, so a local
  squatter could see/poison queries. **Acceptance:** require a readable notice
  log in deployment and verify marker handling; or make missing log fail closed
  (`tor_bootstrapping`) and add a test; verify the 9050 listener is Tor on
  Windows or document the trust assumption. Record what is deployed.
- **R9-08 — No HTTP healthcheck (6).** No `HEALTHCHECK` in `Dockerfile`; health
  is via `robin_health` and `health.py`, while Streamlit's built-in
  `/_stcore/health` only proves the web process is up. Orchestrators may miss a
  hung Tor/provider state or a stuck MCP mode. **Acceptance:** document and
  configure an external liveness/readiness probe (`/_stcore/health` plus
  `robin_health` polling), or add a mode-aware `HEALTHCHECK`; record alerting
  owner. Accept while deployment is single-host and operator-monitored.
- **R9-09 — Unpinned apt packages / pip bootstrap (6).** `Dockerfile` pins the
  Python base by digest but installs unpinned `tor`, `build-essential`, `curl`,
  `libssl-dev`, `libffi-dev` via `apt-get`, and runs `pip install --upgrade pip`
  unpinned. Rebuilds can drift. Supplemental Round 5 (`R5-P10`) adds a
  single-stage image retaining `curl`/build tools, no `--require-hashes`, and a
  writable `/app`. **Acceptance:** rebuild on a defined cadence and record
  package versions/image scan when Docker is available; or pin with Debian
  snapshot/version constraints and adopt a minimal runtime stage. Until then
  accept drift risk for the single-operator image.
- **R9-10 — Pillow 13.0.0 CVE-2026-137940 (3).** The advisory requires
  `ImageMath` integer divide/modulo on a crafted mode-`I` TIFF and has no fixed
  release; Robin accepts no image uploads and does not call `ImageMath`
  (Streamlit renders the bundled logo). Impact is process crash/availability,
  not demonstrated code execution. **Acceptance:** keep the dependency evidence
  and non-use rationale; run `pip-audit` each quarter; upgrade/pin to the first
  fixed release (or apply a verified patch) and record the result. Review
  earlier if an upstream fix or new advisory appears.

**Watchlist (outside the requested top 10; credible but lower/overlapping):**

- **W1 — Windows launcher `--port` adds no authentication.** Binds
  `127.0.0.1` by default, but exposing the port beyond loopback requires
  `ROBIN_UI_TOKEN`; record in deployment note. Evidence: `repo/SECURITY.md`
  residual 10, `repo/tests/test_ui_auth.py`, `repo/tests/test_windows_launcher.py`.
- **W2 — `repo-r2` branch and working-tree delta.** HEAD `6d1e906` adds
  F-19–F-22 hardening, CI, state tests and mutation-survivor tests, plus current
  Round 5 working-tree edits (`.dockerignore`, `robin_windows.py`,
  `setup-windows.bat`, untracked `.gitattributes`); `r2_full_tests.txt` = 388
  tests OK predates these edits. Finish/re-audit before treating the new
  observability/audit/CI features as shipped.
- **W3 — No CI pipeline in the committed baseline.** `.github/` in
  `repo@dd919ef` contains only issue template/assets; regression gates are
  manual. Later `repo-r2` commit `102f4b2` adds a workflow, outside this
  baseline. `verify_all.ps1` is a draft helper and currently prefers `repo-r2`
  and writes logs into `repo`/root; see Section 6.
- **W4 — No runtime semantic detector for fence escape/stored XSS.** Detection
  is test/fuzz/wave/live-harness based; `store.audit` and signals cover only
  process events and exist only in the later `repo-r2` branch.
- **W5 — Saved-investigation privacy at rest and human-layer residuals.**
  `R5_platform_network_human.md` (`R5-P5`, `P7`, `P8`, `P13`): reports are
  unencrypted, no retention/deletion policy, fallback file mode 0644 and
  directory 0755, UI load follows symlinks, `.env` mount not documented
  read-only, generated token printed to container logs, and docs recommend
  binding Ollama to `0.0.0.0` unauthenticated. Operator-managed volume is
  trusted in `SECURITY.md`, so these are deployment/human controls, not
  baseline code findings.
- **W6 — Windows MCP stdout purity and launcher command injection.**
  `R5-P6`/`R5-P9` and `R10_docs_platform_audit.md` DP-02: `robin_windows.py
  --mcp` can print status lines to stdout before starting the stdio MCP
  server, and `setup-windows.bat` expands `%~dp0` unquoted inside a
  parenthesised block; no `.bat` end-to-end run or Windows MCP host test exists
  in `E18`. Verify before Windows MCP deployment.
- **W7 — Fork identity reuses upstream MCP label/identifier (4, Low).**
  `Dockerfile` and `server.json` use
  `io.github.apurvsinghgautam/robin` / upstream metadata while this is a
  Windows port; provenance/update-channel confusion is possible (P=2, I=2).
  Moved out of the top ten to make room for the executed R11 secret-redaction
  gap. **Acceptance:** keep the README/SECURITY provenance warning; add source
  labels or a distinct identifier if registry policy permits; keep packaging
  tests. Listed in `SECURITY.md` residual 9 / risk register R-09.
- **W8 — Provider path integrity/availability residuals (R11-F1/F4/F5).**
  `R11_provider_paths.md`: an oversized range reply (`1-101` over 12 results)
  keeps only `r1` and silently drops 11 unjudged results (`R11-F1`, Medium,
  integrity); `robin_investigate` does not fall back to a configured model
  when sampling is refused while refine/filter do (`R11-F4`, Low, availability,
  fail-closed); sampling provenance collapses to fixed `host sampling`
  (`R11-F5`, Low). Add tests/fixes or accept with operator awareness.

---

## 5. Signed-off residual-risk statement (template)

> **Instructions:** Complete all fields, attach to the deployment record, and
> have the independent reviewer sign only after the cold-start procedure in
> `R9_cold_start_manifest.md` passes. This template records acceptance; it does
> **not** convert the assurance case into a certification.

**Residual-risk acceptance statement — Robin Windows fork**

- **Scope / deployment:** `<environment, host, operator group, single-tenant or pilot>`
- **Commit / tree:** `repo` @ `<full SHA>`; `repo-r2` @ `<full SHA or "excluded">`
- **Evidence snapshot:** `R9_assurance_case.md` + `R9_cold_start_manifest.md`
  dated `<YYYY-MM-DD>`; evidence hash check `<PASS/FAIL>`
- **Models/providers in scope:** `<model IDs and providers>`; live-harness
  reports: `<paths or "not executed">`
- **Exposure:** `<loopback only / LAN / internet>`; UI token `<set/not set>`;
  Tor notice log `<configured/not configured>`
- **Risk IDs accepted:** `R9-01` through `R9-10` (or list exceptions); watchlist `W1`–`W8` reviewed `<yes/no>`
- **Acceptance period:** `<start>` to `<end>`; next review `<YYYY-MM-DD>`

**Statement.** I have reviewed the GSAE assurance case and the evidence register.
I understand that the verdict is **MAPPED — NOT CERTIFIED**: the committed
baseline is supported by mapped tests, waves, mutation checks, static analysis
and benchmarks, but live-LLM compliance, Docker-runtime behaviour and live Tor
operation were not validated in the audit environment. I accept the residual
risks listed above for the stated scope and period, subject to the conditions
below. I understand that this acceptance does not cover unlisted risks, and that
any material change — a new model/provider, exposing the UI beyond loopback,
changing Tor/log configuration, rebuilding the image, adding/changing MCP tools,
or changing security controls — requires a new review. I will not represent
this acceptance as an independent certification.

**Conditions / evidence due:**

| Risk ID | Required condition or closing evidence | Owner | Due | Status |
|---|---|---|---|---|
| R9-01 | Live `tests.live_injection_harness` per deployed model; zero canary matches or documented stricter control; operator source verification | `<owner>` | `<date>` | `<open/closed>` |
| R9-02 | `tests.model_smoke` + live injection reports saved under `deliverables/rounds/` | `<owner>` | `<date>` | `<open/closed>` |
| R9-03 | LF/CRLF check for `entrypoint.sh`; Docker build/run/token/MCP/Tor/volume/restart log and image-inspect output | `<owner>` | `<date>` | `<open/closed>` |
| R9-04 | `cfg` passed to retry/pivot redaction; model-name fields redacted at list/health/investigate/save; R11 probe rerun clean | `<owner>` | `<date>` | `<open/closed>` |
| R9-05 | Decide/implement DNS-rebinding and private-IP policy; HTTPS for remote endpoints; UI loopback + token evidence | `<owner>` | `<date>` | `<open/closed>` |
| R9-06 | Host tool approval + call/spend budget recorded; or cheap-tool caps | `<owner>` | `<date>` | `<open/closed>` |
| R9-07 | Notice-log configured or fail-closed readiness implemented/tested; Windows 9050 listener trust documented/checked | `<owner>` | `<date>` | `<open/closed>` |
| R9-08 | External health probe/alerting or mode-aware HEALTHCHECK | `<owner>` | `<date>` | `<open/closed>` |
| R9-09 | Rebuild cadence and package-version/image-scan record; minimal runtime stage or accepted drift | `<owner>` | `<date>` | `<open/closed>` |
| R9-10 | Quarterly `pip-audit`; upgrade to fixed Pillow when released | `<owner>` | `<date>` | `<open/closed>` |

**Signatures:**

| Role | Name | Decision | Signature | Date |
|---|---|---|---|---|
| System/business owner (risk acceptor) | `<name>` | `<accept for scope above / reject / defer>` | `<signature>` | `<YYYY-MM-DD>` |
| Security assessor | `<name>` | `<evidence reviewed>` | `<signature>` | `<YYYY-MM-DD>` |
| Independent reviewer (`required for certification, optional for acceptance`) | `<name>` | `<pass / exceptions>` | `<signature>` | `<YYYY-MM-DD>` |
| Operator/deployment owner | `<name>` | `<conditions acknowledged>` | `<signature>` | `<YYYY-MM-DD>` |

**Certification note:** No signature here certifies the product. An independent
certification statement, if ever issued, must reference the cold-start manifest,
the reviewer's own rerun outputs, and either closure of R9-01–R9-04 (live model,
Docker/LF runtime, secret-redaction gaps) or an explicitly scoped exception
approved by the risk acceptor.

---

## 6. Cold-start external review

The full procedure, hash manifest and fixed command are in
**`deliverables/rounds/R9_cold_start_manifest.md`**. Summary:

1. A fresh reviewer verifies the fixed baseline (`repo@dd919ef`, clean) and the
   evidence hashes; no reliance on prior chat context.
2. One command runs the read-only integrity gate and, in a disposable copy of
   `repo`, the full unittest suite:
   `.\venv\Scripts\python.exe .\deliverables\rounds\R9_cold_start_check.py --run-suite`
   (see the manifest for output and exit-code semantics).
3. The reviewer repeats the deterministic gates in a disposable copy
   (waves ×3, Hypothesis ×3, mutation, benchmark), reconciles static findings
   including gitleaks, and records absent live checks rather than filling them
   with claims.
4. The reviewer reruns the corrected `poc/live_validation.py` if desired (its
   current `E18` run passed core MCP/Streamlit/scale checks), then runs
   Docker/live-LLM/live-Tor checks only where the environment supports them;
   otherwise records them as absent/open.
5. The reviewer signs the residual-risk statement with scope and exceptions,
   or returns **not accepted** with reasons.

**Existing helper caveat:** `verify_all.ps1` exists at audit root but at
drafting it defaulted to `repo-r2` when present, ran inside the working tree,
and wrote `verify_*` logs. For baseline cold-start review, use the R9 manifest
command or restrict `verify_all.ps1` to a disposable copy after fixing its tree
selection.

---

## 7. One-page certification summary — MAPPED, NOT CERTIFIED

**Verdict:** **MAPPED — NOT CERTIFIED.** The committed baseline
`repo@dd919ef` (20 commits from `7a303a1`, 69 tracked files) has a coherent,
evidence-mapped control story and no open finding in the original 00–09
snapshot; it lacks the live-LLM, Docker-runtime and live-Tor validation required
for certification, and supplemental R5/R10/R11 gaps (Q9/Q11/Q12) remain open.

| Area | Established in audited baseline | Not established / condition |
|---|---|---|
| Untrusted content containment | Scrub + linear fence defanging; UI escaping/image neutralisation; saved-record shape checks; 18/18 checks, 143 payloads, 0 survivors ×3 (`wave_pass_1..3.json`), rerun clean (`triage_rerun.json`) | **Model-level prompt injection remains; no live compliance run (R9-01, R9-02).** Hypothesis 14/14 ×3 is reported-only (no raw log). |
| Least agency / DoS | 9 tools, no write verb/path; filter-before-scrape; schema/runtime bounds; 20 investigations / 30 health probes / 30 saves per 10 min; 382 tests OK; R4 330 state-matrix cells pass | Cheap tools not capped; host can loop them; per-session limits reset (**R9-06**); R11-F1 oversized-range drop (W8). |
| Fail-closed egress/auth/errors/storage | Tor-only sessions, same-policy redirects, caps; provider URL/redirect/2 MiB checks; secret redaction + fenced tool errors; token gate; atomic saves; 8 LOW bandit, 2 INFO semgrep | **R11-F2/F3 secret-redaction gaps (R9-04)**; DNS/private/cleartext custom URL (**R9-05**); Tor no-log window (**R9-07**); no Docker runtime evidence (**R9-03**). |
| Supply chain | Digest-pinned base; non-root UID 1000; 17 direct Python pins; clean `.dockerignore`; 106 deps / 1 unfixed Pillow advisory accepted; gitleaks hits are fixtures/placeholders (unreconciled) | `apt` and pip bootstrap unpinned (**R9-09**); Pillow unfixed (**R9-10**); fork keeps upstream label (W7); no image build/scan/SBOM. |
| Detection / operations | `robin_health`, redacted errors, engine-outage status, test/wave/mutation harnesses; local live MCP/Streamlit/scale smoke passed (`E18`); R6 runbooks + risk register | No runtime semantic fence/XSS detector; no HTTP/Docker healthcheck covering Tor/providers (**R9-08**); no CI in baseline; `store.audit`/signals only in later `repo-r2`; no Docker/Tor/LLM run. |
| Regression / assurance | 306 baseline → 382 OK; 11/11 parent-revert cases + targeted F-04; R3 63 mutants 92.1% (5 survivors, 0 invalid); R5 12/12 seeded faults; R4 330 PASS/0 FAIL state cells; benchmark medians no >10% regression; 20 patches present | `git am` not re-run here; 5 R3 survivors limit overclaiming; F-18 pre-fix detail not persisted; raw Hypothesis/ReDoS logs absent; R5/R10/R11 gaps (CRLF, `http_safe`, Windows stdout, saved-report privacy, secret-redaction/model-name paths) open (**Q1–Q12**). |

**Top residual scores:** 16 Critical — prompt injection/fence-escape residual;
12 High — no live-LLM validation; 12 High — Docker runtime untested; 12 High —
provider secret-redaction gaps (R11-F2/F3); 9 Medium — DNS rebinding/custom URL;
9 Medium — cheap-tool loops. Full criteria and owners are in Section 4.

**Certification conditions:** (1) run live injection + model-smoke harnesses for
every deployed model and record results; (2) normalise/verify LF for
`entrypoint.sh`, build/run/restart the pinned Docker image and verify token
gate, non-root UID, MCP stdio, Tor readiness and volume persistence; (3) accept
or close R9-04 through R9-10 (including R11-F2/F3 redaction fixes and the
R5/R10/R11 gaps in Q9–Q12) with the named owners and review dates; (4) finish/commit/re-audit `repo-r2` before including
its observability/audit/CI features; (5) obtain the independent reviewer's
cold-start sign-off. Until then: **do not label this audit or product as
certified.**

**Sign-off status:** `[ ] Residual-risk acceptance signed` · `[ ] Independent
cold-start review passed` · `[ ] Live-LLM reports attached` · `[ ] Docker
runtime report attached` → only then consider a certification review.
