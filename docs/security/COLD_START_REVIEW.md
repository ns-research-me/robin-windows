# R9 Cold-Start Manifest — Independent External Review

**Purpose:** let a fresh reviewer verify the R9 assurance case without relying on
any prior chat context. This manifest fixes the snapshot, the hashes, the exact
entry command, the acceptance gates and the sign-off procedure.

**Snapshot under review:** `robin-audit/repo/` at branch
`security/fortress-hardening`, HEAD
`dd919ef026b7a57c8e18170280678eff82da7277` (clean), 20 commits on
`main` `7a303a13d37d8400ea98de640b3c4449cb6c2b22`.

**Out of snapshot:** `repo-r2/` (branch `security/rounds-2-11` at `6d1e906`
plus working-tree edits, and its Round 2+ evidence) and every draft/supplemental
artifact not listed in the pinned table below. Do not mix them into a verdict on
`repo@dd919ef`; review them separately.

**Review verdict format:** `MAPPED` (evidence holds; open risks accepted) or
`NOT ACCEPTED` (a gate failed or an unsupported claim remains). Do not issue
`CERTIFIED` from this manifest alone.

---

## 1. One command

Run from `robin-audit/` in PowerShell:

```powershell
.\venv\Scripts\python.exe .\deliverables\rounds\R9_cold_start_check.py --run-suite
```

What it does:

1. **Read-only identity gate:** checks `repo` HEAD, `main`, clean working tree,
   tracked-file count and SHA-256 of the pinned Round 1 evidence files.
2. **Evidence-invariant gate:** checks the final/baseline test signatures, all
   three wave JSON files, `triage_rerun.json`, parent-revert mutation results,
   benchmark medians (no metric > +10%), bandit/semgrep/pip-audit counts,
   R3 mutation score, R5 seeded-fault result and local live-validation result.
3. **Disposable suite:** copies `repo/` to a temporary directory (ignoring
   `.git`, caches and `.env`), runs
   `python -m unittest discover -s tests -t .` there and checks
   `Ran 382 tests ... OK`. It never writes into `repo/`.

**Observed result on the pinned snapshot:** `41 PASS, 2 WARN, 0 FAIL` (the two
WARNs are the unreconciled gitleaks report and the excluded post-baseline
`repo-r2` branch). Exit code `0` means no integrity FAIL; WARN items are open
assurance gaps listed in R9, not certification.

Use `--help` for options; omit `--run-suite` for the sub-second static gate.
The script itself is `deliverables/rounds/R9_cold_start_check.py`; its expected
hash table mirrors Section 2. If the script reports a FAIL, stop and record it
before doing any deeper review.

---

## 2. Pinned evidence hashes (SHA-256, Round 1 snapshot)

These hashes anchor the core evidence used in R9. Lowercase hex; the script
compares them. Supplemental R3/R5/live/R6/R10/R11 artifacts were finalized by
parallel work during 2026-12-27 and are checked by value/status in the script
and Section 4, not by these fixed hashes.

| SHA-256 | Path (relative to `robin-audit/`) |
|---|---|
| `72c2e933926c680a6a57e85117687046626790df4a599d2aad1378f4efa1fb8f` | `repo/SECURITY.md` |
| `92aa4747b5f07c16e61f819dab2daa50a19c8aa850772421ebf0d4a8aecc4869` | `deliverables/00_INDEX_AND_SCORECARD.md` |
| `7580387d38e6c610c3126b28d47dd4237ad6a9965e7484ccc550d978aa85daf2` | `deliverables/06_findings_and_fixes.md` |
| `501fa23d035b45c3dd96bda5666fea620a16a8540af762563cee049024405d21` | `deliverables/07_attack_waves_and_fuzz.md` |
| `90b12211cabec88576425bd9738da93388ec8c2e36f5c4c40e3007c685739cc2` | `deliverables/08_reaudit_and_live.md` |
| `926d1ed39e0e7dca19e1b2b0d14f1a7d920e73ec6a905cd3a9a6f364ffe14bf3` | `deliverables/09_commit_series_and_delivery.md` |
| `aeedc86dc9ee9ca6320f5d412abefa5eb9c8f72aa25c008c779084f1f0de8940` | `final_full_tests.txt` |
| `a4ec4bd54b28ac12977f0a0159c9497537227999ae8475be07d808fd239cbb7c` | `wave_pass_1.json` |
| `cfe917e231475f3e8d3dd0f1dcedb5df858bf438b00ffdde3aeeb80d86d559dc` | `wave_pass_2.json` |
| `2d241747055e20e2fac381c589c3423bb29c1e964b06a99dec10a9436a12a935` | `wave_pass_3.json` |
| `8cec5e405998d7eccf5ecb6bacd771df8e812827347adfe2e68b65494880ae7a` | `mutation_results.json` |
| `6aaa4d2198918880cffe5224b7d180d50d1b47ac3bb2d96bd6c69920f59d5784` | `mutation_results_f04.json` |
| `c2ab60540374ab10f31dd4a96e36f85564192ebab901d34670937a54bb631130` | `bench_ab_base_1.json` |
| `b755eb41980eb4d8b316a6b451eef239518247cf334f6e53a88e1b9f05ab335f` | `bench_ab_base_2.json` |
| `71f3aaca195fdad70f880c899dfd7a921357fc74163820eb06b1629a9af04cbe` | `bench_ab_base_3.json` |
| `e5c730b23c7c278139077f76464c2873c842ba5e5d018e75195328248c4d1ace` | `bench_ab_head_1.json` |
| `8090b3f612d6f1b3d42001fb0fc484ca750b9da1d98cef2c502a342ef3bcc69b` | `bench_ab_head_2.json` |
| `b486cb28207d019c067b19830372c3e00184c7adece481ca6715a1241a82b339` | `bench_ab_head_3.json` |
| `2c6184e6c516fea19c1304e8f24c5c51d4b86986b2d4169d035ee31e9d0ac9b4` | `sast/bandit_final.json` |
| `3c4319a61bde6623ffb7d1c05b1c0f49e47fde4450e8ca5e04fda0eab29ab3fd` | `sast/semgrep_final.json` |
| `ce84db27617556d1c7e19802b44f335aa78c4eee32de5655e4f1242945536a02` | `sast/pip_audit_final.json` |
| `f84f597c049f26844edcb472aca4d277163d75e4b1812c3fc64f372385c4340f` | `deliverables/rounds/triage_rerun.json` |

---

## 3. Manual cold-start checklist

Record every command, exit code, artifact path and timestamp in the review
record (Section 6). Do not edit `repo/`; use disposable copies for reruns.

1. **Identity / scope.** Confirm the one-command hash gate passes; read
   `deliverables/rounds/R9_assurance_case.md` Sections 1–4. Note that
   `repo-r2` is excluded. **Gate:** HEAD `dd919ef...`; `git status --porcelain`
   empty; 69 tracked files; all pinned hashes match.
2. **Unit suite.** Covered by `--run-suite`; alternatively copy `repo` to a temp
   dir and run `python -m unittest discover -s tests -t .` there. **Gate:**
   exit 0, `Ran 382 tests`, `OK`. Do not accept a count without the summary line.
3. **Attack waves (exhaustion rule).** From a disposable copy of `repo`, run the
   audit wave runner with the audit venv three consecutive times:
   `& "<audit-root>\venv\Scripts\python.exe" "<audit-root>\poc\wave_runner.py" --out "<temp>\wave_<n>.json"`
   (cwd = disposable repo copy). **Gate:** each pass `checks=18`, `passed=18`,
   `survivors=0`, `payloads=143`, exit 0. Compare the current evidence
   `wave_pass_1..3.json`; also note `triage_rerun.json`.
4. **Hypothesis invariants.** From the same disposable copy, run:
   `& "<audit-root>\venv\Scripts\python.exe" -m pytest "<audit-root>\poc\test_wave3_properties.py" -q -p no:cacheprovider`
   three times. **Gate:** `14 passed` each; save logs in the review record,
   because 00–09 did not persist raw pytest output.
5. **Mutation / test sensitivity.** Inspect `mutation_results.json` (11/11
   parent-revert cases failed pre-fix), `mutation_results_f04.json` (targeted
   F-04 failed 5 tests) and the supplemental `mutation_score_results.json`
   (63 mutants: 58 killed, 5 survived, 0 invalid, 92.1%; survivors STO-01,
   LLM-04, SCR-08, MCP-05, MCP-15) and `seeded_fault_results.json` (12/12).
   Optionally rerun `poc/mutation_check.py`, `poc/mutation_f04.py` or
   `poc/mutation_score.py` on a disposable clone. **Gate:** parent-revert
   evidence all `failed_as_expected`; accept the 5 named survivors as test
   limits, not as product failures.
6. **Benchmark A/B.** Recompute medians from `bench_ab_base_*.json` vs
   `bench_ab_head_*.json`; the script does this. **Gate:** no metric worse than
   +10%; record worst delta (currently `filter_parse_100_ms` 0.0%). If rerunning,
   create a disposable baseline worktree at `ff54fef` and a disposable head
   worktree, run `poc/benchmark_perf.py` three times each, and save raw JSON.
   Host is shared; do not treat single-run differences as product regressions.
7. **Static analysis / dependencies.** Inspect `sast/bandit_final.json`
   (8 LOW), `sast/semgrep_final.json` (2 INFO Tor-HTTP sessions),
   `sast/pip_audit_final.json` (106 deps, 1 advisory: pillow 13.0.0
   CVE-2026-137940, no fixed release) and `deliverables/05_sast_reconciliation.md`.
   Inspect `sast/gitleaks_dir.json`/`gitleaks_history.json` (4/2 hits, all
   placeholders/test fixtures/model-name) and record that they are
   **unreconciled** in 05. **Gate:** counts match; no unexplained hit; do not
   claim “no secrets” without listing the gitleaks fixture hits.
8. **Live-local evidence and limits.** Inspect
   `deliverables/rounds/live_validation.md` and `live_validation_evidence.json`:
   core local MCP stdio (save/list/read), Streamlit smoke and 1,000/2,000-record
   scale pass; Docker, Tor ports and provider keys were absent. **Gate:** accept
   only the listed live checks; do not turn them into claims about real LLM
   inference, Tor, or containers.
9. **Supplemental gap review (do not skip).** Read
   `deliverables/rounds/R5_platform_network_human.md`,
   `R10_docs_platform_audit.md`, `R11_provider_paths.md`,
   `R4_state_matrices.md`, `R3_mutation_score.md`, `R5_meta_audit.md` and
   `risk_register.json`. Check that R9 top risks reflect the executed R11-F2/F3
   secret-redaction gaps (R9-04), CRLF entrypoint hazard (R9-03), `http_safe`
   env-proxy/alt-IP/DNS/`http://` facets (R9-05), and watchlist W1–W8. **Gate:**
   no claim in 00–09 that is contradicted by these artifacts remains
   unqualified.
10. **Residual-risk sign-off.** Complete and sign the template in
    `R9_assurance_case.md` Section 5 (or return NOT ACCEPTED with reasons).
    **Gate:** all conditions have owner/due date; declared scope matches the
    tested baseline and models; the signature says “mapped/acceptance”, not
    “certified”.

### Stop conditions (return NOT ACCEPTED)

- HEAD, clean-tree or evidence-hash gate fails; a wave pass has any survivor;
  unit suite is not 382 OK; benchmark regresses >10%; SAST/dependency counts
  differ from the registered reconciliation without explanation.
- A reviewer relies on a live-LLM/Docker/Tor claim without a report; or cites
  `repo-r2`/388 tests as `repo@dd919ef`.
- R11 raw-key probe still shows a secret after a claimed fix, or R9-04 fix lacks
  regression tests.
- Raw Hypothesis/ReDoS/git-am claims are presented as independently reproduced
  when no saved output/log exists.

---

## 4. Supplemental values expected at this snapshot

| Artifact | Expected at this snapshot | Status |
|---|---|---|
| `deliverables/rounds/triage_rerun.json` | 18 checks, 18 passed, 0 survivors, 143 payloads | PASS, hash-pinned |
| `deliverables/rounds/mutation_score_results.json` | 63 total, 58 killed, 5 survived, 0 invalid, 92.1% | PASS; 5 survivors named in R9 |
| `deliverables/rounds/seeded_fault_results.json` | 12/12 faults caught, 0 missed; clean baseline PASS | PASS |
| `deliverables/rounds/live_validation_evidence.json` | `overall_pass=true`, `mcp_live.pass=true`, Streamlit pass, 1,000/2,000 scale pass, `repo_unchanged=true`; Docker/Tor/provider keys absent | PASS for listed local checks only |
| `sast/gitleaks_dir.json` / `gitleaks_history.json` | 4 worktree hits / 2 history hits (fixtures/placeholders/model name) | WARN: unreconciled in 05 |
| `repo-r2/` | Branch `security/rounds-2-11` at `6d1e906` + working-tree edits; not in `repo@dd919ef` | WARN: excluded from baseline |
| `deliverables/rounds/R11_provider_paths.md` | 5 findings (F1–F5); raw-key gaps F2/F3 executed | Open; R9-04 / W8 |
| `deliverables/rounds/R5_platform_network_human.md` / `R10_docs_platform_audit.md` | Platform gaps incl. CRLF entrypoint, `http_safe`, Windows stdout | Open; folded in R9-03/R9-05/R9-07/R9-09/W5/W6 |

---

## 5. Files a reviewer must attach

- Completed review record (Section 6).
- Command outputs/logs for the one-command gate and any reruns (unit suite,
  waves ×3, Hypothesis ×3, benchmark, mutation if run).
- Dated live-LLM reports if credentials are available:
  `deliverables/rounds/live_llm_<model>.json` from
  `tests.live_injection_harness` and `tests.model_smoke`.
- Docker run/restart/token/MCP/volume evidence and `docker image inspect`
  output if Docker is available; otherwise a signed “not executed” note.
- Signed residual-risk acceptance statement or NOT ACCEPTED reasons.

---

## 6. Independent review record (to be filled by reviewer)

| Field | Entry |
|---|---|
| Reviewer name / organisation / independence basis | `<...>` |
| Review date / time (UTC) | `<...>` |
| Snapshot verified (`git rev-parse HEAD`, status) | `<...>` |
| One-command result / exit code | `<...>` |
| Unit suite result (`Ran N tests ... OK`) | `<...>` |
| Waves ×3 result | `<...>` |
| Hypothesis ×3 result (if run) | `<...>` |
| Benchmark result / worst delta | `<...>` |
| SAST / gitleaks disposition | `<...>` |
| Live-LLM / Docker / Tor checks run (or absent) | `<...>` |
| R9 claims checked for orphan/unsupported items (Q1–Q12) | `<...>` |
| Residual risk statement signed? (`yes/no`, path) | `<...>` |
| Final verdict (`MAPPED` / `NOT ACCEPTED`) and exceptions | `<...>` |
| Signature / date | `<...>` |

**Reminder:** a `MAPPED` verdict with open R9-01–R9-10 acceptance conditions is
not a certification. Certify only after R9-01–R9-03 (live model, Docker
runtime, Docker/CRLF) and R9-04 (secret-redaction) are closed or explicitly
excepted by the risk acceptor, and the independent reviewer has rerun the
gates from a clean checkout.
