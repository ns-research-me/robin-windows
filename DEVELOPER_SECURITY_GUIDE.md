# Developer Security Guide

Robin reads attacker-controlled dark-web pages and feeds them to an LLM and an
MCP host. Every new tool, preset, engine, storage field, UI widget or endpoint
is a new trust boundary. This guide is the Definition of Done for changes.

## Trust boundaries (do not widen them casually)

- **Remote text** (scraped pages, result titles/links, provider errors, provider
  model names) is untrusted. Before it reaches a model prompt, an MCP reply, the
  UI, logs or disk metadata, it must pass `scrape.scrub_untrusted_text`, then
  either `scrape.fence_untrusted` (for prompts/host replies/resources) or
  `ui_safety` helpers (for Streamlit widgets).
- **Caller text** (MCP tool arguments, UI inputs) is semi-trusted. Bound it at
  the schema (`Annotated[..., Field(max_length=..., ge=..., le=...)]`) *and*
  re-check in the function body so direct callers are held to the same limit.
- **Saved records** are old/crafted data. Load UTF-8 only, skip files over
  `store.MAX_INVESTIGATION_FILE_BYTES`, shape-check before rendering
  (`ui._saved_investigation_state`), and fence resource bodies.
- **Secrets** come only from `config.RobinConfig` / environment. Never log or
  return provider error text without `config.redact_secrets(text, cfg)`.

## Secure patterns for new code

| Area | Pattern to copy |
|---|---|
| New MCP tool | `@mcp.tool(...)` inside `build_server`; `Context` first; bounded `Annotated` args; `_clean()` for one-line caller text; `_tool_error(cfg, what, exc)` around external calls; read `_SessionState` via `state_for(ctx)`; count quota via `_SessionState.reserve_*`; increment `_bump(...)` for security-relevant events. |
| Untrusted string in a reply | `scrape.fence_untrusted(scrubbed, source_label, max_chars=...)`; server-owned sentences stay outside; never interpolate remote text into `status:` words (use `_status_word` closed sets). |
| Prompt / preset | Add prompt text in `prompts.py`; include the fence rule line `between <<<ROBIN_UNTRUSTED_CONTENT ...>>> and <<<END_ROBIN_UNTRUSTED_CONTENT>>>`; pass user/page values as `ChatPromptTemplate` invoke values (never `.format` with untrusted text); add the preset to `PRESETS`, MCP prompt registration and tests. |
| Search engine | Add to `SEARCH_ENGINES`; fetch only through `search.get_tor_session()` + `scrape.get_over_tor(..., allow_clearweb=False)`; cap links per engine (`MAX_RESULTS_PER_ENGINE`); scrub titles; rely on merged `MAX_SEARCH_RESULTS`. |
| Scraper / URL | Validate with `scrape.url_policy_problem` on the first URL and every redirect hop; read bodies with `read_capped`; never bypass the Tor session (`trust_env=False`, SOCKS `socks5h`). |
| Provider / catalogue HTTP | Use `http_safe.bounded_get_json` (scheme/host validation, same-origin redirects, link-local block, 2 MiB cap). |
| UI rendering | Plain text via `ui_safety.md_escape`; links via `ui_safety.md_link`; model/scraped Markdown via `ui_safety.sanitize_markdown`; raw-HTML slots only with `ui_safety.html_escape`; no new `unsafe_allow_html=True` with interpolated values. |
| Storage | Let `store.save_investigation` pick the filename (temp + fsync + exclusive hard link); never accept a caller path; JSON only (no pickle/yaml); audit log line goes to `store.audit` with hashes, not raw queries. |
| Platform | Keep the container non-root, base image digest-pinned, `requirements.txt` exact-pinned, `.dockerignore` free of `.env`/host state, and any new env knob documented in `.env.example` and clamped in `config.py`. |

## Definition of Done (security)

- [ ] Inputs bounded (schema + runtime) and negative/zero/huge values rejected.
- [ ] Remote text scrubbed; fenced in prompts/replies or escaped in UI; fence rule in any new prompt.
- [ ] Output/reply sizes bounded; per-session quota/allowance if the tool can spend model/Tor work.
- [ ] Secrets pass `redact_secrets` before logs/replies/banners; errors use `_tool_error` and closed-set status words.
- [ ] Fail-closed defaults chosen; failure paths return a clear message, never a raw exception or silent drop.
- [ ] Regression tests cover the normal path, the hostile payload and the failure path; one test must fail if the fix is reverted (mutation check).
- [ ] Docs updated (`SECURITY.md` residual list, `TROUBLESHOOTING.md` if user-visible, `.env.example` if config).
- [ ] `python -m unittest discover -s tests -t .` green; no >10% benchmark regression (`poc/benchmark_perf.py`).
- [ ] No new Bandit/Semgrep/pip-audit/Gitleaks findings without a written dismissal in the audit ledger.

## Commands

```powershell
# from repo root, app venv
python -m unittest discover -s tests -t . -v
python -m bandit -r . -x ./tests,./.git,./.venv
python -m pip_audit -r requirements.txt --ignore-vuln CVE-2026-137940
python -m pytest tests/wave3_properties.py -q -p no:cacheprovider

# external audit harness (robin-audit/poc, not shipped in the image)
python ..\poc\wave_runner.py --out ..\wave_check.json
python ..\poc\benchmark_perf.py

# opt-in live harnesses (need provider keys; synthetic data, no Tor)
python -m tests.model_smoke --models <model> --runs 1 --output smoke.json
python -m tests.live_injection_harness --models <model> --runs 1 --output injection.json
```

## Process

- **Threat model versioning:** update the STRIDE table and data-flow map with
  every new channel/sink; bump the date in this guide and `SECURITY.md`.
- **Dependency policy:** direct dependencies are exact-pinned; run `pip-audit`
  on every change and monthly; review base-image digest and rebuild monthly.
  Pillow's CVE-2026-137940 is the one accepted advisory (see `SECURITY.md`).
- **Quarterly re-audit:** rerun unit suite, Bandit/Semgrep/pip-audit/Gitleaks,
  Hadolint, Hypothesis properties, attack waves, mutation check and benchmark;
  refresh the residual-risk register and assurance case.
- **Incident triggers:** observability signals from `robin_health`
  (`quota_pressure`, `engines_failing`, `tool_errors`, `tor_unavailable`) and
  `store.audit` save lines; runbooks live in the audit handoff package.
- **Honesty rules:** "fixed" requires re-test evidence; skipped tests state a
  reason; never claim model-level prompt-injection immunity from mocks alone.
