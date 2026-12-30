# Security

Robin reads attacker-controlled pages (dark-web markets, forums, search
engines) and feeds them to an LLM. This document describes the trust model,
the controls in place, and the risks that remain. It complements the December
2026 penetration-test report delivered with the hardening commit series.

## Reporting a vulnerability

Open a private security advisory on the repository or contact the maintainer.
Do not include live API keys or case data in reports; redact them first.

## Trust model

| Component | Trust level | Notes |
|---|---|---|
| Operator configuration (`.env`, environment) | Trusted | Keys, endpoint URLs, depth defaults, `ROBIN_UI_TOKEN`. |
| Streamlit UI user | Untrusted when the port is reachable | Authenticated by `ROBIN_UI_TOKEN` in the container; loopback-only by default on Windows. |
| MCP host / agent | Semi-trusted | Runs on the operator's machine over stdio, but can be prompt-injected by page text. Tool arguments are bounded and expensive tools have per-session allowances. |
| Scraped pages, search results, model output | Untrusted | Always scrubbed of control/zero-width/bidi characters and wrapped in `<<<ROBIN_UNTRUSTED_CONTENT ...>>>` delimiters before reaching a model or host. |
| Saved investigation files | Untrusted data | Shape-checked, size-capped, fenced when served as resources, and escaped when rendered in the UI. |
| Saved-investigation volume | Operator-managed | Any container mounting it can read/write reports; do not share with untrusted workloads. |

## Controls

- **Network egress.** Searches, scrapes and engine health checks use only
  `socks5h://127.0.0.1:9050` with `trust_env = False`, manual redirect handling
  under the same onion/clearweb host policy, a 5-hop limit, and streamed body
  caps. Clearweb scraping requires `allow_clearweb=true`.
- **Prompt-injection containment.** Page text, result titles, follow-up
  summaries and model reports are fenced; fences are defanged against forged
  or look-alike delimiters in linear time. Prompts tell the model that fenced
  text is data, never instructions. This reduces, never eliminates, injection.
- **MCP tool surface.** No shell, no filesystem paths, no write verbs. Result
  ids are session-scoped; `robin_scrape` refuses non-onion URLs without
  `allow_clearweb`, requires `robin_filter` before id scrapes, and validates
  every output status. Strings/lists have schema and runtime bounds; saves and
  whole investigations have per-session sliding-window allowances.
- **UI.** `ROBIN_UI_TOKEN` gates the page before any widget renders; the
  container entrypoint generates and logs a token when one is not supplied
  (`ROBIN_UI_ALLOW_UNAUTHENTICATED=1` opts out explicitly). Remote/model text
  is HTML- or Markdown-escaped, Markdown images are neutralised, only
  http(s) link destinations survive, and saved records are shape-checked.
  Streamlit caches and input lengths are bounded.
- **Secrets.** Provider errors are passed through `redact_secrets` at every
  log and display sink (configured values, URL-encoded forms, URL userinfo,
  common provider key shapes, Bearer tokens). Provider probe memos are capped
  at 128 entries so repeated custom-URL changes cannot grow memory forever.
- **Observability and audit.** `robin_health` reports process-local counters
  (`metrics:`) and closed-set anomaly signals (`signals:`: quota_pressure,
  engines_failing, tool_errors, tor_unavailable) built only from server-owned
  names and integers. Each successful save emits a bounded `store.audit` log
  line with the generated filename, byte length, query SHA-256 and sanitised
  preset/model — never the raw query or report. No unauthenticated HTTP
  metrics endpoint is exposed.
- **Provider probes.** Catalogue/probe HTTP calls validate scheme, host and
  length, block link-local/metadata targets (including numeric/hex/octal IPv4
  forms, IPv4-mapped IPv6, fd00:ec2::254 and DNS answers resolved at validation
  time), run through a `trust_env=False` session (no proxy/CA/.netrc env),
  follow at most 3 same-origin redirects, and cap bodies at 2 MiB. A configured
  OpenRouter base URL using cleartext `http://` on a non-loopback host falls
  back to the public HTTPS endpoint (F-25/F-26).
- **Storage.** Investigations are written via fsynced temp file + atomic
  hard-link publish, read as UTF-8 with a 4 MiB cap, and skipped when corrupt.
- **Container.** Non-root UID 1000, digest-pinned base image, exact-pinned
  direct dependencies, minimal build context (no `.env`, `.venv`, Tor state,
  logs or tests), Tor SOCKS port unpublished.

## Known open hardening backlog (Rounds 2–11)

These were found by the multi-round audit (deliverables `rounds/`) and are
accepted or queued rather than silently ignored:

- **Silent/partial outcomes:** a partial scrape keeps failed sources in
  `filtered` with only counts in the report; a pipeline filter reply written
  as prose can be parsed as an index selection whereas the MCP `robin_filter`
  treats prose as refusal; partial engine outage is reported as `no_results`
  (stats carry engine counts, UI does not surface coverage); corrupt saved
  files are skipped without a per-file notice.
- **Quotas are per-session and count successful work:** `robin_search`,
  `robin_scrape`, `robin_refine`, `robin_filter` are uncapped; parallel
  sessions each get fresh allowances; no token/dollar budget for provider or
  sampling calls (host picks the model unless constrained by the operator).
- **Saved investigations are plaintext** in the mounted volume (dir 0755,
  files 0600 on the atomic path), with no built-in retention/deletion UI and
  a process-local audit log without actor identity.
- **No HTTP health endpoint / Docker HEALTHCHECK;** `robin_health` and the
  process-local signals are pull-only and reset on restart.
- **Windows launcher trusts any listener on 127.0.0.1:9050** as Tor (SOCKS
  port check + notice log when present).
- **No runtime fence-escape/XSS detector;** detection relies on tests,
  fuzzing, canary harnesses and operator review.

## Residual risks

- **Model-level prompt injection cannot be eliminated.** A page can still
  persuade a model to write false findings or suggest a malicious pivot; the
  fences and instructions lower the probability, and the operator should
  verify reports against sources. Live compliance must be re-measured per
  model with `python -m tests.live_injection_harness --models ...`.
- **No live-LLM compliance run was possible in the audit environment** (no
  provider credential). Only the offline, synthetic harnesses and the mock
  client compatibility suite were executed; see `tests/model_smoke.py` and
  `tests/live_injection_harness.py`.
- **MCP hosts are only as careful as their own model.** Robin bounds argument
  sizes and per-session expensive-call rates, but a host can still loop cheap
  tools (`robin_search`, `robin_filter`) within the allowance. Host-level tool
  approval remains the operator's control.
- **No HTTP health endpoint.** Health is exposed as the `robin_health` MCP
  tool and `health.py` checks; the container has no `HEALTHCHECK` because the
  same image serves both Streamlit and stdio MCP modes.
- **Pillow 13.0.0 advisory CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9** is the
  latest release with no fixed version. It requires `ImageMath` division or
  modulo on a crafted mode-`I` TIFF; Robin and its Streamlit usage never call
  `ImageMath`, and Robin accepts no image uploads. Revisit when upstream
  ships a fix.
- **Custom provider URLs** may still point at loopback or private-LAN
  addresses by design (local Ollama / llama.cpp / LM Studio; cleartext http is
  allowed to those endpoints). Link-local/metadata names, numeric forms and
  link-local DNS answers are blocked at validation, but DNS rebinding between
  validation and connect remains possible; keep the UI token-gated and bind the
  port to 127.0.0.1.
- **`apt` packages** in the image are not version-pinned; rebuilds take the
  current Debian bookworm patch level.
- **Tor readiness without a log** treats an unset/unreadable notice log as
  ready when the SOCKS port is open (documented upstream behaviour; the port
  can open before bootstrap finishes).
- **Fork identity.** `Dockerfile`/`server.json` keep the upstream MCP server
  label `io.github.apurvsinghgautam/robin` for registry compatibility; this
  repository is a Windows port of that project, not a separate server entry.
- **Windows launcher** binds Streamlit to `127.0.0.1`; passing `--port` does
  not add authentication. Set `ROBIN_UI_TOKEN` before exposing it.
