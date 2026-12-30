# Security documentation

- [`../../SECURITY.md`](../../SECURITY.md) — trust model, controls, residual risks and open hardening backlog.
- [`../../DEVELOPER_SECURITY_GUIDE.md`](../../DEVELOPER_SECURITY_GUIDE.md) — secure patterns and Definition of Done for new tools, presets, engines, UI sinks and storage.
- [`OPERATIONS_RUNBOOKS.md`](OPERATIONS_RUNBOOKS.md) — game-day calendar, incident-response runbooks with automated triggers, metrics/KPIs.
- [`ASSURANCE_CASE.md`](ASSURANCE_CASE.md) — GSAE assurance case, quantified residual risks, sign-off template.
- [`FRAMEWORK_MAPPING.md`](FRAMEWORK_MAPPING.md) — OWASP ASVS, OWASP LLM Top 10 2025 and NIST AI RMF gap tables (mapped, not certified).
- [`COLD_START_REVIEW.md`](COLD_START_REVIEW.md) — external reviewer manifest and one-command verification procedure.
- [`risk_register.json`](risk_register.json) — living risk register (owner, review dates, controls, evidence).

Security CI lives in [`.github/workflows/security.yml`](../../.github/workflows/security.yml): unittest matrix, Bandit, Semgrep, pip-audit, Gitleaks, Hadolint, property tests, Docker build, and an opt-in live harness.

The full multi-round audit evidence (threat model, ledgers, wave/fuzz/mutation/differential results, persona and chaos reports, live stdio/Streamlit validation, SBOM) is delivered alongside the repository in the audit handoff package (`robin-audit/deliverables/`), reproduced by `../verify_all.ps1`.
