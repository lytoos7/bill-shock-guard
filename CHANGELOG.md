# Changelog

All notable changes to Bill-Shock Guard are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-12-04

### Added
- Five new scanner rules, bringing the total to 12: `recursive-trigger-self-write` (CRITICAL), `unsubscribed-realtime-listener` (HIGH), `retry-storm-no-backoff` (HIGH), `missing-cache-control` (MEDIUM), and `unbounded-upload-size` (MEDIUM). The scanner can now emit MEDIUM findings, as the severity rubric always defined.
- Automated self-test suite (`tests/run_tests.py`, 14 cases) covering the demo's six expected findings, protected-code silence, and every fixed false positive below. A `scanner-self-test` job in the GitHub Actions workflow runs it on every push and pull request.
- SKILL.md section "Scanner Coverage: Automated vs Manual", stating plainly which patterns the scanner detects and which remain manual audit items.

### Fixed
- `unbounded-firestore-getdocs` false positive: a query variable built with `limit()` many lines above the `getDocs()` call is now recognised as bounded (the call's argument list is parsed, and a bare variable argument is checked against the whole file).
- `unbounded-supabase-select` false positive: a bare `.select('*')` from unrelated libraries (for example D3) is no longer treated as a Supabase query. Only `.from(...).select(...)` chains and `.select(` calls in files that actually use Supabase are checked, including chains split across lines.
- `unprotected-paid-api-route` accuracy, in both directions: a project `middleware.ts` / `middleware.js` that performs auth or rate limiting now suppresses the finding (the protection is real but lives outside the route file), and routes are now detected by exported HTTP handlers and `route.*` filenames as well as by path, so scanning a subfolder directly no longer disables the check silently.
- GitHub Actions workflow: the scanner's exit code is now captured under `set +e` so the `exit_code` output is always written (previously the shell's fail-fast behaviour could skip the capture line), and the audit scan ignores the `tests/` folder, whose fixtures intentionally contain risky patterns.
- README install command now names the real repository (`lytoos7/bill-shock-guard`) instead of a `<your-github-username>` placeholder.
- SKILL.md scanner invocation now points at the skill's own directory instead of assuming the working directory.

## [1.0.0] - 2026-12-04

### Added
- Initial release: `SKILL.md` with the 5-layer audit workflow, severity rubric, and required report format; `references/risk-patterns.md` manual checklist; zero-dependency Python scanner with 7 rules; intentionally vulnerable demo project (6 planted findings); GitHub Actions workflow that comments on pull requests and fails on CRITICAL findings.
