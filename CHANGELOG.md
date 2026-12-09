# Changelog

All notable changes to Bill-Shock Guard are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.5] - 2026-12-09

### Fixed
- Directory scans now apply the same `api` route-chain break as single-file scans: the check for a generic container folder (`lib`, `utils`, `helpers`, ...) between the `api` segment and the file is shared by both modes (`_api_segment_forms_route`), so scanning a project directory that contains `api/lib/client.ts` no longer misreports that library module as an unprotected paid route. Routes such as `api/chat.ts` and `pages/api/chat.ts` are still detected in both modes.
- Recursive-trigger rule: the cross-collection exemption now actually engages. Collection names are read from the comments-removed, strings-kept view (per the documented two-view model) instead of the raw line, so a collection named inside a comment can no longer shadow the real write target; and the trigger's collection is read from the line of the actual `onDocumentUpdated(...)` / `onDocumentWritten(...)` call, not from the first mention of the function name, which is usually the import statement and carries no path — previously the exemption silently never fired for imported triggers.

### Changed
- `--ignore` normalisation extracted into `_normalize_ignore_paths` (behaviour unchanged) so it is unit-testable.
- Removed an unused variable in `strip_code`.
- The product-only self-test workflow's header comment now says the buyer workflow never *requires* product-repository files, matching the buyer workflow's own wording.

### Added
- Nine regression tests for the round-5 maintenance fixes (64 self-tests total): directory-mode route-chain consistency, `--ignore` normalisation in POSIX and Windows forms (unit and end to end), and the recursive-trigger cross-collection exemption including the comment-shadowing case.

## [1.1.4] - 2026-12-09

### Fixed
- Fal detection gap closed: the paid-SDK pattern now also matches Fal model ids (`fal-ai/...`) and the `fal.run` endpoint host, so an SDK-less raw `fetch` route to `https://queue.fal.run/fal-ai/flux/dev` is flagged by the unprotected-route rule, as the 1.1.2 notes already claimed. Comment-only and non-route mentions stay silent.
- Single-file scans no longer treat every ancestor folder as route context: the `api` segment only counts when no generic container folder (`lib`, `utils`, `helpers`, ...) sits between it and the file, so scanning a library module such as `/work/api/lib/client.ts` directly no longer misreports it as an API route. Pages Router files (`pages/api/chat.ts`) are still detected.
- `strip_code` now preserves an escaped newline (line continuation) inside strings instead of blanking it as two spaces, so reported line numbers below such a string no longer shift up by one.
- `--ignore` paths given in Windows form (for example `examples\demo\`) are normalised correctly: backslashes are converted before slashes are stripped, so a trailing separator can no longer defeat the ignore match.
- Removed dead code in the recursive-trigger rule (an unused `collection`/`doc` reference scan).

### Documentation
- README repository structure now lists `.github/workflows/self-test.yml`, labelled product-repository-only (do not copy); the accuracy note now describes the two scanner views precisely (comments never count; guards are judged on fully stripped code; string-literal signals such as import specifiers, model ids, endpoint URLs, and header names are read from the comments-removed, strings-kept view).
- The buyer workflow's header comment now says it never *requires* product-repository files (the conditional demo-folder check remains, as documented).
- LICENSE: removed a leftover word from another product's template in the deliverables list.

### Added
- Six regression tests for the round-4 maintenance fixes (55 self-tests total).

## [1.1.3] - 2026-12-09

### Fixed
- Python comment stripping (`strip_comments_keep_strings`): the triple-quote branch never reliably closed a short docstring at the top of a file (closing was gated on a list-length check and advanced one character at a time, ignoring backslash escapes), so every `#` comment after such a docstring leaked into the strings-kept view — a provider named in a comment could trigger the unprotected-route rule, and a `content-length` or `Cache-Control` mention in a comment could suppress the upload/cache rules. The branch now mirrors `strip_code`: escapes are skipped two characters at a time and the delimiter closes the string as soon as it appears.
- The buyer-ready GitHub Actions workflow no longer runs the product self-tests: the `tests/run_tests.py` step (previously gated only by a `hashFiles()` existence check, which would have executed an unrelated test file of the same name in a buyer's own repository) moved to a separate product-repository-only workflow, `.github/workflows/self-test.yml`. The buyer template's scan step, its conditional exclusion of the intentionally vulnerable demo folder, and the `--fail-on CRITICAL` threshold are unchanged.

### Added
- Six regression tests for the round-3 re-audit findings (49 self-tests total).

## [1.1.2] - 2026-12-08

### Fixed
- Unprotected-route rule no longer blind to string literals: paid providers whose only traces are an import specifier (`@fal-ai/client`), a model id (`fal-ai/flux/dev`), or an endpoint URL (a raw `fetch` to `api.openai.com`) are now detected. The auth/rate-limit check still runs on fully stripped code, so protection must be real code.
- Next.js middleware matcher parsing rewritten: single-string matchers are honoured, brackets inside string literals no longer truncate the entry list, a Clerk-style negative-lookahead catch-all that excludes `api` no longer counts as protecting `/api`, and an alternation group such as `/(api|trpc)(.*)` now correctly counts as covering it.
- The word "delimiter" (and `csvDelimiter`) no longer counts as a rate limiter; the bare `limiter` token now requires a non-letter boundary.
- Upload rule: an explicit `content-length` size check now counts as a cap (the header name is a string literal and was invisible to the stripped-code search).
- Single-file scans keep the file's folder segments, so scanning `pages/api/chat.ts` directly no longer disables the route rules for Pages Router files.
- Licensing: the license now states the per-buyer scope (one buyer, that buyer's own projects) with real contact channels (seller page and GitHub), and explicitly permits copying the Software into the buyer's own private repositories — for example to run the included GitHub Actions workflow — while public redistribution stays prohibited. The README's GitHub Actions section now warns buyers to keep such repositories private.

### Added
- Nine regression tests for the round-2 re-audit findings (43 self-tests total).

## [1.1.1] - 2026-12-07

### Added
- Inline suppressions: `bill-shock-guard: ignore <rule-id>` on a flagged line (or the line above it) silences exactly that finding; `--disable-rule <rule-id>` disables a rule for a whole scan.
- Route detection for Express, Fastify, Hono, FastAPI, Flask, and Laravel registrations, in addition to Next.js handlers.

### Fixed
- Licensing: the package now ships under the Bill-Shock Guard Commercial License (see `LICENSE`).
- Unprotected-route rule: an outgoing `Authorization` header no longer counts as authentication, and middleware only suppresses the rule when its stripped code really performs auth/rate limiting and its `matcher` (if any) covers API routes.
- Scanner correctness: single-file scans work; block comments and multi-line strings are stripped before scanning; bounded worker loops with sleep/backoff are no longer flagged; `onDocumentCreated` writes are no longer misreported as recursive triggers; Supabase chains are flagged once and mutations are ignored; `limit()` matching is per-query with a word boundary; `useEffect` dependency and `setInterval` interval parsing read the actual call arguments; authenticated GET routes are no longer advised to use public CDN caching; upload detection recognises `file.size` caps and ignores non-upload endpoints.
- GitHub Actions workflow is now a buyer-ready template: it locates the scanner wherever the skill is installed, distinguishes scanner errors from findings, updates a single PR comment instead of spamming new ones, and skips commenting on fork PRs.
- Installation docs now describe installing from the purchased package, state the Python 3.9+ requirement and Windows `py -3` alternative, and describe web chat interfaces honestly (paste-in instructions instead of local skill loading).

## [1.1.0] - 2026-12-04

### Added
- Five new scanner rules, bringing the total to 12: `recursive-trigger-self-write` (CRITICAL), `unsubscribed-realtime-listener` (HIGH), `retry-storm-no-backoff` (HIGH), `missing-cache-control` (MEDIUM), and `unbounded-upload-size` (MEDIUM). The scanner can now emit MEDIUM findings, as the severity rubric always defined.
- Automated self-test suite (`tests/run_tests.py`, 14 cases) covering the demo's six expected findings, protected-code silence, and every fixed false positive below. A `scanner-self-test` job in the GitHub Actions workflow runs it on every push and pull request.
- SKILL.md section "Scanner Coverage: Automated vs Manual", stating plainly which patterns the scanner detects and which remain manual audit items.

### Fixed
- `unbounded-firestore-getdocs` false positive: a query variable built with `limit()` many lines above the `getDocs()` call is now recognised as bounded (the call's argument list is parsed, and a bare variable argument is checked against the whole file).
- `unbounded-supabase-select` false positive: a bare `.select('*')` from unrelated libraries (for example D3) is no longer treated as a Supabase query. Only `.from(...).select(...)` chains and `.select(` calls in files that actually use Supabase are checked, including chains split across lines.
- `unprotected-paid-api-route` accuracy, in both directions: a project `middleware.ts` / `middleware.js` that performs auth or rate limiting now suppresses the finding (the protection is real but lives outside the route file), and routes are now detected by exported HTTP handlers and `route.*` filenames as well as by path, so scanning a subfolder directly no longer disables the check silently.
- GitHub Actions workflow reliably records the scanner's result on every run, and the audit scan skips the test fixtures.
- SKILL.md scanner invocation now points at the skill's own directory instead of assuming the working directory.

## [1.0.0] - 2026-12-04

### Added
- Initial release: `SKILL.md` with the 5-layer audit workflow, severity rubric, and required report format; `references/risk-patterns.md` manual checklist; zero-dependency Python scanner with 7 rules; intentionally vulnerable demo project (6 planted findings); GitHub Actions workflow that comments on pull requests and fails on CRITICAL findings.
