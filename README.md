# 💸 Bill-Shock Guard (Agent Skill)

> Catch wallet-draining cloud, database, and AI API bugs **before** you deploy.

Works out of the box with **Gemini**, **Claude (Claude Code & Claude.ai)**, and **Muse AI** using the open `SKILL.md` Agent Skills standard—plus a zero-dependency Python scanner and GitHub Actions workflow.

---

## Why This Exists

Security scanners catch vulnerabilities. Linters catch syntax errors. Almost nothing catches the `useEffect` loop, unpaginated Firestore read, or unprotected `/api/chat` route that quietly burns $500 overnight.

**Bill-Shock Guard** audits 5 cost layers:

1. **Client Loop Traps** — missing `useEffect` dependency arrays, aggressive polling, unthrottled retries.
2. **Unprotected Paid Endpoints** — public API routes calling OpenAI, Gemini, Anthropic, Fal, Replicate, or Twilio without auth or rate limiting.
3. **Database Read/Write Amplifiers** — unbounded `getDocs` / `select('*')`, N+1 queries, recursive Cloud Function triggers.
4. **AI Token Burn** — missing `max_tokens` / `maxOutputTokens`, unbounded chat history, uncached media generation.
5. **Storage & Egress Leaks** — missing `Cache-Control` headers, serverless media proxying, unbounded uploads.

---

## Repository Structure

```text
bill-shock-guard/
├── README.md
├── CHANGELOG.md
├── LICENSE
├── .gitignore
├── .github/
│   └── workflows/
│       └── bill-shock-guard.yml
├── tests/
│   └── run_tests.py
├── examples/
│   └── vulnerable-demo/
│       ├── api/chat.ts
│       ├── components/Feed.tsx
│       └── worker/sync.py
└── skills/
    └── bill-shock-guard/
        ├── SKILL.md
        ├── references/
        │   └── risk-patterns.md
        └── scripts/
            └── scan_bill_risks.py
```

---

## Quick Install

### Option 1: Skills CLI (Cross-Agent)
```bash
npx skills add lytoos7/bill-shock-guard
```

### Option 2: Manual Installation
Copy `skills/bill-shock-guard/` into your agent's skills directory:

- **Claude Code:** `.claude/skills/bill-shock-guard/` (project) or `~/.claude/skills/bill-shock-guard/` (global)
- **Gemini / Gemini CLI:** `.gemini/skills/bill-shock-guard/` (project) or `~/.gemini/skills/bill-shock-guard/` (global)
- **Muse AI / Open Agent Standard:** `.agents/skills/bill-shock-guard/`

### Option 3: Standalone CLI Scanner (Zero Dependencies)
Test it immediately on the included vulnerable demo folder:

```bash
python3 skills/bill-shock-guard/scripts/scan_bill_risks.py examples/vulnerable-demo
```

For CI/CD pipelines (exits with status code `1` on `CRITICAL` findings):

```bash
python3 skills/bill-shock-guard/scripts/scan_bill_risks.py ./src --fail-on CRITICAL
```

Ignore specific folders or export JSON:

```bash
python3 skills/bill-shock-guard/scripts/scan_bill_risks.py . --ignore examples/vulnerable-demo --json
```

---

## Scanner Rules & Self-Tests

The scanner ships **12 deterministic rules**: unbounded Firestore `getDocs`, unbounded Supabase selects, `useEffect` network loops, sub-5s polling, missing LLM token caps, unprotected paid API routes, while-true network loops, unguarded Firestore trigger writes, unsubscribed realtime listeners, retry storms without backoff, GET routes without `Cache-Control`, and upload handlers without size caps.

Two accuracy notes:

- **Middleware counts.** If your project has a `middleware.ts` / `middleware.js` that performs auth or rate limiting, the unprotected-route rule stays silent: that protection is real even though it lives outside the route file.
- **Routes are detected by shape, not just by folder.** A file exporting `GET` / `POST` handlers counts as a route wherever it sits, so scanning a subfolder directly gives the same answer as scanning the project root.

Patterns that need judgement (N+1 query loops, webhook signature checks, unbounded chat history, frontier models used for trivial batch work) are covered by the skill's manual audit layers in `SKILL.md` and `references/risk-patterns.md`, not by the scanner.

Run the scanner's own test suite (14 cases, including the demo's six expected findings):

```bash
python3 tests/run_tests.py
```

---

## Example Prompts (Gemini, Claude, Muse AI)

- *"Run bill-shock-guard on this repo before I deploy to Vercel."*
- *"Audit my `/api` folder for unexpected AI API or Firebase billing spikes."*
- *"Check this PR for database read amplifiers and missing LLM token caps."*

---

## License

MIT
