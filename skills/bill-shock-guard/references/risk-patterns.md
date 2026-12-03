# High-Risk Bill-Shock Patterns Reference

Use this checklist when manually auditing files or verifying scanner alerts.

## 1. Frontend & Client Traps (React / Next.js / Vue / Vanilla)
- `useEffect(() => { fetch(...) })` with **no dependency array** — fires on every render.
- `useEffect` depending on an inline object/array/function (`[options]`) that gets recreated every render.
- `setInterval(..., 1000)` calling paid APIs or database reads without `document.visibilityState` pause or cleanup.
- Recursive `catch` retry without `maxRetries` or exponential backoff.
- Firestore `onSnapshot` or Supabase `.channel()` opened inside a component without returning the unsubscribe function.

## 2. Backend & Serverless Routes (Next.js / Express / Cloud Functions / Workers)
- Public `POST` route calling OpenAI, Anthropic, Gemini, Replicate, Fal, ElevenLabs, Twilio, or Resend with:
  - No auth check (`session`, `userId`, `verifyIdToken`).
  - No rate limiter (IP/user sliding window or token bucket).
  - No request body size / prompt character length validation.
- Firebase `onDocumentWritten` / `onDocumentUpdated` writing back to the **same document** without an idempotency guard (`if (after.processed) return`).
- Webhook handlers missing signature verification (allowing spoofed replay floods).

## 3. Database & Query Amplifiers (Firestore / Supabase / Prisma / SQL)
- `getDocs(collection(db, "..."))` without `limit(...)`.
- `supabase.from("...").select("*")` without `.limit(...)` or `.range(...)`.
- `for (...) { await db.query(...) }` (N+1 queries inside loops instead of batching or `IN` clauses).
- Full-collection reads just to count documents instead of `getCountFromServer()` or `COUNT(*)`.

## 4. AI / LLM / Media API Burn
- Chat or agent loops sending the entire raw `messages` array forever without windowing or summarization.
- Missing `max_tokens` / `maxOutputTokens` on generation calls.
- Calling frontier reasoning models for trivial classification, formatting, or extraction tasks inside batch loops.
- Generating images/video on every page load instead of caching outputs by content hash.

## 5. Storage & Egress Leaks
- Serving user-uploaded videos/images directly through serverless functions (double bandwidth + compute billing) instead of signed URLs + CDN.
- Missing `maxFileSize` validation on upload endpoints.
- Serving static or semi-static responses without `Cache-Control` headers.
