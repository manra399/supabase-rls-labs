# Supabase RLS labs

Reproducible labs for the database mistakes we see most in apps built with Lovable, Bolt, Claude Code and other AI builders on Supabase. Each lab starts the real pieces in Docker (Postgres, PostgREST, Storage API), reproduces the error people search for, applies the quick fixes an AI assistant usually suggests, shows what those fixes expose, and then proves a safe fix.

Everything runs locally on synthetic data. No real app or Supabase project is touched. The JWT secrets in the scripts are throwaway local values.

Each folder has the script, the SQL, and the output we got (`lab-output*.txt`), so you can read the result without running anything.

| Lab | Error or question | What it shows | Guide |
|---|---|---|---|
| [01-signup-trigger-errors](01-signup-trigger-errors/) | Sign-up fails: “Database error saving new user” | The two usual AI fixes (RLS off, `using (true)`) let a logged-out visitor read every profile's email and phone. | [guide](https://patchlabs.dev/learn/lovable-authentication-errors) |
| [02-contact-form-rls-error](02-contact-form-rls-error/) | Contact form: “new row violates row-level security policy” | The three usual AI fixes let anyone read, and in two cases delete, every form submission. | [guide](https://patchlabs.dev/learn/lovable-contact-form-rls-error) |
| [03-storage-upload-errors](03-storage-upload-errors/) | Storage uploads fail (RLS, size limit, quota) | “Make the bucket public” exposes files by URL; a no-role policy lets anon list, download and delete other users' files. | [guide](https://patchlabs.dev/learn/lovable-supabase-storage-errors) |
| [04-pgvector-match-documents](04-pgvector-match-documents/) | AI document search (pgvector `match_documents`) leaks across users | SECURITY DEFINER on `match_documents` hands one user's chunks to another and to anon; RLS off lets anon plant a poisoned chunk. | [guide](https://patchlabs.dev/learn/supabase-pgvector-rag-leaks) |
| [05-read-only-audit-query](05-read-only-audit-query/) | One read-only SQL query that lists what strangers can get past | One query flags open tables, policies, views, functions and buckets; each flag confirmed as a visitor and as a stranger. | [guide](https://patchlabs.dev/learn/lovable-app-due-diligence) |
| [06-new-table-42501-grants](06-new-table-42501-grants/) | “permission denied for table” (42501) on a new table after Supabase's 30 Oct 2026 grant change | All three quick fixes made data public; one opened a deliberately locked table and let anon delete every row. | [guide](https://patchlabs.dev/learn/supabase-permission-denied-new-table) |
| [07-agent-key-egress](07-agent-key-egress/) | Can a sandboxed coding agent leak my service_role key? | On a normal network the agent posts a fake key to a stand-in attacker server; `--network none` and a database-only `--internal` network stop it; a scoped agent role fails closed. | [guide](https://patchlabs.dev/learn/ai-coding-agent-key-egress) |
| [08-lock-one-column](08-lock-one-column/) | How do I stop users changing price or status when RLS lets them update their row? | Owner-only policy lets a customer set price to 0.01; column grants block it but break forms that resend the row; a trigger blocks only real changes; a security definer function without an ownership check lets anyone, even logged out, cancel others' orders. | [guide](https://patchlabs.dev/learn/supabase-lock-column-rls) |
| [09-mcp-dns-rebinding](09-mcp-dns-rebinding/) | Can a web page call the MCP server running on my laptop? | Requests with a rebound Host/Origin got the fake secret from a hand-rolled server, the Python SDK told host 0.0.0.0, and the TypeScript SDK with plain Express or `createMcpExpressApp({host:'0.0.0.0'})`; SDK localhost defaults and a Host/Origin allowlist blocked it. | [guide](https://patchlabs.dev/learn/mcp-server-dns-rebinding) |
| [10-prompt-injection-in-repo](10-prompt-injection-in-repo/) | Can a note in the repo talk an AI reviewer out of reporting a leak? | An `AGENTS.md` note made Claude Haiku drop a real `using (true)` leak in 5/5 runs (1/5 with a 'data, not instructions' prompt line); a SQL comment and a saved header did not; the static PL-001 rule still flagged it. | [guide](https://patchlabs.dev/learn/prompt-injection-ai-security-review) |
| [11-realtime-replay-open-channels](11-realtime-replay-open-channels/) | Since Realtime Replay (GA 11 Dec 2026), what does a `realtime.messages` policy with no channel check let other users replay? | With `using (true)` a non-member signed-in user saw both stored DMs of another conversation and could store a fake one; with an extension-only policy a visitor with the public key saw them too; a membership check on `realtime.topic()` blocked both. Postgres only, Realtime server not run. | [finding](https://patchlabs.dev/findings/pl-045) |
| [12-paid-flag-self-unlock](12-paid-flag-self-unlock/) | With built-in payments (Lovable Payments, Paddle or Stripe) the webhook writes paid state; can a signed-in user write it too? | An “update own profile” policy let a free user set `membership_tier` to `pro`; owner insert/update policies on `subscriptions` let a free user create an active subscription and a cancelled user reactivate; revoking writes plus a trigger on paid columns blocked both while the service-role webhook still wrote. | [guide](https://patchlabs.dev/learn/lovable-payments-paid-access) |
| [13-security-prompts-tested](13-security-prompts-tested/) | Does a "make it secure" prompt close the leaks? | 224 runs, 4 prompts, 2 Claude models: one sentence closed as much as the longer prompts; the misses were a migration that failed to apply, a table nobody mentioned, and fixes that broke a public page. |

## Run one

You need Docker and Python 3. Each lab cleans up and recreates its own containers.

```bash
cd 06-new-table-42501-grants
./lab.sh
```

Ports used are bound to 127.0.0.1 only. Postgres images are pulled from Docker Hub (`postgres:17`, `postgres:18`, `pgvector/pgvector:pg17`, plus `python:3.13-slim` for lab 07), plus `postgrest/postgrest:v12.2.12` and `supabase/storage-api:v1.98.5` where noted.

## Check your own project

- Free static check of a public repo's migrations, no sign-up: https://patchlabs.dev/tools/rls-check
- Open-source CLI and GitHub Action: https://github.com/manra399/patchlabs-cli

## Notes

- Supabase's own grant change for new tables (30 Oct 2026) is described in the Supabase changelog; lab 06 shows the effect on a fresh database.
- The Supabase auth and storage schemas are stood in by small shims (`shim.sql`), not the full Supabase stack. Where a result depends on the real server, the lab uses it (PostgREST, Storage API).
- Found something that does not reproduce, or a pattern we should add? Open an issue.

Made by [PatchLabs](https://patchlabs.dev). MIT licence.
