# One read-only SQL query that lists what strangers can get past

Stack: Postgres 17.11 and 18.6 with a Supabase shim. Run: `./lab.sh, or ./lab.sh postgres:18`. Output we got: `lab-output*.txt`.

What it reproduces:

1. Seeds a Lovable-style database with the patterns we see most, then runs `audit.sql` (tables, policies, views, functions, buckets).
2. Confirms each flag is real as a logged-out visitor and as a signed-in stranger who set `user_metadata.role = admin` on their own account.
3. Applies the fix and re-runs the audit: flags clear. Same results on Postgres 17 and 18.

Full write-up with the copy-paste fix and a read-only check: https://patchlabs.dev/learn/lovable-app-due-diligence
