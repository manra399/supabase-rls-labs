# “permission denied for table” (42501) on a new table after Supabase's 30 Oct 2026 grant change

Stack: Postgres 17.11 and 18.6 + PostgREST v12.2.12. Run: `./lab.sh`, or `PG=18 ./lab.sh`. Output we got: `lab-output*.txt`.

What it reproduces:

1. New table, form posts as anon: 42501.
2. Quick fix A, grant to anon as the error hint suggests, on a table with RLS off: anon reads every row.
3. Quick fix B, `grant all on all tables in schema public to anon, authenticated`: also opens a table that was deliberately locked, and anon can delete every row.
4. Quick fix C, restore the old default privileges: the next table you create is public.
5. Right fix: grant only what the form needs, RLS on, insert-only policy. Anon and strangers cannot read.

Full write-up with the copy-paste fix and a read-only check: https://patchlabs.dev/learn/supabase-permission-denied-new-table
