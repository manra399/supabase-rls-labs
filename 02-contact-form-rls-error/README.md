# Contact form: “new row violates row-level security policy”

Stack: Postgres 17 + PostgREST v12.2.12 (what supabase-js talks to). Run: `lab.sh`. Output we got: `lab-output*.txt`.

What it reproduces:

1. Insert-only policy for anon, then `.insert().select()` fails because anon cannot read the row back.
2. AI fix A, “Enable read access for all users”: anon reads every submission.
3. AI fix B, RLS off; AI fix C, one `for all to public using (true)` policy: anon reads and deletes every submission.
4. Insert-only still lets anon set columns it should not (`status`, `created_at`).
5. Right fix: insert-only for anon + column-level insert grant + length checks + admin-only read, and a read-only query that lists tables anon can read or delete.

Full write-up with the copy-paste fix and a read-only check: https://patchlabs.dev/learn/lovable-contact-form-rls-error
