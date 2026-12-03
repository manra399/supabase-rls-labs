# Sign-up fails: “Database error saving new user”

Stack: Postgres 17 + a Supabase auth shim. Run: `lab.sh (lab2.sh: extra trigger cases)`. Output we got: `lab-output*.txt`.

What it reproduces:

1. Profile trigger without SECURITY DEFINER: `permission denied for schema public`, no user created.
2. RLS check `auth.uid() = id` during sign-up, and an app that inserts the profile right after `signUp` with email confirmation on (no session yet, so the request runs as anon).
3. AI fix A, disable RLS on `profiles`: sign-up works and every profile becomes readable.
4. AI fix B, `using (true)` / `with check (true)`: same result.
5. Right fix: SECURITY DEFINER trigger with an empty `search_path`, RLS kept, owner-only read.

Full write-up with the copy-paste fix and a read-only check: https://patchlabs.dev/learn/lovable-authentication-errors
