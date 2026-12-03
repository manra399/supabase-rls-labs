# Storage uploads fail (RLS, size limit, quota)

Stack: Real supabase/storage-api v1.98.5 on Postgres 17 (run up.sh first). Run: `up.sh, then lab.sh`. Output we got: `lab-output*.txt`.

What it reproduces:

1. Private bucket with no storage policy: upload returns 403 `new row violates row-level security policy`.
2. File over the bucket limit: 413 `EntityTooLarge`.
3. AI fix A, make the bucket public: still cannot upload, and anyone downloads Bob's file by URL.
4. AI fix B, `for all using (bucket_id = 'uploads')` with no role: anon lists and downloads Bob's file and deletes it, and Alice can overwrite it.
5. Deleting rows in SQL to “free quota” does not delete the files.
6. Right fix: private bucket, per-user folder policies for `authenticated` only.

Full write-up with the copy-paste fix and a read-only check: https://patchlabs.dev/learn/lovable-supabase-storage-errors
