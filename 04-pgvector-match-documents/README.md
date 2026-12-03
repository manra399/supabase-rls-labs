# AI document search (pgvector `match_documents`) leaks across users

Stack: Postgres 17 + pgvector 0.8.7 + PostgREST v12.2.12. Run: `lab.sh, hnsw-probe.sh, check-query-test.sh`. Output we got: `lab-output*.txt`.

What it reproduces:

1. Template as shipped (RLS off): anon reads every chunk and can insert a poisoned chunk that Alice's next search returns first.
2. RLS on, no policy: search returns nothing (“my chatbot knows nothing”).
3. AI fix A, mark `match_documents` SECURITY DEFINER: Alice and anon get Bob's chunks. AI fix B, `using (true)`: same.
4. Tenant guard only in the browser's metadata filter, and an Edge Function holding `service_role` that passes the filter through: both leak.
5. Fix: owner-only policies, SECURITY INVOKER function, no anon execute. HNSW probe: with the index forced, owner-only RLS returned 0 of 3 rows until `hnsw.iterative_scan = relaxed_order`.

Full write-up with the copy-paste fix and a read-only check: https://patchlabs.dev/learn/supabase-pgvector-rag-leaks

## Lab notes

For the guide https://patchlabs.dev/learn/supabase-pgvector-rag-leaks. Synthetic data only; no real app touched.

- `lab.sh` -> `lab-output.txt`: Postgres 17 + pgvector 0.8.7 (pgvector/pgvector:pg17) + PostgREST v12.2.12, Supabase default grants, the Supabase/LangChain `match_documents` template. Sections 1-7: RLS off (anon reads + anon writes a poisoned chunk that Alice's next search returns first), RLS on/no policy (empty), security definer (Alice and anon get Bob's chunks), using(true), client-side metadata filter, service_role edge path, and the fix (owner-only policies, invoker, revoke anon: Alice own only, anon 401, cross-owner insert 403). Section 8 did NOT reproduce the HNSW under-return via PostgREST (planner/plan choice; the `show hnsw.ef_search` line errors because the GUC is not loaded in that session) - see the probe.
- `hnsw-probe.sh` -> `hnsw-probe-output.txt`: 20,000 Bob rows, 3 Alice rows, HNSW index, RLS owner filter. With the index forced: 0 rows ("Rows Removed by Filter: 40"); with `hnsw.iterative_scan = relaxed_order`: 3 rows. Left to itself on this table the planner picks a seq scan (3 rows), which is why the bug appears only once the index is chosen.
- `check-query-test.sh` -> `check-query-output.txt`: the guide's read-only check query in three states (template, RLS+definer, after the guide's fix migration applied verbatim).
