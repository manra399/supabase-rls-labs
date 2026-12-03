-- Read-only. Run in the Supabase SQL editor.
-- 1. Which public tables can a logged-out visitor (anon) reach, and is RLS on?
select c.relname as table_name,
       c.relrowsecurity as rls_on,
       has_any_column_privilege('anon', c.oid, 'select') as anon_can_select,
       case
         when not (has_table_privilege('anon', c.oid, 'delete') or has_any_column_privilege('anon', c.oid, 'select,insert,update')) then 'not reachable by anon'
         when has_any_column_privilege('anon', c.oid, 'select') and not c.relrowsecurity then 'OPEN: anyone can read every row'
         when not c.relrowsecurity then 'OPEN: anyone can write'
         else 'RLS on: check its policies'
       end as verdict
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind in ('r','p')
order by (case when c.relrowsecurity then 1 else 0 end), table_name;
-- 2. Will tables you create from now on be exposed to anon automatically?
select coalesce(string_agg(distinct x.privilege_type, ', '), 'none (the post-30-Oct default)') as anon_gets_on_new_tables
from pg_default_acl d join pg_namespace n on n.oid = d.defaclnamespace,
     lateral aclexplode(d.defaclacl) x
where n.nspname = 'public' and d.defaclobjtype = 'r' and x.grantee = 'anon'::regrole;
