with vec_tables as (
  select distinct c.relname, c.relrowsecurity
  from pg_attribute a
  join pg_class c on c.oid = a.attrelid
  join pg_namespace n on n.oid = c.relnamespace
  join pg_type t on t.oid = a.atttypid
  where n.nspname = 'public' and t.typname in ('vector', 'halfvec', 'sparsevec') and a.attnum > 0
)
select v.relname as table_name,
       v.relrowsecurity as rls_on,
       (select count(*) from pg_policies p where p.schemaname = 'public' and p.tablename = v.relname) as policies,
       p.proname as function_name,
       p.prosecdef as runs_as_owner,
       has_function_privilege('anon', p.oid, 'execute') as anon_can_call
from vec_tables v
left join pg_proc p on p.pronamespace = 'public'::regnamespace
                   and p.prosrc ilike '%' || v.relname || '%'
order by v.relname, p.proname;
