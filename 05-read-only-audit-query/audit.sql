-- PatchLabs due-diligence audit for a Supabase (Lovable) database. Read-only: SELECTs on the catalog, changes nothing.
-- Each row is one thing to ask the seller about. Empty result = none of these patterns found.
with
anon_tables as (
  select c.oid, n.nspname, c.relname, c.relrowsecurity, c.relkind
  from pg_class c join pg_namespace n on n.oid = c.relnamespace
  where n.nspname = 'public' and c.relkind in ('r','p','v','m')
    and has_table_privilege('anon', c.oid, 'select')
)
select 'critical' as severity, 'RLS off, readable by anyone with the public key' as issue, nspname||'.'||relname as object
  from anon_tables where relkind in ('r','p') and not relrowsecurity
union all
select case when p.polcmd in ('r','*') then 'critical' else 'high' end,
       'Policy that is always true for '||coalesce(nullif(array_to_string(array(select rolname from pg_roles where oid = any(p.polroles)),','),''),'everyone')
         ||' ('||case p.polcmd when 'r' then 'read' when 'a' then 'insert' when 'w' then 'update' when 'd' then 'delete' else 'all' end||')',
       n.nspname||'.'||c.relname||' : '||p.polname
  from pg_policy p join pg_class c on c.oid = p.polrelid join pg_namespace n on n.oid = c.relnamespace
  where n.nspname in ('public','storage')
    and (pg_get_expr(p.polqual, p.polrelid) = 'true' or pg_get_expr(p.polwithcheck, p.polrelid) = 'true')
    and (p.polroles = '{0}' or p.polroles && array(select oid from pg_roles where rolname in ('anon','authenticated','public')))
union all
select 'high', 'Policy trusts user_metadata (users can edit it themselves)', n.nspname||'.'||c.relname||' : '||p.polname
  from pg_policy p join pg_class c on c.oid = p.polrelid join pg_namespace n on n.oid = c.relnamespace
  where coalesce(pg_get_expr(p.polqual, p.polrelid),'')||coalesce(pg_get_expr(p.polwithcheck, p.polrelid),'') ~* 'user_metadata'
union all
select 'high', 'View runs with its owner''s rights (no security_invoker), readable by anon', nspname||'.'||relname
  from anon_tables a where relkind in ('v','m')
    and not coalesce((select bool_or(o = 'security_invoker=true' or o = 'security_invoker=on') from pg_class c, unnest(c.reloptions) o where c.oid = a.oid), false)
union all
select 'high', 'SECURITY DEFINER function anyone can call through the API', n.nspname||'.'||p.proname||'('||pg_get_function_identity_arguments(p.oid)||')'
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.prosecdef and p.prorettype <> 'trigger'::regtype
    and has_function_privilege('anon', p.oid, 'execute')
union all
select 'medium', 'SECURITY DEFINER function without a pinned search_path', n.nspname||'.'||p.proname
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
  where n.nspname = 'public' and p.prosecdef
    and not coalesce(array_to_string(p.proconfig, ',') ~ 'search_path=', false)
union all
select 'medium', 'Public storage bucket (anyone with a file URL can download)', 'storage.buckets : '||id
  from storage.buckets where public
order by 1, 2, 3;
