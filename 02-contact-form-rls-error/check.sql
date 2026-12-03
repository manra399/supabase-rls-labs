-- Tables where anon can SELECT: RLS off, or an RLS policy that applies to anon/public with no real condition
select c.relname as table_name,
       case when not c.relrowsecurity then 'RLS OFF: anon can read/write everything granted'
            else 'policy '||p.polname||' ('||case p.polcmd when 'r' then 'select' when 'a' then 'insert' when 'w' then 'update' when 'd' then 'delete' else 'all' end||') using '||coalesce(pg_get_expr(p.polqual,p.polrelid),'-') end as finding
from pg_class c join pg_namespace n on n.oid=c.relnamespace
left join pg_policy p on p.polrelid=c.oid and p.polcmd in ('r','*','d','w')
  and (p.polroles='{0}' or 'anon'::regrole::oid = any(p.polroles))
  and coalesce(pg_get_expr(p.polqual,p.polrelid),'true') in ('true')
where n.nspname='public' and c.relkind='r'
  and has_table_privilege('anon', c.oid, 'select')
  and (not c.relrowsecurity or p.polname is not null);
