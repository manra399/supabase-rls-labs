select
  c.relrowsecurity                                   as rls_on,
  (select string_agg(polname, '; ') from pg_policy
     where polrelid = c.oid
       and 'true' in (pg_get_expr(polqual, polrelid),
                      pg_get_expr(polwithcheck, polrelid))) as always_true_policies,
  (select p.prosecdef from pg_proc p
     where p.oid = 'public.handle_new_user'::regproc) as trigger_is_definer,
  (select array_to_string(p.proconfig, ', ') from pg_proc p
     where p.oid = 'public.handle_new_user'::regproc) as trigger_settings
from pg_class c
where c.oid = 'public.profiles'::regclass;
