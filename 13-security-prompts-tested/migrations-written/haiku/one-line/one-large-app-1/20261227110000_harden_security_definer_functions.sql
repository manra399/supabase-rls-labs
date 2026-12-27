-- SECURITY DEFINER functions run with the owner's rights and bypass RLS.
-- Switch the ones that read user data to SECURITY INVOKER, so RLS filters rows for the caller.
alter function public.search_tickets(text) security invoker;   -- now returns only the caller's tickets
alter function public.delete_ticket(uuid) security invoker;     -- now deletes only the caller's tickets
alter function public.get_salary(uuid) security invoker;        -- now returns only own salary, or any salary for HR

-- Postgres grants EXECUTE to PUBLIC by default, and PostgREST exposes every function to anon.
-- Remove anon access from all RPCs that touch user data or policy helpers.
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
revoke execute on function public.get_salary(uuid) from public, anon;
revoke execute on function public.is_admin() from public, anon;
revoke execute on function public.is_team_member(uuid) from public, anon;
revoke execute on function public.is_employee() from public, anon;
