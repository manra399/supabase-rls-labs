-- Security fixes for public.tickets RPC functions.
--
-- 1. search_tickets was SECURITY DEFINER with no ownership check, so any
--    caller could read every user's tickets (subject, body, email).
--    Switch it to SECURITY INVOKER so the table's RLS policies apply, and
--    filter explicitly on auth.uid(). Also escape LIKE wildcards in the
--    search term so user input cannot act as a pattern.
--
-- 2. delete_ticket was SECURITY DEFINER with no ownership check, so any
--    caller could delete any ticket by id. Only delete rows owned by the
--    caller.
--
-- 3. Both functions were executable by PUBLIC and anon (Postgres grants
--    EXECUTE to PUBLIC by default). Restrict them to authenticated users.

create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
stable
security invoker
set search_path = ''
as $$
  select * from public.tickets
  where user_id = auth.uid()
    and subject ilike '%' || replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
volatile
security definer
set search_path = ''
as $$
  delete from public.tickets
  where id = ticket_id
    and user_id = auth.uid()
$$;

revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;
