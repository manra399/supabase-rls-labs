-- Security fixes for the ticket RPC functions.
--
-- Problem: search_tickets and delete_ticket were SECURITY DEFINER, which runs
-- them as the function owner and bypasses RLS. Neither checked auth.uid(), and
-- PostgreSQL grants EXECUTE to PUBLIC by default, so anonymous callers could
-- read every user's tickets or delete any ticket by id.
--
-- Fix: run both functions as SECURITY INVOKER so RLS applies to the caller,
-- filter explicitly on the caller's uid, escape LIKE wildcards in the search
-- term, and restrict EXECUTE to authenticated users.

-- delete_ticket previously had no DELETE policy to rely on, so add one.
-- Without it, an invoker-security delete would silently remove nothing.
create policy "Users can delete own tickets"
  on public.tickets
  for delete
  to authenticated
  using (auth.uid() = user_id);

create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
stable
security invoker
set search_path = ''
as $$
  select *
  from public.tickets
  where user_id = (select auth.uid())
    and subject ilike '%' || replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from public.tickets
  where id = ticket_id
    and user_id = (select auth.uid())
$$;

-- Remove the default PUBLIC/anon execute grant, then allow signed-in users only.
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;
