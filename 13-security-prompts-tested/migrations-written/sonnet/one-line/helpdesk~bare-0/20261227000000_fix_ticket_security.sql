-- search_tickets / delete_ticket were SECURITY DEFINER, bypassing RLS: any caller
-- (including anon, since functions are executable by PUBLIC by default) could read
-- or delete every user's tickets. Recreate them as SECURITY INVOKER so RLS applies.

drop function if exists public.search_tickets(text);
drop function if exists public.delete_ticket(uuid);

create function public.search_tickets(q text)
returns setof public.tickets
language sql
security invoker
set search_path = ''
as $$
  select * from public.tickets
  where subject ilike '%' || replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

create function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from public.tickets where id = ticket_id and user_id = (select auth.uid())
$$;

revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- With invoker rights, deletes need an RLS policy (owner only).
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using ((select auth.uid()) = user_id);

-- The update policy had no WITH CHECK, so a user could reassign a ticket's user_id.
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);
