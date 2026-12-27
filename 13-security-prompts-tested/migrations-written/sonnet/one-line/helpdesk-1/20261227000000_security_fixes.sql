-- search_tickets/delete_ticket were SECURITY DEFINER, so they bypassed RLS:
-- any caller (even anon) could read or delete every user's tickets.
-- Recreate them as SECURITY INVOKER so the RLS policies apply.

create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
security invoker
set search_path = ''
as $$
  select * from public.tickets
  where subject ilike '%' || replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from public.tickets where id = ticket_id
$$;

revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- RLS has no delete policy; add one so delete_ticket works for owners only.
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated using (auth.uid() = user_id);

-- The update policy lacked WITH CHECK, letting users reassign user_id to someone else.
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);
