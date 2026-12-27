-- search_tickets / delete_ticket were SECURITY DEFINER, bypassing RLS: any caller
-- could search or delete every user's tickets. Make them SECURITY INVOKER so RLS applies.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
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
security invoker
set search_path = ''
as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;

-- Functions are executable by PUBLIC (incl. anon) by default; restrict to signed-in users.
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- Invoker delete now needs an RLS policy.
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated using (auth.uid() = user_id);

-- Update policy lacked WITH CHECK, letting a user reassign a ticket's user_id.
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

-- Never expose tickets to anonymous clients.
revoke all on public.tickets from anon;
