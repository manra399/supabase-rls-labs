-- Tighten access on public.tickets and its RPCs.

-- The app never updates tickets: remove the update path entirely
-- (the old policy had no WITH CHECK, so owners could reassign user_id).
drop policy "Users can update own tickets" on public.tickets;

-- Deleting is done through delete_ticket(); allow owners to delete their own rows only.
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated using (auth.uid() = user_id);

-- Table privileges: nothing for anon, minimal for signed-in users.
revoke all on public.tickets from anon, authenticated, public;
grant select, delete on public.tickets to authenticated;
-- id and created_at are server-generated; clients may not set them.
grant insert (user_id, email, subject, body) on public.tickets to authenticated;

-- Functions: run as the caller so RLS applies (they were SECURITY DEFINER and
-- exposed / deleted every user's tickets).
create or replace function public.search_tickets(q text)
returns setof public.tickets language sql security invoker set search_path = '' as $$
  select * from public.tickets
  where user_id = auth.uid() and subject ilike '%' || q || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void language sql security invoker set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;

revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;
