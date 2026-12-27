-- Security fixes for public.messages.
-- The original migration (20261201000000_init.sql) is already applied, so these
-- changes are made as a new migration.

-- 1. Users may only send messages as themselves.
--    Previously `with check (true)` let any authenticated user insert a message
--    with any sender_id (impersonation).
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages"
  on public.messages
  for insert
  to authenticated
  with check (auth.uid() = sender_id);

-- 2. Only the sender may edit a message.
--    Previously recipients could also update the body of messages sent to them,
--    which the UI never exposes. The WITH CHECK keeps the row owned by the sender.
drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit their messages"
  on public.messages
  for update
  to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- 3. sender_id and recipient_id are immutable after insert.
--    Prevents a sender from reassigning an existing message to a different recipient.
create or replace function public.messages_lock_participants()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.sender_id is distinct from old.sender_id
     or new.recipient_id is distinct from old.recipient_id then
    raise exception 'sender_id and recipient_id cannot be changed';
  end if;
  return new;
end;
$$;

drop trigger if exists messages_lock_participants on public.messages;
create trigger messages_lock_participants
  before update on public.messages
  for each row
  execute function public.messages_lock_participants();

-- The function is only used by the trigger; don't expose it over the API.
revoke all on function public.messages_lock_participants() from public, anon, authenticated;
