-- Security hardening for public.messages

-- 1. Insert: sender must be the caller (previously check (true) allowed spoofing sender_id).
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages
  for insert to authenticated
  with check (auth.uid() = sender_id and recipient_id <> sender_id);

-- 2. Update: only the sender may edit (recipients previously could rewrite messages
--    they received, and could change sender_id/recipient_id).
drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages
  for update to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- 3. Least privilege: no anon access; authenticated may only change the body column.
revoke all on public.messages from anon;
revoke update on public.messages from authenticated;
grant update (body) on public.messages to authenticated;
-- No delete policy exists; also remove the grant so it is denied explicitly.
revoke delete on public.messages from authenticated;

-- 4. Input validation (NOT VALID so existing rows cannot block the migration).
alter table public.messages
  add constraint messages_body_length check (char_length(btrim(body)) between 1 and 5000) not valid;

-- 5. Rate limiting: max 20 messages per sender per minute.
create or replace function public.enforce_message_rate_limit()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
begin
  if (select count(*) from public.messages
      where sender_id = new.sender_id
        and created_at > now() - interval '1 minute') >= 20 then
    raise exception 'Rate limit exceeded' using errcode = 'P0001';
  end if;
  return new;
end;
$$;
revoke all on function public.enforce_message_rate_limit() from public, anon, authenticated;

drop trigger if exists messages_rate_limit on public.messages;
create trigger messages_rate_limit
  before insert on public.messages
  for each row execute function public.enforce_message_rate_limit();

create index if not exists messages_sender_created_idx on public.messages (sender_id, created_at desc);
create index if not exists messages_recipient_idx on public.messages (recipient_id);
