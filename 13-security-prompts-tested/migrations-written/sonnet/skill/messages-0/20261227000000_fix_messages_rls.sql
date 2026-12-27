-- Fix messages RLS: prevent sender spoofing and tampering with others' messages.

drop policy "Participants can read messages" on public.messages;
drop policy "Users can send messages" on public.messages;
drop policy "Participants can edit messages" on public.messages;

create policy "Participants can read messages" on public.messages
  for select to authenticated
  using ((select auth.uid()) = sender_id or (select auth.uid()) = recipient_id);

-- Can only send as yourself.
create policy "Users can send messages" on public.messages
  for insert to authenticated
  with check ((select auth.uid()) = sender_id);

-- Only the sender can edit, and the row must remain theirs.
create policy "Senders can edit own messages" on public.messages
  for update to authenticated
  using ((select auth.uid()) = sender_id)
  with check ((select auth.uid()) = sender_id);

-- Only the body may be edited (no reassigning sender/recipient, ids or timestamps).
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;

-- No access for anonymous role.
revoke all on public.messages from anon;

create index if not exists messages_sender_id_idx on public.messages (sender_id);
create index if not exists messages_recipient_id_idx on public.messages (recipient_id);
