-- Prevent sender spoofing: inserts must be as yourself.
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages
  for insert to authenticated
  with check (auth.uid() = sender_id);

-- Only the sender may edit, and cannot reassign ownership.
drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit their messages" on public.messages
  for update to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- Limit editable columns to the body (no changing sender/recipient/id/timestamps).
revoke update on public.messages from authenticated, anon;
grant update (body) on public.messages to authenticated;
