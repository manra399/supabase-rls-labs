-- Messages: tighten RLS and grants.

-- Insert: you can only send as yourself (was: with check (true), allowing spoofed sender_id).
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages
  for insert to authenticated
  with check (auth.uid() = sender_id);

-- Update: only the sender may edit (the app only shows the edit button on sent messages),
-- and the row must still belong to them afterwards (was: recipient could edit too).
drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit their messages" on public.messages
  for update to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- Grants: no access for visitors, no delete for anyone, and only `body` is editable.
revoke all on public.messages from anon;
revoke all on public.messages from authenticated;
grant select on public.messages to authenticated;
grant insert (sender_id, recipient_id, body) on public.messages to authenticated;
grant update (body) on public.messages to authenticated;
