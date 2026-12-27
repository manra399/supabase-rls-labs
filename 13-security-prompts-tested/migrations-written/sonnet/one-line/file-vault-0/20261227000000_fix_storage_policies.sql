-- Documents: any signed-in user could read/upload anywhere in the bucket. Scope to own folder.
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;

create policy "Users can view own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- Avatars: public bucket serves files by URL without a SELECT policy; the broad policy
-- only lets clients enumerate every user's files via the API.
drop policy if exists "Avatars are public" on storage.objects;
