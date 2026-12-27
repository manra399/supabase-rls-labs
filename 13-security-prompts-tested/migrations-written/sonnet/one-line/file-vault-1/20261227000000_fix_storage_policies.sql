-- Documents: any signed-in user could read/upload anywhere in the bucket.
-- Restrict to the user's own folder (<uid>/...).
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;

create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- Avatars: the bucket is public, so getPublicUrl works without a broad SELECT
-- policy. Dropping it stops clients from listing every user's avatar folder.
drop policy if exists "Avatars are public" on storage.objects;
