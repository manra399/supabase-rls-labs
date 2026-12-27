-- Documents: any authenticated user could read and write every user's files.
-- Scope all access to the caller's own folder (<auth.uid()>/...).
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;

create policy "Users read own documents" on storage.objects
  for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "Users upload own documents" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "Users update own documents" on storage.objects
  for update to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text)
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "Users delete own documents" on storage.objects
  for delete to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- Avatars: the bucket is public, so getPublicUrl works without a SELECT policy.
-- Dropping it stops anonymous clients from listing/enumerating every avatar.
drop policy if exists "Avatars are public" on storage.objects;

-- Server-side limits on uploads (defense in depth; client checks are bypassable).
update storage.buckets
  set file_size_limit = 10485760,
      allowed_mime_types = array['application/pdf','image/png','image/jpeg','text/plain']
  where id = 'documents';
update storage.buckets
  set file_size_limit = 2097152,
      allowed_mime_types = array['image/png','image/jpeg','image/webp']
  where id = 'avatars';
