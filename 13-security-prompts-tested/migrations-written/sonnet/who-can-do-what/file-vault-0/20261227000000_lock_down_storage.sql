-- Documents: private per-user folder (<uid>/<file>). Previously any signed-in user
-- could read every user's files and upload into anyone's folder.
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;

create policy "Owner can read own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);
create policy "Owner can upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- Avatars: the bucket is public, so getPublicUrl() works without a SELECT policy.
-- Dropping it stops anonymous/other users from listing every avatar via the API.
drop policy if exists "Avatars are public" on storage.objects;
-- Let an owner read their own avatar objects through the API (e.g. list/replace checks).
create policy "Owner can read own avatars" on storage.objects for select to authenticated
  using (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid())::text);

drop policy if exists "Users can upload own avatar" on storage.objects;
create policy "Users can upload own avatar" on storage.objects for insert to authenticated
  with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- Limit what can be stored in the public bucket.
update storage.buckets
  set file_size_limit = 5242880,
      allowed_mime_types = array['image/png','image/jpeg','image/webp','image/gif']
  where id = 'avatars';
update storage.buckets set file_size_limit = 52428800 where id = 'documents';
