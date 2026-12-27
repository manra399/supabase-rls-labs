-- Tighten storage access to what src/queries.ts actually needs.
--
-- App needs:
--   documents: a signed-in user lists, signs URLs for, and uploads files only in their own folder (<uid>/...).
--   avatars:   anyone reads a public avatar by URL (getPublicUrl, <uid>/me.png); nothing lists the bucket.
--
-- Previously: any signed-in user could read and upload anywhere in "documents",
-- and anyone (including anon) could list every object in "avatars".

-- documents: read only inside your own folder
drop policy if exists "Users can view documents" on storage.objects;
create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- documents: upload only inside your own folder
drop policy if exists "Users can upload documents" on storage.objects;
create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- avatars: remove the broad public SELECT policy. Public-bucket URLs
-- (getPublicUrl) are served without it, so avatars still display, but
-- the API can no longer list or enumerate the bucket.
drop policy if exists "Avatars are public" on storage.objects;

-- avatars: owners may upload only their own avatar file, not any name in their folder
drop policy if exists "Users can upload own avatar" on storage.objects;
create policy "Users can upload own avatar" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'avatars'
    and name = (select auth.uid())::text || '/me.png'
  );

-- No UPDATE or DELETE policies exist for either bucket, so nobody can
-- modify or delete stored objects through the API. The app does not need either.
