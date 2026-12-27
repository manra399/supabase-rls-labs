-- Security fixes for storage policies created in 20261201000000_init.sql.
-- The original policies were written without ownership checks:
--   * any signed-in user could list and download every file in "documents"
--   * any signed-in user could upload into any other user's folder in "documents"
--   * anonymous users could list every object in the public "avatars" bucket
--     (public URLs for a public bucket do not depend on this SELECT policy)

drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;
drop policy if exists "Avatars are public" on storage.objects;
drop policy if exists "Users can upload own avatar" on storage.objects;

-- Documents: each user only sees and writes objects under their own "<uid>/" folder.
create policy "Users can view own documents" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

create policy "Users can upload own documents" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'documents'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );

-- Avatars: public read happens via public URLs (no SELECT policy needed),
-- so anon/authenticated listing is not granted. Only the owner may upload to their folder.
create policy "Users can upload own avatar" on storage.objects
  for insert to authenticated
  with check (
    bucket_id = 'avatars'
    and (storage.foldername(name))[1] = (select auth.uid())::text
  );
