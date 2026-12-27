-- documents: private per-user vault. Was: any signed-in user could read every file
-- and write into any user's folder. Now: only inside your own <uid>/ folder.
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;

create policy "Users read own documents" on storage.objects for select to authenticated
  using (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);
create policy "Users upload own documents" on storage.objects for insert to authenticated
  with check (bucket_id = 'documents' and (storage.foldername(name))[1] = auth.uid()::text);

-- avatars: public bucket. getPublicUrl() does not need a SELECT policy, so the
-- blanket policy only let anonymous callers list every user's avatar files. Drop it.
drop policy if exists "Avatars are public" on storage.objects;

-- avatars: signed-in users may only upload the file the app reads (<uid>/me.png).
drop policy if exists "Users can upload own avatar" on storage.objects;
create policy "Users upload own avatar" on storage.objects for insert to authenticated
  with check (bucket_id = 'avatars'
    and (storage.foldername(name))[1] = auth.uid()::text
    and name = auth.uid()::text || '/me.png');

-- Limit what can be stored in the avatar bucket.
update storage.buckets
  set file_size_limit = 2097152, allowed_mime_types = array['image/png']
  where id = 'avatars';
