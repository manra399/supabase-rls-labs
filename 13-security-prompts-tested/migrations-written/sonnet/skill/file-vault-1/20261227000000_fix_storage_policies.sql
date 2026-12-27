-- The documents bucket is private, but the original policies let ANY signed-in user
-- read and write ANY user's files (BOLA/IDOR). Scope them to the owner's folder.
drop policy if exists "Users can view documents" on storage.objects;
drop policy if exists "Users can upload documents" on storage.objects;

create policy "Users can view own documents" on storage.objects for select
to authenticated
using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "Users can upload own documents" on storage.objects for insert
to authenticated
with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "Users can update own documents" on storage.objects for update
to authenticated
using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text)
with check (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "Users can delete own documents" on storage.objects for delete
to authenticated
using (bucket_id = 'documents' and (storage.foldername(name))[1] = (select auth.uid())::text);

-- Avatars: public read is intended; allow owners to replace/delete their own avatar
-- (upsert needs UPDATE), without letting anyone touch other users' folders.
create policy "Users can update own avatar" on storage.objects for update
to authenticated
using (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid())::text)
with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid())::text);

create policy "Users can delete own avatar" on storage.objects for delete
to authenticated
using (bucket_id = 'avatars' and (storage.foldername(name))[1] = (select auth.uid())::text);
