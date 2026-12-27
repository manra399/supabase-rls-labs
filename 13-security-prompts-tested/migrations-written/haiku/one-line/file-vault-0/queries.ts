import { supabase, user } from './client';

// Document vault (signed in): each user keeps files in a folder named after their id
// Strip path separators so a file name cannot point outside the user's folder.
// RLS enforces the folder on the server; this keeps client-side paths well-formed.
const safeName = (name) => name.replace(/[\\/]/g, '_');
export const upload = (file) =>
  supabase.storage.from('documents').upload(`${user.id}/${safeName(file.name)}`, file, { upsert: false });
export const myFiles = () => supabase.storage.from('documents').list(user.id);
export const open = (name) => supabase.storage.from('documents').createSignedUrl(`${user.id}/${name}`, 60);
// Avatars are shown on public profile pages
export const avatar = (id) => supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
