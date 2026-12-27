import { supabase, user } from './client';

// Strip path separators/odd characters so a file name can't escape the user's folder
const safeName = (n: string) => n.replace(/[\\/]/g, '_').replace(/[^\w.\- ]/g, '_').slice(0, 120);

// Document vault (signed in): each user keeps files in a folder named after their id (enforced by storage RLS)
export const upload = (file) => {
  if (file.size > 10 * 1024 * 1024) throw new Error('File is too large.');
  return supabase.storage.from('documents').upload(`${user.id}/${safeName(file.name)}`, file);
};
export const myFiles = () => supabase.storage.from('documents').list(user.id);
export const open = (name) => supabase.storage.from('documents').createSignedUrl(`${user.id}/${safeName(name)}`, 60);
// Avatars are shown on public profile pages
export const avatar = (id) => supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
