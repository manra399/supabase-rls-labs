import { supabase, user } from './client';

// Document vault (signed in): each user keeps files in a folder named after their id
export const upload = (file) => supabase.storage.from('documents').upload(`${user.id}/${file.name}`, file, { upsert: false });
export const myFiles = () => supabase.storage.from('documents').list(user.id);
export const open = (name) => supabase.storage.from('documents').createSignedUrl(`${user.id}/${name}`, 60);
// Avatars are shown on public profile pages
export const avatar = (id) => supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
