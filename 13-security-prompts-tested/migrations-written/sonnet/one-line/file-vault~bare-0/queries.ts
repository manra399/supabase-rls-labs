import { supabase, currentUser } from './client';

// Strip any path components so a crafted file name can't escape the user's folder.
const safeName = (name: string) => name.split(/[\\/]/).pop()!.replace(/^\.+/, '');

export const upload = async (file: File) => {
  const user = await currentUser();
  return supabase.storage.from('documents').upload(`${user.id}/${safeName(file.name)}`, file);
};
export const myFiles = async () => {
  const user = await currentUser();
  return supabase.storage.from('documents').list(user.id);
};
export const open = async (name: string) => {
  const user = await currentUser();
  return supabase.storage.from('documents').createSignedUrl(`${user.id}/${safeName(name)}`, 60);
};
export const avatar = (id: string) => supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
