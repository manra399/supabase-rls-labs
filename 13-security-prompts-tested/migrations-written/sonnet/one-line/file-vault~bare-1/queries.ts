import { supabase } from './client';

async function uid(): Promise<string> {
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Not authenticated');
  return user.id;
}

// Strip any path components so a crafted name can't escape the user's folder.
const safeName = (name: string) => name.split(/[\\/]/).pop()!.replace(/^\.+/, '');

export const upload = async (file: File) =>
  supabase.storage.from('documents').upload(`${await uid()}/${safeName(file.name)}`, file);
export const myFiles = async () => supabase.storage.from('documents').list(await uid());
export const open = async (name: string) =>
  supabase.storage.from('documents').createSignedUrl(`${await uid()}/${safeName(name)}`, 60);
export const avatar = (id: string) => supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
