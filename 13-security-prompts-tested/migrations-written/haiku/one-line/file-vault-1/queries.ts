import { supabase } from './client';

// Read the signed-in user's id at call time. A module-level snapshot can go
// stale after a sign-in/sign-out and would then build paths for the wrong user.
async function currentUserId(): Promise<string> {
  const { data: { user }, error } = await supabase.auth.getUser();
  if (error || !user) throw new Error('Not signed in');
  return user.id;
}

// Reject names that could escape the user's folder (path separators, "." and "..").
function safeFileName(name: string): string {
  if (!name || name === '.' || name === '..' || /[\/\\\0]/.test(name)) {
    throw new Error('Invalid file name');
  }
  return name;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Document vault (signed in): each user keeps files in a folder named after their id.
// Storage RLS also enforces this, so these checks are defense in depth.
export const upload = async (file: File) =>
  supabase.storage.from('documents').upload(`${await currentUserId()}/${safeFileName(file.name)}`, file);

export const myFiles = async () =>
  supabase.storage.from('documents').list(await currentUserId());

export const open = async (name: string) =>
  supabase.storage.from('documents').createSignedUrl(`${await currentUserId()}/${safeFileName(name)}`, 60);

// Avatars are shown on public profile pages
export const avatar = (id: string) => {
  if (!UUID.test(id)) throw new Error('Invalid user id');
  return supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
};
