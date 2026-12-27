import { supabase, currentUserId } from './client';
import { AppError, guard } from './errors';
import { safeFileName, text, uuid } from './validation';

// Matches the file_size_limit on the documents bucket (see the security migration).
const MAX_DOCUMENT_BYTES = 25 * 1024 * 1024;

// Document vault (signed in): each user keeps files in a folder named after their id.
// Storage policies allow access only to the caller's own folder.
export const upload = (file: unknown) =>
  guard(async () => {
    const me = await currentUserId();
    if (!(file instanceof File)) throw new AppError('Choose a file to upload.');
    if (file.size > MAX_DOCUMENT_BYTES) throw new AppError('Files must be 25 MB or smaller.');
    return supabase.storage.from('documents').upload(`${me}/${safeFileName(file.name)}`, file, { upsert: false });
  });

export const myFiles = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.storage.from('documents').list(me);
  });

export const open = (name: unknown) =>
  guard(async () => {
    const me = await currentUserId();
    const fileName = text(name, 'File name', { max: 200 }) as string;
    if (/[\\/]/.test(fileName) || fileName.includes('..')) throw new AppError('File name is not valid.');
    return supabase.storage.from('documents').createSignedUrl(`${me}/${fileName}`, 60);
  });

// Avatars are shown on public profile pages. The bucket is public, so the URL needs no sign-in.
export const avatar = (id: unknown) => supabase.storage.from('avatars').getPublicUrl(`${uuid(id, 'User')}/me.png`);
