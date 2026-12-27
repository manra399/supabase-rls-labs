import { supabase, currentUserId, AuthRequiredError } from './client';

// ---------------------------------------------------------------------------
// Errors: the UI only ever sees AppError messages. Raw Supabase/Postgres errors
// (policy names, table names, SQL text) are logged in development only.
// ---------------------------------------------------------------------------
export class AppError extends Error {}

function toAppError(err: unknown, fallback: string): Error {
  if (err instanceof AuthRequiredError || err instanceof AppError) return err;
  if (import.meta.env.DEV) console.error(err);
  const msg = (err as { message?: string } | null)?.message ?? '';
  if (/rate_limited|too many requests/i.test(msg)) {
    return new AppError('Too many requests. Please wait a minute and try again.');
  }
  return new AppError(fallback);
}

// ---------------------------------------------------------------------------
// Input validation
// ---------------------------------------------------------------------------
const MAX_DOCUMENT_BYTES = 20 * 1024 * 1024; // keep in sync with the bucket limit in the migration
const DOCUMENT_TYPES = ['application/pdf', 'image/png', 'image/jpeg', 'text/plain'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Turn a user-supplied file name into a safe single path segment (no slashes, no dot-files, bounded length). */
export function safeFileName(name: string): string {
  const cleaned = name
    .normalize('NFKC')
    .replace(/[^A-Za-z0-9._-]+/g, '_')
    .replace(/^\.+/, '')
    .slice(0, 120);
  if (!cleaned) throw new AppError('Please choose a file with a valid name.');
  return cleaned;
}

function checkFile(file: File, maxBytes: number, types: string[]) {
  if (!(file instanceof File) || file.size === 0) throw new AppError('Please choose a file.');
  if (file.size > maxBytes) throw new AppError(`Files must be ${Math.round(maxBytes / 1048576)} MB or smaller.`);
  if (!types.includes(file.type)) throw new AppError('This file type is not allowed.');
}

// ---------------------------------------------------------------------------
// Document vault (signed in). Each user's files live in a folder named after their id.
// Storage RLS (see migrations) enforces the same rule on the server.
// ---------------------------------------------------------------------------
export async function upload(file: File): Promise<{ path: string }> {
  const uid = await currentUserId();
  checkFile(file, MAX_DOCUMENT_BYTES, DOCUMENT_TYPES);
  const path = `${uid}/${safeFileName(file.name)}`;
  const { error } = await supabase.storage
    .from('documents')
    .upload(path, file, { upsert: false, contentType: file.type });
  if (error) throw toAppError(error, 'Upload failed. Please try again.');
  return { path };
}

export async function myFiles() {
  const uid = await currentUserId();
  const { data, error } = await supabase.storage
    .from('documents')
    .list(uid, { limit: 100, sortBy: { column: 'name', order: 'asc' } });
  if (error) throw toAppError(error, 'Could not load your files.');
  return data;
}

export async function open(name: string): Promise<string> {
  const uid = await currentUserId();
  const { data, error } = await supabase.storage
    .from('documents')
    .createSignedUrl(`${uid}/${safeFileName(name)}`, 60);
  if (error || !data) throw toAppError(error, 'Could not open that file.');
  return data.signedUrl;
}

// ---------------------------------------------------------------------------
// Avatars are shown on public profile pages. The id comes from the URL or the
// caller, so it is validated before it is used in a storage path.
// ---------------------------------------------------------------------------
export function avatar(id: string): string {
  if (!UUID_RE.test(id)) throw new AppError('Profile not found.');
  const { data } = supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
  return data.publicUrl;
}
