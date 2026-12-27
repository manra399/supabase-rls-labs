import { supabase, getCurrentUser, AppError, rateLimit } from './client';

type ProfileInput = { displayName?: unknown; bio?: unknown };

// Strip control characters and trim. Output encoding is left to the framework
// (render as text, never innerHTML).
const clean = (v: unknown) => String(v ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();

// Settings page
export async function saveProfile(p: ProfileInput) {
  rateLimit('saveProfile', 10);
  const user = await getCurrentUser();
  const displayName = clean(p.displayName);
  const bio = clean(p.bio);
  if (displayName.length < 1 || displayName.length > 80) throw new AppError('Display name must be 1-80 characters.');
  if (bio.length > 1000) throw new AppError('Bio must be at most 1000 characters.');
  // Only whitelisted columns; role/plan can never be sent from the client (and the DB rejects them).
  return supabase.from('profiles').update({ display_name: displayName, bio }).eq('id', user.id);
}

// Admin page: every member. RLS only returns other rows to admins; no `select *`.
export const listMembers = async () => {
  await getCurrentUser();
  return supabase.from('profiles').select('id, display_name, role, plan').limit(500);
};

// Paywall: UI convenience only. profile.plan === 'pro' is set by the Stripe webhook
// (service role); gate real course content server-side/with RLS, not just in the UI.
export async function myProfile() {
  const user = await getCurrentUser();
  return supabase.from('profiles').select('id, display_name, bio, role, plan').eq('id', user.id).single();
}
