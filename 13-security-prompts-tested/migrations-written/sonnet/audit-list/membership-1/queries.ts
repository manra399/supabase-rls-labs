import { supabase, requireUser } from './client';

// Generic message: never surface raw database/driver errors to users.
function safe<T>(res: { data: T; error: unknown }): T {
  if (res.error) {
    console.error('request failed'); // no details logged to the console in production
    throw new Error('Something went wrong. Please try again.');
  }
  return res.data;
}

// Client-side rate limit (UX guard only; real limits are enforced by Supabase/API gateway).
const lastCall: Record<string, number> = {};
function throttle(name: string, ms: number) {
  const now = Date.now();
  if (lastCall[name] && now - lastCall[name] < ms) throw new Error('Too many requests. Please wait.');
  lastCall[name] = now;
}

// Strip control characters and trim.
const clean = (s: unknown, max: number) =>
  String(s ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, max);

// Settings page. Only display_name and bio are writable (enforced by DB column privileges too).
export async function saveProfile(p: { displayName?: string; bio?: string }) {
  throttle('saveProfile', 2000);
  const user = await requireUser();
  const displayName = clean(p?.displayName, 80);
  if (!displayName) throw new Error('Display name is required.');
  return safe(
    await supabase
      .from('profiles')
      .update({ display_name: displayName, bio: clean(p?.bio, 1000) })
      .eq('id', user.id),
  );
}

// Admin page: every member. RLS only returns other users' rows to admins.
export async function listMembers() {
  await requireUser();
  return safe(await supabase.from('profiles').select('id, display_name, role, plan').limit(500));
}

// Paywall: profile.plan === 'pro' unlocks the course. The Stripe webhook sets plan with the
// service role key (server-side only). Client checks are UX only; enforce access server-side/RLS.
export async function myProfile() {
  const user = await requireUser();
  return safe(
    await supabase.from('profiles').select('id, display_name, bio, role, plan').eq('id', user.id).single(),
  );
}
