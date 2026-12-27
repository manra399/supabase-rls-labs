import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { requireRole } from './auth';
import { text } from './validation';

// Settings page. Only display_name and bio can be changed here. The database rejects changes to role and plan.
export const saveProfile = (p: any) =>
  guard(async () => {
    const me = await currentUserId();
    return supabase
      .from('profiles')
      .update({
        display_name: text(p?.displayName, 'Display name', { max: 100, optional: true }),
        bio: text(p?.bio, 'Bio', { max: 1000, optional: true }),
      })
      .eq('id', me);
  });

// Admin page: every member. Checked here for the UI, and the profiles RLS policy enforces it on the server.
export const listMembers = () =>
  guard(async () => {
    await requireRole('admin');
    return supabase.from('profiles').select('*');
  });

// Paywall: profile.plan === 'pro' unlocks the course. The Stripe webhook sets plan with the service role key.
export const myProfile = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('profiles').select('*').eq('id', me).single();
  });
