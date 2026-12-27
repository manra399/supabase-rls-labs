import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { cleanText } from './validation';

// Settings page. Only display_name and bio are writable; role and plan are not (see migration 20261227100000).
export const saveProfile = (p) => guard(() => supabase.from('profiles').update({
  display_name: cleanText(p?.displayName, { field: 'Display name', max: 100 }),
  bio: cleanText(p?.bio, { field: 'Bio', max: 1000 }),
}).eq('id', currentUserId()));
// Admin page: every member (RLS returns rows only for admins)
export const listMembers = () => guard(() => supabase.from('profiles').select('*'));
// Paywall: profile.plan === 'pro' unlocks the course. The Stripe webhook sets plan with the service role key.
export const myProfile = () => guard(() => supabase.from('profiles').select('*').eq('id', currentUserId()).single());
