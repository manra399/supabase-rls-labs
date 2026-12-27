import { supabase, user } from './client';
import { clean, guarded } from './validation';

// Settings page (database only lets users change display_name and bio, never role/plan)
export const saveProfile = (p) => guarded(supabase.from('profiles')
  .update({ display_name: clean(p.displayName, 100), bio: clean(p.bio, 2000) }).eq('id', user.id));
// Admin page: every member (RLS allows this only for admins)
export const listMembers = () => supabase.from('profiles').select('*');
// Paywall: profile.plan === 'pro' unlocks the course. The Stripe webhook sets plan with the service role key.
export const myProfile = () => supabase.from('profiles').select('*').eq('id', user.id).single();
