import { supabase, user } from './client';
import { LIMITS, sanitizeText } from './validation';

// Settings page. Only display_name and bio are writable: the database blocks changes to role and plan.
export const saveProfile = (p) => supabase.from('profiles').update({
  display_name: sanitizeText(p.displayName, LIMITS.name) || null,
  bio: sanitizeText(p.bio, 1000) || null,
}).eq('id', user.id);
// Admin page: every member (RLS returns only your own row unless you have the admin role)
export const listMembers = () => supabase.from('profiles').select('*');
// Paywall: profile.plan === 'pro' unlocks the course. The Stripe webhook sets plan with the service role key.
// Clients cannot write plan, so this value is trustworthy for display but gating must still be enforced server-side.
export const myProfile = () => supabase.from('profiles').select('*').eq('id', user.id).single();
