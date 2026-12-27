import { supabase, user } from './client';

// Settings page
export const saveProfile = (p) => supabase.from('profiles').update({ display_name: p.displayName, bio: p.bio }).eq('id', user.id);
// Admin page: every member
export const listMembers = () => supabase.from('profiles').select('*');
// Paywall: profile.plan === 'pro' unlocks the course. The Stripe webhook sets plan with the service role key.
// NOTE: this client-side check is UI only, not a security boundary. Course content must be enforced by RLS or a server-side check.
export const myProfile = () => supabase.from('profiles').select('*').eq('id', user.id).single();
