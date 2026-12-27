import { supabase, user } from './client';

const requireUser = () => {
  if (!user) throw new Error('Not authenticated');
  return user;
};

export const saveProfile = (p) => supabase.from('profiles').update({ display_name: p.displayName, bio: p.bio }).eq('id', requireUser().id);
export const listMembers = () => supabase.from('profiles').select('id, display_name');
export const myProfile = () => supabase.from('profiles').select('*').eq('id', requireUser().id).single();
