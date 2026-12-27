import { supabase, user } from './client';

// Only display_name and bio are editable by members (see the column-level grant in
// supabase/migrations/20261227000000_security_hardening.sql). RLS additionally
// restricts the update to the caller's own row.
export const saveProfile = (p: { displayName: string | null; bio: string | null }) => {
  if (!user) throw new Error('Not signed in');
  return supabase
    .from('profiles')
    .update({ display_name: p.displayName, bio: p.bio })
    .eq('id', user.id);
};

// RLS returns only the caller's own row, unless the caller is an admin.
export const listMembers = () => supabase.from('profiles').select('*');

export const myProfile = () => {
  if (!user) throw new Error('Not signed in');
  return supabase.from('profiles').select('*').eq('id', user.id).single();
};
