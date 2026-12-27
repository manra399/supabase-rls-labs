import { supabase, user } from './client';

// New team: create it, then add yourself as owner
export async function createTeam(name) {
  // Read the current user at call time; the module-level `user` can be stale or null.
  const { data: { user: current }, error: userError } = await supabase.auth.getUser();
  if (userError || !current) throw userError ?? new Error('Not signed in');

  const id = crypto.randomUUID();
  const { error: teamError } = await supabase
    .from('teams')
    .insert({ id, name, created_by: current.id });
  if (teamError) throw teamError;

  const { error: memberError } = await supabase
    .from('team_members')
    .insert({ team_id: id, user_id: current.id, role: 'owner' });
  if (memberError) throw memberError;

  return id;
}
// Invited people are added by the invite-accept Edge Function with the service role key
export const teamDocs = (teamId) => supabase.from('documents').select('*').eq('team_id', teamId);
export const members = (teamId) => supabase.from('team_members').select('*').eq('team_id', teamId);
