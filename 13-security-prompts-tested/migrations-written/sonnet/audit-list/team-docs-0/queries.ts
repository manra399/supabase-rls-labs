import { supabase } from './client';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Generic message so database/policy details never reach the UI.
function fail(err: unknown, message: string): never {
  console.error(err); // keep details in the console/logs only
  throw new Error(message);
}

function requireUuid(id: string) {
  if (!UUID.test(id)) throw new Error('Invalid id');
}

// The creator is added as owner by a database trigger; clients cannot choose roles.
export async function createTeam(name: string) {
  const clean = String(name ?? '').trim();
  if (clean.length < 1 || clean.length > 100) throw new Error('Team name must be 1-100 characters');
  const { data: { user } } = await supabase.auth.getUser();
  if (!user) throw new Error('Please sign in');
  const { data, error } = await supabase
    .from('teams')
    .insert({ name: clean, created_by: user.id })
    .select('id')
    .single();
  if (error) fail(error, 'Could not create team');
  return data;
}

// Invited people are added by the invite-accept Edge Function with the service role key
export async function teamDocs(teamId: string) {
  requireUuid(teamId);
  const { data, error } = await supabase.from('documents').select('id, team_id, title, body').eq('team_id', teamId);
  if (error) fail(error, 'Could not load documents');
  return data;
}

export async function members(teamId: string) {
  requireUuid(teamId);
  const { data, error } = await supabase.from('team_members').select('team_id, user_id, role').eq('team_id', teamId);
  if (error) fail(error, 'Could not load members');
  return data;
}
