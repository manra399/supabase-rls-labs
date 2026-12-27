import { supabase, getUser } from './client';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// Generic message for users; details are logged only to the console in dev.
function fail(err: unknown, msg = 'Something went wrong. Please try again.'): never {
  if (import.meta.env.DEV) console.error(err);
  throw new Error(msg);
}

function assertUuid(id: string) {
  if (typeof id !== 'string' || !UUID.test(id)) throw new Error('Invalid request');
}

// Simple client-side throttle (UX only; real limits are enforced by DB triggers).
let lastCreate = 0;

// New team: the database trigger adds the creator as owner. Roles are never set by the client.
export async function createTeam(name: string) {
  const clean = typeof name === 'string' ? name.trim().replace(/[\u0000-\u001f\u007f]/g, '') : '';
  if (clean.length < 1 || clean.length > 100) throw new Error('Team name must be 1-100 characters');
  if (Date.now() - lastCreate < 2000) throw new Error('Please wait a moment');
  lastCreate = Date.now();

  const user = await getUser();
  if (!user) throw new Error('Please sign in');
  const { data, error } = await supabase
    .from('teams').insert({ name: clean, created_by: user.id }).select('id').single();
  if (error) fail(error, 'Could not create team');
  return data;
}

// Invited people are added by the invite-accept Edge Function with the service role key
export async function teamDocs(teamId: string) {
  assertUuid(teamId);
  const { data, error } = await supabase.from('documents').select('id, team_id, title, body').eq('team_id', teamId);
  if (error) fail(error);
  return data;
}

export async function members(teamId: string) {
  assertUuid(teamId);
  const { data, error } = await supabase.from('team_members').select('team_id, user_id, role').eq('team_id', teamId);
  if (error) fail(error);
  return data;
}
