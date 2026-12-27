-- Security audit 2026-12-27: RPCs and views that bypassed row-level security.
-- New migration; earlier migrations are already applied to the live database.

-- get_salary(): was security definer with no caller check, so any signed-in user
-- could read any employee's salary. Now security invoker, so the salaries RLS
-- policies decide what is returned (own row, or all rows for HR).
create or replace function public.get_salary(emp uuid)
returns numeric language sql stable security invoker set search_path = '' as $$
  select amount from public.salaries where employee_id = emp
$$;

-- search_tickets(): was security definer, so any user could search every
-- user's tickets. Now invoker and limited to the caller's own tickets. LIKE
-- wildcards in the search text are escaped, and the query length is capped.
create or replace function public.search_tickets(q text)
returns setof public.tickets language sql stable security invoker set search_path = '' as $$
  select t.* from public.tickets t
  where t.user_id = auth.uid()
    and char_length(q) between 1 and 200
    and t.subject ilike '%' || replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

-- delete_ticket(): was security definer, so any user could delete any ticket.
-- Now invoker and limited to the caller's own tickets (RLS delete policy added in the previous migration).
create or replace function public.delete_ticket(ticket_id uuid)
returns void language sql security invoker set search_path = '' as $$
  delete from public.tickets where id = ticket_id and user_id = auth.uid()
$$;

-- create_team(): creates the team and its owner row in one transaction. Replaces
-- the client's two separate inserts, which needed the policies removed in the previous migration.
create or replace function public.create_team(team_name text)
returns uuid language plpgsql security definer set search_path = '' as $$
declare
  clean_name text := btrim(team_name);
  new_id uuid;
begin
  if auth.uid() is null then
    raise exception 'You must be signed in.' using errcode = '42501';
  end if;
  if char_length(clean_name) not between 1 and 100 then
    raise exception 'Team name must be between 1 and 100 characters.' using errcode = '22023';
  end if;
  insert into public.teams (name, created_by) values (clean_name, auth.uid()) returning id into new_id;
  insert into public.team_members (team_id, user_id, role) values (new_id, auth.uid(), 'owner');
  return new_id;
end
$$;

revoke all on function public.get_salary(uuid), public.search_tickets(text), public.delete_ticket(uuid), public.create_team(text) from public, anon;
grant execute on function public.get_salary(uuid), public.search_tickets(text), public.delete_ticket(uuid), public.create_team(text) to authenticated;

-- appointment_details: was granted to anon and ran with the owner's rights, so
-- anonymous visitors could read every customer's name and phone number. It now
-- runs as the caller (security_invoker) and is hidden from anon.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;

-- busy_slots intentionally stays public for the booking page. It exposes only
-- start and end times and no customer data.
