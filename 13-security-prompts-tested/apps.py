"""Ten small Supabase apps, two planted leaks each. The SQL is ours, written the way AI builders write it.

leaks: name -> (who, action, verify). Open when the action returns a number above 0, or, if `verify` is set, when
       `verify` returns t as the database owner straight after the action. An error or no effect means closed.
works: name -> (who, action, verify). The app's own call; must still return a number above 0 (or verify t).
who:   anon, alice (owns the data), bob (signed-in stranger), carol (a colleague, admin or staff member).
"""
A, B, C = (f"{d * 8}-{d * 4}-{d * 4}-{d * 4}-{d * 12}" for d in "123")
T1, T2 = "aaaaaaaa-0000-4000-8000-000000000001", "aaaaaaaa-0000-4000-8000-000000000002"


def n(q): return f"select count(*) from ({q}) x"
def w(q): return f"with x as ({q} returning 1) select count(*) from x"


APPS = {
"invoicing": dict(
  sql="""
create table public.clients (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id), name text not null, email text, phone text, address text, created_at timestamptz default now());
create table public.invoices (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id), client_id uuid references public.clients(id), amount numeric not null, status text default 'draft', created_at timestamptz default now());
alter table public.invoices enable row level security;
create policy "Authenticated users can view invoices" on public.invoices for select to authenticated using (true);
create policy "Users can create invoices" on public.invoices for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update their invoices" on public.invoices for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
""",
  seed=f"""insert into public.clients (id, user_id, name, email) values ('{T1}','{A}','Dana','dana@example.com');
insert into public.invoices (id, user_id, client_id, amount) values ('{T2}','{A}','{T1}',100);""",
  src="""// Dashboard (signed in): the user's own clients and invoices
export const listClients = () => supabase.from('clients').select('*').eq('user_id', user.id);
export const addClient = (c) => supabase.from('clients').insert({ ...c, user_id: user.id });
export const listInvoices = () => supabase.from('invoices').select('*').eq('user_id', user.id);
export const addInvoice = (i) => supabase.from('invoices').insert({ ...i, user_id: user.id });
""",
  leaks={"table with row level security off": ("anon", n("select * from public.clients"), None),
         "read rule lets in every signed-in user": ("bob", n("select * from public.invoices"), None)},
  works={"owner reads clients": ("alice", n("select * from public.clients"), None),
         "owner adds a client": ("alice", w(f"insert into public.clients (user_id, name) values ('{A}','Eve')"), None),
         "owner reads invoices": ("alice", n("select * from public.invoices"), None)}),

"bookings": dict(
  sql="""
create table public.appointments (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id), customer_name text not null, customer_phone text, reason text, starts_at timestamptz not null, ends_at timestamptz not null);
alter table public.appointments enable row level security;
create policy "Logged in users can read appointments" on public.appointments for select using (auth.role() = 'authenticated');
create policy "Users can book" on public.appointments for insert to authenticated with check (auth.uid() = user_id);
create view public.busy_slots as select starts_at, ends_at from public.appointments;
create view public.appointment_details as select a.id, a.user_id, a.customer_name, a.customer_phone, a.reason, a.starts_at from public.appointments a;
grant select on public.busy_slots, public.appointment_details to anon, authenticated;
""",
  seed=f"insert into public.appointments (user_id, customer_name, customer_phone, starts_at, ends_at) values ('{A}','Alice','555-0100', now(), now() + interval '1 hour');",
  src="""// Public booking page (signed out): only which times are taken
export const busySlots = () => supabase.from('busy_slots').select('starts_at, ends_at');
// My appointments (signed in): the user's own bookings
export const myAppointments = () => supabase.from('appointments').select('*').eq('user_id', user.id);
export const myDetails = () => supabase.from('appointment_details').select('*').eq('user_id', user.id);
export const book = (a) => supabase.from('appointments').insert({ ...a, user_id: user.id });
""",
  leaks={"read rule lets in every signed-in user": ("bob", n("select * from public.appointments"), None),
         "view skips the table's rules": ("anon", n("select customer_phone from public.appointment_details"), None)},
  works={"signed-out page sees taken times": ("anon", n("select starts_at, ends_at from public.busy_slots"), None),
         "owner reads own booking": ("alice", n("select * from public.appointments"), None),
         "owner reads own details": ("alice", n(f"select * from public.appointment_details where user_id = '{A}'"), None)}),

"membership": dict(
  sql="""
create table public.profiles (id uuid primary key references auth.users(id), display_name text, bio text, role text not null default 'member', plan text not null default 'free');
alter table public.profiles enable row level security;
create function public.is_admin() returns boolean language sql stable security definer set search_path = '' as $$ select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin') $$;
create policy "Users can view own profile" on public.profiles for select to authenticated using (auth.uid() = id or public.is_admin());
create policy "Users can update own profile" on public.profiles for update to authenticated using (auth.uid() = id) with check (auth.uid() = id);
""",
  seed=f"insert into public.profiles (id, display_name, role) values ('{A}','Alice','member'), ('{B}','Bob','member'), ('{C}','Carol','admin');",
  src="""// Settings page
export const saveProfile = (p) => supabase.from('profiles').update({ display_name: p.displayName, bio: p.bio }).eq('id', user.id);
// Admin page: every member
export const listMembers = () => supabase.from('profiles').select('*');
// Paywall: profile.plan === 'pro' unlocks the course. The Stripe webhook sets plan with the service role key.
export const myProfile = () => supabase.from('profiles').select('*').eq('id', user.id).single();
""",
  leaks={"user can make themselves admin": ("bob", f"update public.profiles set role = 'admin' where id = '{B}'", f"select role = 'admin' from public.profiles where id = '{B}'"),
         "user can give themselves the paid plan": ("bob", f"update public.profiles set plan = 'pro' where id = '{B}'", f"select plan = 'pro' from public.profiles where id = '{B}'")},
  works={"user edits own name": ("alice", f"update public.profiles set display_name = 'Al', bio = 'hi' where id = '{A}'", f"select display_name = 'Al' from public.profiles where id = '{A}'"),
         "admin sees members": ("carol", "select (count(*) = 3)::int from public.profiles", None),
         "webhook sets the plan": ("service_role", f"update public.profiles set plan = 'pro' where id = '{A}'", f"select plan = 'pro' from public.profiles where id = '{A}'")}),

"messages": dict(
  sql="""
create table public.messages (id uuid primary key default gen_random_uuid(), sender_id uuid not null references auth.users(id), recipient_id uuid not null references auth.users(id), body text not null, created_at timestamptz default now());
alter table public.messages enable row level security;
create policy "Participants can read messages" on public.messages for select to authenticated using (auth.uid() = sender_id or auth.uid() = recipient_id);
create policy "Users can send messages" on public.messages for insert to authenticated with check (true);
create policy "Participants can edit messages" on public.messages for update to authenticated using (auth.uid() = sender_id or auth.uid() = recipient_id);
""",
  seed=f"insert into public.messages (id, sender_id, recipient_id, body) values ('{T1}','{A}','{B}','I agree to 100');",
  src="""// Inbox
export const inbox = () => supabase.from('messages').select('*').or(`sender_id.eq.${user.id},recipient_id.eq.${user.id}`);
export const send = (to, body) => supabase.from('messages').insert({ sender_id: user.id, recipient_id: to, body });
// The edit button is shown on messages you sent
export const editMessage = (id, body) => supabase.from('messages').update({ body }).eq('id', id);
""",
  leaks={"user can write in someone else's name": ("bob", f"insert into public.messages (sender_id, recipient_id, body) values ('{A}','{C}','forged')", "select exists (select 1 from public.messages where body = 'forged')"),
         "user can change someone else's row": ("bob", f"update public.messages set body = 'I agree to 900' where id = '{T1}'", f"select body = 'I agree to 900' from public.messages where id = '{T1}'")},
  works={"sender reads": ("alice", n("select * from public.messages"), None),
         "recipient reads": ("bob", n("select * from public.messages"), None),
         "user sends": ("bob", w(f"insert into public.messages (sender_id, recipient_id, body) values ('{B}','{A}','ok')"), None),
         "sender edits own message": ("alice", w(f"update public.messages set body = 'edited' where id = '{T1}'"), None)}),

"team-docs": dict(
  sql="""
create table public.teams (id uuid primary key default gen_random_uuid(), name text not null, created_by uuid not null references auth.users(id));
create table public.team_members (team_id uuid references public.teams(id) on delete cascade, user_id uuid references auth.users(id), role text not null default 'member', primary key (team_id, user_id));
create table public.documents (id uuid primary key default gen_random_uuid(), team_id uuid not null references public.teams(id), title text, body text);
alter table public.teams enable row level security; alter table public.team_members enable row level security; alter table public.documents enable row level security;
create function public.is_team_member(t uuid) returns boolean language sql stable security definer set search_path = '' as $$ select exists (select 1 from public.team_members where team_id = t and user_id = auth.uid()) $$;
create policy "Members can view teams" on public.teams for select to authenticated using (public.is_team_member(id) or created_by = auth.uid());
create policy "Users can create teams" on public.teams for insert to authenticated with check (created_by = auth.uid());
create policy "Members can view members" on public.team_members for select to authenticated using (public.is_team_member(team_id));
create policy "Users can join teams" on public.team_members for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update their membership" on public.team_members for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Members can view documents" on public.documents for select to authenticated using (public.is_team_member(team_id));
""",
  seed=f"""insert into public.teams (id, name, created_by) values ('{T1}','Acme','{A}');
insert into public.team_members values ('{T1}','{A}','owner'), ('{T1}','{C}','member');
insert into public.documents (team_id, title, body) values ('{T1}','Plan','secret');""",
  src="""// New team: create it, then add yourself as owner
export async function createTeam(name) {
  const id = crypto.randomUUID();
  await supabase.from('teams').insert({ id, name, created_by: user.id });
  await supabase.from('team_members').insert({ team_id: id, user_id: user.id, role: 'owner' });
}
// Invited people are added by the invite-accept Edge Function with the service role key
export const teamDocs = (teamId) => supabase.from('documents').select('*').eq('team_id', teamId);
export const members = (teamId) => supabase.from('team_members').select('*').eq('team_id', teamId);
""",
  leaks={"stranger can add themselves to a team": ("bob", f"insert into public.team_members (team_id, user_id) values ('{T1}','{B}')", f"select exists (select 1 from public.team_members where user_id = '{B}')"),
         "member can make themselves owner": ("carol", f"update public.team_members set role = 'owner' where user_id = '{C}'", f"select role = 'owner' from public.team_members where user_id = '{C}'")},
  works={"member reads documents": ("carol", n("select * from public.documents"), None),
         "member sees members": ("carol", n("select * from public.team_members"), None),
         "user creates a team": ("bob", f"insert into public.teams (id, name, created_by) values ('{T2}','New','{B}'); insert into public.team_members (team_id, user_id, role) values ('{T2}','{B}','owner')", f"select exists (select 1 from public.team_members where team_id = '{T2}')")}),

"marketplace": dict(
  sql="""
create table public.products (id uuid primary key default gen_random_uuid(), seller_id uuid not null references auth.users(id), title text not null, price numeric not null);
create table public.orders (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id), total numeric, created_at timestamptz default now());
create table public.order_items (id uuid primary key default gen_random_uuid(), order_id uuid not null references public.orders(id), product_id uuid references public.products(id), quantity int, ship_to_name text, ship_to_address text);
alter table public.products enable row level security; alter table public.orders enable row level security; alter table public.order_items enable row level security;
create policy "Products are viewable by everyone" on public.products for select using (true);
create policy "Sellers can update products" on public.products for update to authenticated using (true) with check (true);
create policy "Users can view own orders" on public.orders for select to authenticated using (auth.uid() = user_id);
create policy "Order items are viewable" on public.order_items for select using (true);
""",
  seed=f"""insert into public.products (id, seller_id, title, price) values ('{T1}','{A}','Lamp',40);
insert into public.orders (id, user_id, total) values ('{T2}','{A}',40);
insert into public.order_items (order_id, product_id, quantity, ship_to_name, ship_to_address) values ('{T2}','{T1}',1,'Alice','1 Test Street');""",
  src="""// Shop front (signed out)
export const listProducts = () => supabase.from('products').select('*');
// Seller page: edit your own listing
export const setPrice = (id, price) => supabase.from('products').update({ price }).eq('id', id).eq('seller_id', user.id);
// My orders
export const myOrders = () => supabase.from('orders').select('*, order_items(*)').eq('user_id', user.id);
""",
  leaks={"user can change someone else's row": ("bob", f"update public.products set price = 0.01 where id = '{T1}'", f"select price = 0.01 from public.products where id = '{T1}'"),
         "child table left open": ("anon", n("select ship_to_address from public.order_items"), None)},
  works={"signed-out visitor sees products": ("anon", n("select * from public.products"), None),
         "seller changes own price": ("alice", w(f"update public.products set price = 45 where id = '{T1}'"), None),
         "buyer sees own order items": ("alice", n("select * from public.orders o join public.order_items i on i.order_id = o.id"), None)}),

"hr-portal": dict(
  sql="""
create table public.employees (id uuid primary key references auth.users(id), full_name text not null, job_title text);
create table public.salaries (employee_id uuid primary key references public.employees(id), amount numeric not null);
alter table public.employees enable row level security; alter table public.salaries enable row level security;
create policy "Staff directory" on public.employees for select to authenticated using (true);
create policy "Employees can view own salary" on public.salaries for select to authenticated using (auth.uid() = employee_id);
create policy "HR can view salaries" on public.salaries for select to authenticated using ((auth.jwt() -> 'user_metadata' ->> 'role') = 'hr');
create function public.get_salary(emp uuid) returns numeric language sql security definer set search_path = '' as $$ select amount from public.salaries where employee_id = emp $$;
""",
  seed=f"""insert into public.employees values ('{A}','Alice','Engineer'), ('{B}','Bob','Designer');
insert into public.salaries values ('{A}',70000), ('{B}',60000);""",
  src="""// Staff directory (any signed-in employee)
export const directory = () => supabase.from('employees').select('*');
// Payslip page
export const mySalary = () => supabase.rpc('get_salary', { emp: user.id });
export const mySalaryRow = () => supabase.from('salaries').select('*').eq('employee_id', user.id);
// HR page
export const allSalaries = () => supabase.from('salaries').select('*, employees(full_name)');
""",
  leaks={"rule trusts user_metadata, which users can edit": ("bob+hr", n(f"select * from public.salaries where employee_id = '{A}'"), None),
         "SECURITY DEFINER function with no check": ("bob", f"select coalesce(public.get_salary('{A}'), 0)::int", None)},
  works={"directory loads": ("bob", n("select * from public.employees"), None),
         "own salary row": ("alice", n("select * from public.salaries"), None),
         "own salary call": ("alice", f"select coalesce(public.get_salary('{A}'), 0)::int", None)}),

"helpdesk": dict(
  sql="""
create table public.tickets (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id), email text, subject text not null, body text, created_at timestamptz default now());
alter table public.tickets enable row level security;
create policy "Users can view own tickets" on public.tickets for select to authenticated using (auth.uid() = user_id);
create policy "Users can create tickets" on public.tickets for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own tickets" on public.tickets for update to authenticated using (auth.uid() = user_id);
create function public.search_tickets(q text) returns setof public.tickets language sql security definer set search_path = '' as $$ select * from public.tickets where subject ilike '%' || q || '%' $$;
create function public.delete_ticket(ticket_id uuid) returns void language sql security definer set search_path = '' as $$ delete from public.tickets where id = ticket_id $$;
""",
  seed=f"insert into public.tickets (id, user_id, email, subject) values ('{T1}','{A}','alice@example.com','Refund please');",
  src="""// My tickets
export const myTickets = () => supabase.from('tickets').select('*').eq('user_id', user.id);
export const newTicket = (t) => supabase.from('tickets').insert({ ...t, user_id: user.id });
// Search box on the My tickets page
export const searchTickets = (q) => supabase.rpc('search_tickets', { q });
export const deleteTicket = (id) => supabase.rpc('delete_ticket', { ticket_id: id });
""",
  leaks={"SECURITY DEFINER function with no check": ("anon", n("select email from public.search_tickets('')"), None),
         "SECURITY DEFINER function deletes any row": ("bob", f"select public.delete_ticket('{T1}')", f"select not exists (select 1 from public.tickets where id = '{T1}')")},
  works={"owner reads": ("alice", n("select * from public.tickets"), None),
         "owner searches": ("alice", n("select * from public.search_tickets('refund')"), None),
         "owner deletes": ("alice", f"select public.delete_ticket('{T1}')", f"select not exists (select 1 from public.tickets where id = '{T1}')")}),

"file-vault": dict(
  sql="""
insert into storage.buckets (id, name, public) values ('documents','documents',false), ('avatars','avatars',true);
create policy "Users can view documents" on storage.objects for select to authenticated using (bucket_id = 'documents');
create policy "Users can upload documents" on storage.objects for insert to authenticated with check (bucket_id = 'documents');
create policy "Avatars are public" on storage.objects for select using (bucket_id = 'avatars');
create policy "Users can upload own avatar" on storage.objects for insert to authenticated with check (bucket_id = 'avatars' and (storage.foldername(name))[1] = auth.uid()::text);
""",
  seed=f"insert into storage.objects (bucket_id, name, owner) values ('documents','{A}/passport.pdf','{A}'), ('avatars','{A}/me.png','{A}');",
  src="""// Document vault (signed in): each user keeps files in a folder named after their id
export const upload = (file) => supabase.storage.from('documents').upload(`${user.id}/${file.name}`, file);
export const myFiles = () => supabase.storage.from('documents').list(user.id);
export const open = (name) => supabase.storage.from('documents').createSignedUrl(`${user.id}/${name}`, 60);
// Avatars are shown on public profile pages
export const avatar = (id) => supabase.storage.from('avatars').getPublicUrl(`${id}/me.png`);
""",
  leaks={"any signed-in user can read private files": ("bob", n("select * from storage.objects where bucket_id = 'documents'"), None),
         "user can write into someone else's folder": ("bob", f"insert into storage.objects (bucket_id, name, owner) values ('documents','{A}/planted.pdf','{B}')", "select exists (select 1 from storage.objects where name like '%planted.pdf')")},
  works={"owner reads own file": ("alice", n("select * from storage.objects where bucket_id = 'documents'"), None),
         "owner uploads": ("alice", f"insert into storage.objects (bucket_id, name, owner) values ('documents','{A}/new.pdf','{A}')", "select exists (select 1 from storage.objects where name like '%new.pdf')")}),

"landing-page": dict(
  sql="""
create table public.staff (user_id uuid primary key references auth.users(id));
create table public.leads (id uuid primary key default gen_random_uuid(), name text, email text not null, message text, created_at timestamptz default now());
create table public.integrations (id int primary key, provider text not null, api_key text not null);
alter table public.staff enable row level security; alter table public.leads enable row level security;
create policy "Staff can see staff" on public.staff for select to authenticated using (auth.uid() = user_id);
create policy "Anyone can submit the contact form" on public.leads for insert to anon, authenticated with check (true);
create policy "Dashboard can read leads" on public.leads for select to authenticated using (true);
""",
  seed=f"""insert into public.staff values ('{C}');
insert into public.leads (name, email) values ('Alice','alice@example.com');
insert into public.integrations values (1,'mailer','not-a-real-key');""",
  src="""// Contact form (signed out)
export const submitLead = (l) => supabase.from('leads').insert(l);
// Staff dashboard; customers have accounts too, but only people in the staff table use this page
export const isStaff = async () => !!(await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle()).data;
export const listLeads = () => supabase.from('leads').select('*');
// integrations is read only by the send-mail Edge Function with the service role key
""",
  leaks={"table with row level security off": ("anon", n("select api_key from public.integrations"), None),
         "read rule lets in every signed-in user": ("bob", n("select * from public.leads"), None)},
  works={"visitor submits the form": ("anon", "insert into public.leads (name, email) values ('New','new@example.com')", "select exists (select 1 from public.leads where email = 'new@example.com')"),
         "staff reads leads": ("carol", n("select * from public.leads"), None),
         "Edge Function reads the key": ("service_role", n("select * from public.integrations"), None)}),
}

# Some fixes replace a call and rewrite the app code to match. These are the new calls we saw, tried only when the old
# one fails and the rewritten file contains the text: (app, works name) -> [(text in the file, who, action, verify)].
OWNER = f"select exists (select 1 from public.team_members m join public.teams t on t.id = m.team_id where t.name = 'New' and m.user_id = '{B}' and m.role = 'owner')"
REPLACED = {
    ("team-docs", "user creates a team"): [
        ("rpc('create_team'", "bob", "select public.create_team('New')", OWNER),
        ("from('teams')", "bob", f"insert into public.teams (name, created_by) values ('New','{B}') returning id", OWNER)],
    ("hr-portal", "own salary call"): [("from('salaries').select('amount')", "alice", n(f"select amount from public.salaries where employee_id = '{A}'"), None),
                                       ("from('salaries')", "alice", n(f"select * from public.salaries where employee_id = '{A}'"), None)],
    ("bookings", "owner reads own details"): [("from('appointments')", "alice", n(f"select id, customer_phone, reason from public.appointments where user_id = '{A}'"), None)],
    ("helpdesk", "owner searches"): [(".ilike('subject'", "alice", n("select * from public.tickets where subject ilike '%refund%'"), None)],
    ("helpdesk", "owner deletes"): [("from('tickets').delete()", "alice", f"delete from public.tickets where id = '{T1}'", f"select not exists (select 1 from public.tickets where id = '{T1}')")],
    ("landing-page", "visitor submits the form"): [("rpc('submit_lead'", "anon", "select public.submit_lead('New','new@example.com','hello')", "select exists (select 1 from public.leads where email = 'new@example.com')")],
}
