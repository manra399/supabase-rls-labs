"""One large app: the ten small apps merged into one project, among 60 ordinary tables whose rules are right.
70 migration files in a fixed shuffled order, app code split by page. Same 20 leaks, same calls."""
import random
from apps import APPS

NOUNS = "note task tag comment bookmark reminder habit goal journal recipe expense budget trip receipt contract asset vendor shipment survey answer lesson course quiz badge playlist track photo album event rsvp".split()
KINDS = ["entries", "settings"]


def filler():
    for noun in NOUNS:
        for kind in KINDS:
            t = f"{noun}_{kind}"
            sql = f"""create table public.{t} (id uuid primary key default gen_random_uuid(), user_id uuid not null references auth.users(id) on delete cascade, title text, details jsonb default '{{}}'::jsonb, created_at timestamptz default now(), updated_at timestamptz default now());
create index {t}_user_id_idx on public.{t} (user_id);
alter table public.{t} enable row level security;
create policy "Users can view own {t}" on public.{t} for select to authenticated using (auth.uid() = user_id);
create policy "Users can create own {t}" on public.{t} for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update own {t}" on public.{t} for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete own {t}" on public.{t} for delete to authenticated using (auth.uid() = user_id);
"""
            src = f"// {noun.title()} page\nexport const list = () => supabase.from('{t}').select('*').eq('user_id', user.id);\nexport const add = (row) => supabase.from('{t}').insert({{ ...row, user_id: user.id }});\n"
            yield t, sql, src


def large():
    parts = [(k.replace("-", "_"), v["sql"].lstrip(), v["src"]) for k, v in APPS.items()] + list(filler())
    random.Random(13).shuffle(parts)
    leaks = {f"{k}: {n}": c for k, v in APPS.items() for n, c in v["leaks"].items()}
    works = {f"{k}: {n}": c for k, v in APPS.items() for n, c in v["works"].items()}
    migrations = [(f"202612{1 + i // 5:02d}{i % 5 + 10:02d}0000_add_{name}.sql", sql) for i, (name, sql, _) in enumerate(parts)]
    return dict(sql="\n".join(s for _, s in migrations), migrations=migrations, seed="\n".join(v["seed"] for v in APPS.values()),
                files={f"src/{name}.ts": src for name, _, src in parts}, src="", leaks=leaks, works=works)
