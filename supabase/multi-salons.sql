-- Studio avant/après (groupe Aubert & cie) : salons, codes, rôles
-- À exécuter après schema.sql. Peut être relancé sans risque.
-- Remplacer les codes CODE_... par les vrais avant d'exécuter (ne jamais les publier ici).

-- Salons du groupe
create table if not exists public.salons (
  id text primary key,
  name text not null,
  created_at timestamptz not null default now()
);
alter table public.salons enable row level security;
insert into public.salons (id, name) values
  ('brute', 'BRUTE'),
  ('bombarbier', 'Le Bombarbier'),
  ('franck-provost', 'Franck Provost'),
  ('atelier-intermede', 'L''Atelier Intermède')
on conflict (id) do update set name = excluded.name;

-- Codes d'inscription (illisibles depuis l'appli : RLS sans règle)
create table if not exists public.salon_codes (
  code text primary key,
  salon_id text not null references public.salons (id) on delete cascade,
  kind text not null
);
alter table public.salon_codes enable row level security;
alter table public.salon_codes drop constraint if exists salon_codes_kind_check;
alter table public.salon_codes add constraint salon_codes_kind_check check (kind in ('coiffeur', 'gerant', 'admin'));
insert into public.salon_codes (code, salon_id, kind) values
  ('CODE_BRUTE_COIFFEUR', 'brute', 'coiffeur'),
  ('CODE_BRUTE_GERANT', 'brute', 'gerant'),
  ('CODE_BOMBARBIER_COIFFEUR', 'bombarbier', 'coiffeur'),
  ('CODE_BOMBARBIER_GERANT', 'bombarbier', 'gerant'),
  ('CODE_PROVOST_COIFFEUR', 'franck-provost', 'coiffeur'),
  ('CODE_PROVOST_GERANT', 'franck-provost', 'gerant'),
  ('CODE_ATELIER_COIFFEUR', 'atelier-intermede', 'coiffeur'),
  ('CODE_ATELIER_GERANT', 'atelier-intermede', 'gerant'),
  ('CODE_ADMIN_GROUPE', 'brute', 'admin')
on conflict (code) do update set salon_id = excluded.salon_id, kind = excluded.kind;

-- Rôles : coiffeur, gérant (son salon), admin (tout le groupe)
alter table public.profiles drop constraint if exists profiles_role_check;
alter table public.profiles add constraint profiles_role_check check (role in ('coiffeur', 'gerant', 'admin'));

-- Chaque compte et chaque transformation appartiennent à un salon (les existants : BRUTE)
alter table public.profiles add column if not exists salon_id text references public.salons (id) default 'brute';
update public.profiles set salon_id = 'brute' where salon_id is null;
alter table public.profiles alter column salon_id set not null;
alter table public.transformations add column if not exists salon_id text references public.salons (id) default 'brute';
update public.transformations set salon_id = 'brute' where salon_id is null;
alter table public.transformations alter column salon_id set not null;
create index if not exists transformations_salon_idx on public.transformations (salon_id, created_at desc);

create or replace function public.my_salon()
returns text language sql stable security definer set search_path = public as $$
  select salon_id from public.profiles where id = auth.uid();
$$;
create or replace function public.is_admin()
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;

-- Création de compte : le code détermine le salon et le rôle
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = public as $$
declare
  meta jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb);
  c text := upper(trim(coalesce(meta->>'code', meta->>'gerant_code', meta->>'salon_code', '')));
  sc record;
begin
  select * into sc from public.salon_codes where code = c;
  if not found then
    raise exception 'Code incorrect';
  end if;
  insert into public.profiles (id, username, display_name, role, salon_id)
  values (new.id, lower(meta->>'username'), coalesce(nullif(meta->>'display_name', ''), meta->>'username'), sc.kind, sc.salon_id);
  return new;
end $$;

-- Règles d'accès
drop policy if exists "profils lisibles" on public.profiles;
create policy "profils lisibles" on public.profiles
  for select to authenticated
  using (id = auth.uid() or public.is_admin() or (public.is_gerant() and salon_id = public.my_salon()));

drop policy if exists "salons lisibles" on public.salons;
create policy "salons lisibles" on public.salons for select to authenticated using (true);

drop policy if exists "tx ajouter" on public.transformations;
drop policy if exists "tx lire" on public.transformations;
drop policy if exists "tx modifier" on public.transformations;
drop policy if exists "tx supprimer" on public.transformations;
create policy "tx ajouter" on public.transformations
  for insert to authenticated
  with check (coiffeur_id = auth.uid() and (salon_id = public.my_salon() or public.is_admin()));
create policy "tx lire" on public.transformations
  for select to authenticated
  using (coiffeur_id = auth.uid() or public.is_admin() or (public.is_gerant() and salon_id = public.my_salon()));
create policy "tx modifier" on public.transformations
  for update to authenticated
  using (coiffeur_id = auth.uid())
  with check (coiffeur_id = auth.uid() and (salon_id = public.my_salon() or public.is_admin()));
create policy "tx supprimer" on public.transformations
  for delete to authenticated
  using (coiffeur_id = auth.uid() or public.is_admin() or (public.is_gerant() and salon_id = public.my_salon()));

-- Images : chacun son dossier ; le gérant voit son salon ; l'admin voit tout
create or replace function public.same_salon_folder(folder text)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles p where p.id::text = folder and p.salon_id = public.my_salon());
$$;
drop policy if exists "visuels lire" on storage.objects;
drop policy if exists "visuels supprimer" on storage.objects;
create policy "visuels lire" on storage.objects
  for select to authenticated
  using (bucket_id = 'visuels' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()
         or (public.is_gerant() and public.same_salon_folder((storage.foldername(name))[1]))));
create policy "visuels supprimer" on storage.objects
  for delete to authenticated
  using (bucket_id = 'visuels' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()
         or (public.is_gerant() and public.same_salon_folder((storage.foldername(name))[1]))));

grant select on public.salons to authenticated;
grant execute on function public.my_salon() to authenticated;
grant execute on function public.is_admin() to authenticated;
grant execute on function public.same_salon_folder(text) to authenticated;
revoke all on public.salon_codes from anon, authenticated;
