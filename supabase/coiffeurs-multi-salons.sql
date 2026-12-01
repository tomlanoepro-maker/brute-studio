-- Un coiffeur peut travailler dans plusieurs salons du groupe.
-- À exécuter après multi-salons.sql. Peut être relancé sans risque.

-- Salons où chaque compte travaille (le salon d'origine + ceux ajoutés avec un code)
create table if not exists public.member_salons (
  user_id uuid not null references public.profiles (id) on delete cascade,
  salon_id text not null references public.salons (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (user_id, salon_id)
);
alter table public.member_salons enable row level security;
insert into public.member_salons (user_id, salon_id)
  select id, salon_id from public.profiles
on conflict do nothing;

drop policy if exists "salons du compte" on public.member_salons;
create policy "salons du compte" on public.member_salons
  for select to authenticated
  using (user_id = auth.uid() or public.is_admin() or (public.is_gerant() and salon_id = public.my_salon()));
grant select on public.member_salons to authenticated;

create or replace function public.works_in(s text)
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.member_salons where user_id = auth.uid() and salon_id = s);
$$;
grant execute on function public.works_in(text) to authenticated;

-- Ajouter un salon à son compte avec le code coiffeur (ou gérant) de ce salon
create or replace function public.join_salon(code text)
returns text language plpgsql security definer set search_path = public as $$
declare sc record;
begin
  if auth.uid() is null then raise exception 'Non connecté'; end if;
  select * into sc from public.salon_codes where salon_codes.code = upper(trim(join_salon.code)) and kind in ('coiffeur', 'gerant');
  if not found then raise exception 'Code incorrect'; end if;
  insert into public.member_salons (user_id, salon_id) values (auth.uid(), sc.salon_id) on conflict do nothing;
  return sc.salon_id;
end $$;
revoke all on function public.join_salon(text) from public, anon;
grant execute on function public.join_salon(text) to authenticated;

-- Les nouveaux comptes sont inscrits dans leur salon d'origine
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
  insert into public.member_salons (user_id, salon_id) values (new.id, sc.salon_id) on conflict do nothing;
  return new;
end $$;

-- Un coiffeur enregistre des transformations dans n'importe lequel de ses salons
drop policy if exists "tx ajouter" on public.transformations;
drop policy if exists "tx modifier" on public.transformations;
create policy "tx ajouter" on public.transformations
  for insert to authenticated
  with check (coiffeur_id = auth.uid() and (public.works_in(salon_id) or salon_id = public.my_salon() or public.is_admin()));
create policy "tx modifier" on public.transformations
  for update to authenticated
  using (coiffeur_id = auth.uid())
  with check (coiffeur_id = auth.uid() and (public.works_in(salon_id) or salon_id = public.my_salon() or public.is_admin()));

-- Le gérant accède aux images des transformations de SON salon, même faites par un coiffeur d'un autre salon
create or replace function public.gerant_sees_object(objname text)
returns boolean language sql stable security definer set search_path = public as $$
  select public.is_gerant() and exists (
    select 1 from public.transformations t
    where t.salon_id = public.my_salon()
      and regexp_replace(t.image_path, '\.jpg$', '') = regexp_replace(objname, '(-mini|-avant|-apres)?\.jpg$', ''));
$$;
grant execute on function public.gerant_sees_object(text) to authenticated;
drop policy if exists "visuels lire" on storage.objects;
drop policy if exists "visuels supprimer" on storage.objects;
create policy "visuels lire" on storage.objects
  for select to authenticated
  using (bucket_id = 'visuels' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()
         or public.gerant_sees_object(name)
         or (public.is_gerant() and public.same_salon_folder((storage.foldername(name))[1]))));
create policy "visuels supprimer" on storage.objects
  for delete to authenticated
  using (bucket_id = 'visuels' and ((storage.foldername(name))[1] = auth.uid()::text or public.is_admin()
         or public.gerant_sees_object(name)
         or (public.is_gerant() and public.same_salon_folder((storage.foldername(name))[1]))));
