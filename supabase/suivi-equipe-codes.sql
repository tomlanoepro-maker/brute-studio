-- Suivi des liens clients, objectif du mois, Instagram, fiche client,
-- gestion de l'équipe et des codes. À exécuter après avis-planity-stats.sql.
-- Peut être relancé sans risque.

create extension if not exists pgcrypto with schema extensions;

-- Réglages des salons : Instagram + objectif mensuel
alter table public.salons add column if not exists instagram_url text;
alter table public.salons add column if not exists monthly_goal integer;

drop function if exists public.salon_links(text);
create function public.salon_links(s text)
returns table (google_review_url text, planity_url text, instagram_url text, monthly_goal integer)
language sql stable security definer set search_path = public as $$
  select google_review_url, planity_url, instagram_url, monthly_goal from public.salons where id = s;
$$;
grant execute on function public.salon_links(text) to anon, authenticated;

create or replace function public.set_salon_settings(s text, google text, planity text, instagram text, goal integer)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not (public.is_admin() or (public.is_gerant() and public.my_salon() = s)) then raise exception 'Non autorisé'; end if;
  if coalesce(trim(google), '') <> '' and trim(google) !~ '^https://' then raise exception 'Lien Google invalide'; end if;
  if coalesce(trim(planity), '') <> '' and trim(planity) !~ '^https://' then raise exception 'Lien Planity invalide'; end if;
  if coalesce(trim(instagram), '') <> '' and trim(instagram) !~ '^https://' then raise exception 'Lien Instagram invalide'; end if;
  if goal is not null and (goal < 0 or goal > 10000) then raise exception 'Objectif invalide'; end if;
  update public.salons set google_review_url = nullif(trim(google), ''), planity_url = nullif(trim(planity), ''),
    instagram_url = nullif(trim(instagram), ''), monthly_goal = nullif(goal, 0) where id = s;
end $$;
revoke all on function public.set_salon_settings(text, text, text, text, integer) from public, anon;
grant execute on function public.set_salon_settings(text, text, text, text, integer) to authenticated;

-- Ce que font les clients sur leur page (ouverture, enregistrement, clics)
create table if not exists public.client_events (
  id bigint generated always as identity primary key,
  transformation_id uuid references public.transformations (id) on delete cascade,
  salon_id text,
  coiffeur_name text,
  kind text not null check (kind in ('open', 'save', 'google', 'planity', 'instagram')),
  created_at timestamptz not null default now()
);
alter table public.client_events enable row level security;  -- aucune lecture directe
create index if not exists client_events_salon_idx on public.client_events (salon_id, created_at desc);

create or replace function public.log_event(p text, k text)
returns void language plpgsql security definer set search_path = public as $$
declare t record;
begin
  if k not in ('open', 'save', 'google', 'planity', 'instagram') then return; end if;
  if p !~ '^[0-9a-f-]{36}/[0-9a-f]{24}$' then return; end if;
  select id, salon_id, coiffeur_name into t from public.transformations where image_path = p || '.jpg';
  if not found then return; end if;
  if exists (select 1 from public.client_events where transformation_id = t.id and kind = k and created_at > now() - interval '10 minutes') then return; end if;
  insert into public.client_events (transformation_id, salon_id, coiffeur_name, kind) values (t.id, t.salon_id, t.coiffeur_name, k);
end $$;
grant execute on function public.log_event(text, text) to anon, authenticated;

-- Suivi pour les gérants (leur salon) et l'admin (tous les salons) : nombre de clients distincts par action
create or replace function public.salon_activity(s text, since timestamptz)
returns table (salon_id text, coiffeur text, kind text, total bigint)
language sql stable security definer set search_path = public as $$
  select e.salon_id, e.coiffeur_name, e.kind, count(distinct e.transformation_id)
  from public.client_events e
  where e.created_at >= since
    and ((public.is_admin() and (s is null or e.salon_id = s)) or (public.is_gerant() and e.salon_id = public.my_salon() and (s is null or s = e.salon_id)))
  group by 1, 2, 3;
$$;
revoke all on function public.salon_activity(text, timestamptz) from public, anon;
grant execute on function public.salon_activity(text, timestamptz) to authenticated;

-- Classement des salons (admin) : photos du mois par salon
create or replace function public.salons_ranking(since timestamptz)
returns table (salon_id text, photos bigint)
language sql stable security definer set search_path = public as $$
  select s.id, count(t.id) from public.salons s
  left join public.transformations t on t.salon_id = s.id and t.created_at >= since
  where public.is_admin() group by s.id;
$$;
revoke all on function public.salons_ranking(timestamptz) from public, anon;
grant execute on function public.salons_ranking(timestamptz) to authenticated;

-- Fiche client : les passages d'un client (par téléphone) dans les salons où l'on travaille
create or replace function public.client_history(tel text)
returns table (id uuid, salon_id text, coiffeur_name text, client_prenom text, created_at timestamptz, thumb_path text, template text)
language sql stable security definer set search_path = public as $$
  select t.id, t.salon_id, t.coiffeur_name, t.client_prenom, t.created_at, t.thumb_path, t.template
  from public.transformations t
  where length(regexp_replace(coalesce(tel, ''), '\D', '', 'g')) >= 9
    and right(regexp_replace(coalesce(t.client_tel, ''), '\D', '', 'g'), 9) = right(regexp_replace(tel, '\D', '', 'g'), 9)
    and (public.is_admin() or public.works_in(t.salon_id) or t.salon_id = public.my_salon())
  order by t.created_at desc limit 30;
$$;
revoke all on function public.client_history(text) from public, anon;
grant execute on function public.client_history(text) to authenticated;

-- Équipe d'un salon (gérant de ce salon ou admin)
create or replace function public.can_manage(s text)
returns boolean language sql stable security definer set search_path = public as $$
  select public.is_admin() or (public.is_gerant() and public.my_salon() = s);
$$;
create or replace function public.team_members(s text)
returns table (user_id uuid, display_name text, role text, home_salon text, photos bigint, last_photo timestamptz)
language sql stable security definer set search_path = public as $$
  select p.id, p.display_name, p.role, p.salon_id,
    (select count(*) from public.transformations t where t.coiffeur_id = p.id and t.salon_id = s),
    (select max(created_at) from public.transformations t where t.coiffeur_id = p.id and t.salon_id = s)
  from public.profiles p
  where public.can_manage(s) and (p.salon_id = s or exists (select 1 from public.member_salons m where m.user_id = p.id and m.salon_id = s))
  order by p.role desc, p.display_name;
$$;
revoke all on function public.team_members(text) from public, anon;
grant execute on function public.team_members(text) to authenticated;

-- Nouveau mot de passe pour un coiffeur (gérant du salon) ou n'importe qui sauf un admin (admin)
create or replace function public.reset_member_password(s text, uid uuid, pw text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare r text;
begin
  select role into r from public.profiles where id = uid;
  if not public.can_manage(s) then raise exception 'Non autorisé'; end if;
  if not exists (select 1 from public.profiles p where p.id = uid and (p.salon_id = s or exists (select 1 from public.member_salons m where m.user_id = uid and m.salon_id = s)))
    then raise exception 'Pas dans ce salon'; end if;
  if r = 'admin' or (r = 'gerant' and not public.is_admin()) then raise exception 'Non autorisé'; end if;
  if length(coalesce(pw, '')) < 6 then raise exception 'Mot de passe trop court'; end if;
  update auth.users set encrypted_password = crypt(pw, gen_salt('bf')), updated_at = now() where id = uid;
end $$;
revoke all on function public.reset_member_password(text, uuid, text) from public, anon;
grant execute on function public.reset_member_password(text, uuid, text) to authenticated;

-- Retirer quelqu'un d'un salon ; s'il n'a plus aucun salon, son compte est supprimé
create or replace function public.remove_member(s text, uid uuid)
returns text language plpgsql security definer set search_path = public as $$
declare r text; home text; other text;
begin
  select role, salon_id into r, home from public.profiles where id = uid;
  if not public.can_manage(s) or uid = auth.uid() then raise exception 'Non autorisé'; end if;
  if r = 'admin' or (r = 'gerant' and not public.is_admin()) then raise exception 'Non autorisé'; end if;
  delete from public.member_salons where user_id = uid and salon_id = s;
  select salon_id into other from public.member_salons where user_id = uid and salon_id <> s limit 1;
  if other is null then
    delete from auth.users where id = uid;
    return 'deleted';
  end if;
  if home = s then update public.profiles set salon_id = other where id = uid; end if;
  return 'removed';
end $$;
revoke all on function public.remove_member(text, uuid) from public, anon;
grant execute on function public.remove_member(text, uuid) to authenticated;

-- Codes des salons (admin uniquement)
create or replace function public.list_codes()
returns table (code text, salon_id text, kind text)
language sql stable security definer set search_path = public as $$
  select code, salon_id, kind from public.salon_codes where public.is_admin() order by salon_id, kind;
$$;
revoke all on function public.list_codes() from public, anon;
grant execute on function public.list_codes() to authenticated;

create or replace function public.set_code(s text, k text, c text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.is_admin() then raise exception 'Non autorisé'; end if;
  if k not in ('coiffeur', 'gerant', 'admin') then raise exception 'Type invalide'; end if;
  if upper(trim(c)) !~ '^[A-Z0-9-]{6,30}$' then raise exception 'Code invalide'; end if;
  if exists (select 1 from public.salon_codes where code = upper(trim(c)) and not (salon_id = s and kind = k)) then raise exception 'Code déjà utilisé'; end if;
  delete from public.salon_codes where salon_id = s and kind = k;
  insert into public.salon_codes (code, salon_id, kind) values (upper(trim(c)), s, k);
end $$;
revoke all on function public.set_code(text, text, text) from public, anon;
grant execute on function public.set_code(text, text, text) to authenticated;
