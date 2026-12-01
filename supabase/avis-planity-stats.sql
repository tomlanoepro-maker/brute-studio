-- Liens avis Google / Planity par salon + statistiques publiques des coiffeurs.
-- À exécuter après coiffeurs-multi-salons.sql. Peut être relancé sans risque.

alter table public.salons add column if not exists google_review_url text;
alter table public.salons add column if not exists planity_url text;

-- Lecture des liens d'un salon (page client, sans compte)
create or replace function public.salon_links(s text)
returns table (google_review_url text, planity_url text)
language sql stable security definer set search_path = public as $$
  select google_review_url, planity_url from public.salons where id = s;
$$;
grant execute on function public.salon_links(text) to anon, authenticated;

-- Modification des liens : gérant du salon ou admin du groupe
create or replace function public.set_salon_links(s text, google text, planity text)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not (public.is_admin() or (public.is_gerant() and public.my_salon() = s)) then
    raise exception 'Non autorisé';
  end if;
  if coalesce(trim(google), '') <> '' and trim(google) !~ '^https://' then raise exception 'Lien Google invalide'; end if;
  if coalesce(trim(planity), '') <> '' and trim(planity) !~ '^https://' then raise exception 'Lien Planity invalide'; end if;
  update public.salons set google_review_url = nullif(trim(google), ''), planity_url = nullif(trim(planity), '') where id = s;
end $$;
revoke all on function public.set_salon_links(text, text, text) from public, anon;
grant execute on function public.set_salon_links(text, text, text) to authenticated;

-- Statistiques publiques d'un salon : nombre de transformations par coiffeur depuis une date
-- (aucune donnée client). Réservé aux comptes qui travaillent dans ce salon et à l'admin.
create or replace function public.salon_stats(s text, since timestamptz)
returns table (coiffeur text, total bigint)
language sql stable security definer set search_path = public as $$
  select coiffeur_name, count(*)
  from public.transformations
  where salon_id = s and created_at >= since
    and (public.is_admin() or public.my_salon() = s or public.works_in(s))
  group by coiffeur_name
  order by 2 desc, 1;
$$;
revoke all on function public.salon_stats(text, timestamptz) from public, anon;
grant execute on function public.salon_stats(text, timestamptz) to authenticated;
