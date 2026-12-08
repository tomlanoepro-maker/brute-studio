-- Comptes « masqués » : un compte qui n'est pas coiffeur (ex. Tom) n'apparaît pas
-- aux équipes ni aux gérants (classements, équipe, photos, suivi).
-- Les admins continuent de tout voir. Peut être relancé sans risque.

alter table public.profiles add column if not exists hidden boolean not null default false;

-- Tom est masqué ; Camille (admin mais coiffeur) reste visible.
update public.profiles set hidden = (role = 'admin' and display_name ilike 'tom%');

create or replace function public.is_admin_user(uid uuid)  -- = compte masqué
returns boolean language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profiles where id = uid and hidden);
$$;
grant execute on function public.is_admin_user(uuid) to authenticated;

-- Photos : un gérant ne voit pas celles d'un compte masqué
drop policy if exists "tx lire" on public.transformations;
create policy "tx lire" on public.transformations
  for select to authenticated
  using (coiffeur_id = auth.uid() or public.is_admin()
         or (public.is_gerant() and salon_id = public.my_salon() and not public.is_admin_user(coiffeur_id)));

-- Classement de l'équipe : sans les comptes masqués
create or replace function public.salon_stats(s text, since timestamptz)
returns table (coiffeur text, total bigint)
language sql stable security definer set search_path = public as $$
  select coiffeur_name, count(*)
  from public.transformations
  where salon_id = s and created_at >= since
    and not public.is_admin_user(coiffeur_id)
    and (public.is_admin() or public.my_salon() = s or public.works_in(s))
  group by coiffeur_name
  order by 2 desc, 1;
$$;

-- Suivi des clients : sans les photos des comptes masqués (sauf pour un admin)
create or replace function public.salon_activity(s text, since timestamptz)
returns table (salon_id text, coiffeur text, kind text, total bigint)
language sql stable security definer set search_path = public as $$
  select e.salon_id, e.coiffeur_name, e.kind, count(distinct e.transformation_id)
  from public.client_events e
  left join public.transformations t on t.id = e.transformation_id
  where e.created_at >= since
    and (public.is_admin() or not public.is_admin_user(t.coiffeur_id))
    and ((public.is_admin() and (s is null or e.salon_id = s)) or (public.is_gerant() and e.salon_id = public.my_salon() and (s is null or s = e.salon_id)))
  group by 1, 2, 3;
$$;

-- Équipe : les comptes masqués n'apparaissent pas aux gérants
create or replace function public.team_members(s text)
returns table (user_id uuid, display_name text, role text, home_salon text, photos bigint, last_photo timestamptz)
language sql stable security definer set search_path = public as $$
  select p.id, p.display_name, p.role, p.salon_id,
    (select count(*) from public.transformations t where t.coiffeur_id = p.id and t.salon_id = s),
    (select max(created_at) from public.transformations t where t.coiffeur_id = p.id and t.salon_id = s)
  from public.profiles p
  where public.can_manage(s) and not p.hidden
    and (p.salon_id = s or exists (select 1 from public.member_salons m where m.user_id = p.id and m.salon_id = s))
  order by p.role desc, p.display_name;
$$;
