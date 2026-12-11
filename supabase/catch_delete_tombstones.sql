-- Catch edits already ride on sync_angler_catches (last updated_at wins).
-- Deletes need a tombstone: a later sync must not put the catch back.
-- Accounts stay on the custom login RPCs. The anon key still cannot read angler_catches.
-- p_deletes defaults to an empty array so older clients that omit it keep syncing.

alter table public.angler_catches
  add column if not exists deleted_at timestamptz;

create index if not exists angler_catches_account_active_idx
  on public.angler_catches (account_id, caught_at desc)
  where deleted_at is null;

create index if not exists angler_catches_account_deleted_idx
  on public.angler_catches (account_id)
  where deleted_at is not null;

-- Species filter is an equality match plus created_at order. Spot and angler
-- filters are contains-matches, which a btree index would not help.
create index if not exists feed_posts_species_created_idx
  on public.feed_posts (species, created_at desc)
  where species is not null;

drop function if exists public.sync_angler_catches(text, text, jsonb, jsonb);

create or replace function public.sync_angler_catches(
  p_username_key text,
  p_password_hash text,
  p_changes jsonb,
  p_known_photo_ids jsonb,
  p_deletes jsonb default '[]'::jsonb
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_account public.angler_accounts%rowtype;
  v_item jsonb;
  v_client text;
  v_photo text;
  v_updated timestamptz;
  v_caught timestamptz;
  v_deleted timestamptz;
  v_telemetry jsonb;
  v_known text[];
  v_catches jsonb;
  v_deleted_ids jsonb;
begin
  v_account := public.assert_angler(p_username_key, p_password_hash);

  if p_changes is null or jsonb_typeof(p_changes) <> 'array' then
    p_changes := '[]'::jsonb;
  end if;
  if jsonb_array_length(p_changes) > 300 then
    raise exception 'TOO_MANY_CATCHES';
  end if;
  if p_known_photo_ids is null or jsonb_typeof(p_known_photo_ids) <> 'array' then
    p_known_photo_ids := '[]'::jsonb;
  end if;
  if p_deletes is null or jsonb_typeof(p_deletes) <> 'array' then
    p_deletes := '[]'::jsonb;
  end if;
  if jsonb_array_length(p_deletes) > 5000 then
    raise exception 'TOO_MANY_DELETES';
  end if;

  select coalesce(array_agg(value), '{}')
    into v_known
  from jsonb_array_elements_text(p_known_photo_ids) as known(value)
  where known.value ~ '^[A-Za-z0-9_-]{4,80}$';

  -- Tombstones first, so a change in the same payload cannot recreate the catch.
  for v_item in select value from jsonb_array_elements(p_deletes)
  loop
    begin
      v_client := left(trim(coalesce(v_item->>'clientId', '')), 80);
      if v_client !~ '^[A-Za-z0-9_-]{4,80}$' then
        continue;
      end if;

      begin
        v_deleted := nullif(v_item->>'deletedAt', '')::timestamptz;
      exception when others then
        v_deleted := null;
      end;
      if v_deleted is null then
        v_deleted := now();
      end if;

      insert into public.angler_catches (
        account_id, client_id, photo_data, updated_at, deleted_at
      )
      values (
        v_account.id,
        v_client,
        null,
        v_deleted,
        v_deleted
      )
      on conflict (account_id, client_id) do update
      set
        deleted_at = greatest(
          coalesce(public.angler_catches.deleted_at, excluded.deleted_at),
          excluded.deleted_at
        ),
        photo_data = null,
        updated_at = greatest(public.angler_catches.updated_at, excluded.updated_at);
    exception when others then
      continue;
    end;
  end loop;

  for v_item in select value from jsonb_array_elements(p_changes)
  loop
    begin
      v_client := left(trim(coalesce(v_item->>'clientId', '')), 80);
      if v_client !~ '^[A-Za-z0-9_-]{4,80}$' then
        continue;
      end if;

      v_photo := nullif(trim(coalesce(v_item->>'photoData', '')), '');
      if v_photo is not null and (
        char_length(v_photo) > 600000
        or v_photo !~ '^data:image/jpeg;base64,[A-Za-z0-9+/=]+$'
      ) then
        v_photo := null;
      end if;

      begin
        v_updated := nullif(v_item->>'updatedAt', '')::timestamptz;
      exception when others then
        v_updated := null;
      end;
      if v_updated is null then
        v_updated := now();
      end if;

      begin
        v_caught := nullif(v_item->>'timestamp', '')::timestamptz;
      exception when others then
        v_caught := null;
      end;
      if v_caught is null then
        v_caught := v_updated;
      end if;

      v_telemetry := v_item->'telemetry';
      if v_telemetry is null or jsonb_typeof(v_telemetry) <> 'object' then
        v_telemetry := '{}'::jsonb;
      end if;

      insert into public.angler_catches (
        account_id, client_id, species_id, species_name, cantonese, tier, rarity,
        length_cm, weight_kg, spot_id, spot_name, bait, telemetry, photo_data,
        caught_at, updated_at, deleted_at
      )
      values (
        v_account.id,
        v_client,
        left(trim(coalesce(v_item->>'speciesId', '')), 80),
        left(trim(coalesce(v_item->>'speciesName', '')), 80),
        left(trim(coalesce(v_item->>'cantonese', '')), 80),
        least(10, greatest(0, coalesce((nullif(v_item->>'tier', ''))::integer, 1))),
        left(trim(coalesce(v_item->>'rarity', '')), 40),
        (nullif(v_item->>'length', ''))::numeric,
        (nullif(v_item->>'weight', ''))::numeric,
        left(trim(coalesce(v_item->>'spotId', '')), 80),
        left(trim(coalesce(v_item->>'spotName', '')), 120),
        left(trim(coalesce(v_item->>'bait', '')), 120),
        v_telemetry,
        v_photo,
        v_caught,
        v_updated,
        null
      )
      on conflict (account_id, client_id) do update
      set
        species_id = excluded.species_id,
        species_name = excluded.species_name,
        cantonese = excluded.cantonese,
        tier = excluded.tier,
        rarity = excluded.rarity,
        length_cm = excluded.length_cm,
        weight_kg = excluded.weight_kg,
        spot_id = excluded.spot_id,
        spot_name = excluded.spot_name,
        bait = excluded.bait,
        telemetry = excluded.telemetry,
        photo_data = coalesce(excluded.photo_data, public.angler_catches.photo_data),
        caught_at = excluded.caught_at,
        updated_at = excluded.updated_at
      where public.angler_catches.deleted_at is null
        and public.angler_catches.updated_at <= excluded.updated_at;
    exception when others then
      continue;
    end;
  end loop;

  select coalesce(jsonb_agg(jsonb_build_object(
    'clientId', c.client_id,
    'speciesId', c.species_id,
    'speciesName', c.species_name,
    'cantonese', c.cantonese,
    'tier', c.tier,
    'rarity', c.rarity,
    'length', c.length_cm,
    'weight', c.weight_kg,
    'spotId', c.spot_id,
    'spotName', c.spot_name,
    'bait', c.bait,
    'telemetry', c.telemetry,
    'timestamp', c.caught_at,
    'updatedAt', c.updated_at,
    'hasPhoto', c.photo_data is not null,
    'photoData', case
      when c.client_id = any(v_known) then null
      else c.photo_data
    end
  ) order by c.caught_at desc), '[]'::jsonb)
    into v_catches
  from public.angler_catches c
  where c.account_id = v_account.id
    and c.deleted_at is null;

  select coalesce(jsonb_agg(jsonb_build_object(
    'clientId', c.client_id,
    'deletedAt', c.deleted_at
  )), '[]'::jsonb)
    into v_deleted_ids
  from public.angler_catches c
  where c.account_id = v_account.id
    and c.deleted_at is not null;

  return jsonb_build_object('catches', v_catches, 'deletedIds', v_deleted_ids);
end;
$$;

revoke all on function public.sync_angler_catches(text, text, jsonb, jsonb, jsonb) from public, anon, authenticated;
grant execute on function public.sync_angler_catches(text, text, jsonb, jsonb, jsonb) to anon;

notify pgrst, 'reload schema';
