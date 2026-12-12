-- Private catch-log sync and feed-post ownership.
-- Accounts stay on the custom register_angler_account / login_angler_account RPCs.
-- The anon key can call only these functions. It cannot read angler_catches or angler_accounts.
-- Every private call checks username_key + salted password hash inside the function.
-- Supabase Auth is not used: the hash is the credential the existing login RPC already checks.

alter table public.feed_posts
  add column if not exists author_account_id uuid references public.angler_accounts(id);

create index if not exists feed_posts_author_account_idx
  on public.feed_posts (author_account_id);

create table if not exists public.angler_catches (
  account_id uuid not null references public.angler_accounts(id) on delete cascade,
  client_id text not null,
  species_id text not null default '',
  species_name text not null default '',
  cantonese text not null default '',
  tier integer not null default 1,
  rarity text not null default '',
  length_cm numeric,
  weight_kg numeric,
  spot_id text not null default '',
  spot_name text not null default '',
  bait text not null default '',
  telemetry jsonb not null default '{}'::jsonb,
  photo_data text,
  caught_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  primary key (account_id, client_id),
  constraint angler_catches_client_id_chk check (client_id ~ '^[A-Za-z0-9_-]{4,80}$'),
  constraint angler_catches_photo_chk check (photo_data is null or char_length(photo_data) <= 600000)
);

create index if not exists angler_catches_account_updated_idx
  on public.angler_catches (account_id, updated_at desc);

alter table public.angler_catches enable row level security;
revoke all on table public.angler_catches from public, anon, authenticated;

-- Direct inserts let any visitor set author_username. New posts go through create_feed_post.
drop policy if exists feed_posts_public_insert on public.feed_posts;

create or replace function public.login_angler_account(p_username_key text, p_password_hash text)
returns jsonb
language sql
security definer
set search_path = public
as $$
  select jsonb_build_object(
    'id', id,
    'username', username,
    'district', district,
    'createdAt', (extract(epoch from created_at) * 1000)::bigint
  )
  from public.angler_accounts
  where username_key = lower(trim(p_username_key))
    and password_hash = trim(p_password_hash)
  limit 1;
$$;

create or replace function public.register_angler_account(
  p_username text,
  p_password_hash text,
  p_district text default 'Hong Kong'
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_key text;
  v_row public.angler_accounts%rowtype;
begin
  v_key := lower(trim(p_username));
  if char_length(v_key) < 2 then
    raise exception 'USERNAME_TOO_SHORT';
  end if;
  if char_length(trim(p_password_hash)) < 32 then
    raise exception 'INVALID_HASH';
  end if;
  insert into public.angler_accounts (username_key, username, password_hash, district)
  values (
    v_key,
    trim(p_username),
    trim(p_password_hash),
    coalesce(nullif(trim(p_district), ''), 'Hong Kong')
  )
  returning * into v_row;
  return jsonb_build_object(
    'id', v_row.id,
    'username', v_row.username,
    'district', v_row.district,
    'createdAt', (extract(epoch from v_row.created_at) * 1000)::bigint
  );
exception
  when unique_violation then
    raise exception 'USERNAME_TAKEN';
end;
$$;

create or replace function public.assert_angler(p_username_key text, p_password_hash text)
returns public.angler_accounts
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row public.angler_accounts%rowtype;
begin
  if p_username_key is null or p_password_hash is null or char_length(trim(p_password_hash)) < 32 then
    raise exception 'INVALID_LOGIN';
  end if;
  select * into v_row
  from public.angler_accounts
  where username_key = lower(trim(p_username_key))
    and password_hash = trim(p_password_hash);
  if not found then
    raise exception 'INVALID_LOGIN';
  end if;
  return v_row;
end;
$$;

create or replace function public.sync_angler_catches(
  p_username_key text,
  p_password_hash text,
  p_changes jsonb,
  p_known_photo_ids jsonb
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
  v_telemetry jsonb;
  v_known text[];
  v_catches jsonb;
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

  select coalesce(array_agg(value), '{}')
    into v_known
  from jsonb_array_elements_text(p_known_photo_ids) as known(value)
  where known.value ~ '^[A-Za-z0-9_-]{4,80}$';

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
        caught_at, updated_at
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
        v_updated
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
      where public.angler_catches.updated_at <= excluded.updated_at;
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
  where c.account_id = v_account.id;

  return jsonb_build_object('catches', v_catches);
end;
$$;

create or replace function public.create_feed_post(
  p_username_key text,
  p_password_hash text,
  p_kind text,
  p_title text,
  p_notes text,
  p_species text,
  p_size_cm numeric,
  p_spot_name text,
  p_photo_path text
)
returns uuid
language plpgsql
security definer
set search_path = public
as $$
declare
  v_account public.angler_accounts%rowtype;
  v_kind text;
  v_path text;
  v_url text;
  v_id uuid;
begin
  v_account := public.assert_angler(p_username_key, p_password_hash);
  v_kind := lower(trim(coalesce(p_kind, '')));
  if v_kind not in ('catch', 'event', 'checkin') then
    raise exception 'INVALID_KIND';
  end if;

  v_path := nullif(trim(coalesce(p_photo_path, '')), '');
  if v_path is not null and v_path !~ '^posts/[0-9a-f-]{36}\.jpg$' then
    raise exception 'INVALID_PHOTO';
  end if;
  if v_kind in ('catch', 'checkin') and v_path is null then
    raise exception 'PHOTO_REQUIRED';
  end if;

  if v_path is null then
    v_url := null;
  else
    v_url := 'https://qqxrmxwobsjoahdwopsw.supabase.co/storage/v1/object/public/catch-photos/' || v_path;
  end if;

  insert into public.feed_posts (
    author_username, author_account_id, kind, title, notes, species, size_cm, spot_name, photo_path, photo_url
  )
  values (
    v_account.username,
    v_account.id,
    v_kind,
    nullif(left(trim(coalesce(p_title, '')), 80), ''),
    nullif(left(trim(coalesce(p_notes, '')), 500), ''),
    nullif(left(trim(coalesce(p_species, '')), 80), ''),
    case when p_size_cm is null or p_size_cm <= 0 or p_size_cm > 400 then null else p_size_cm end,
    nullif(left(trim(coalesce(p_spot_name, '')), 80), ''),
    v_path,
    v_url
  )
  returning id into v_id;

  return v_id;
end;
$$;

create or replace function public.delete_own_feed_post(
  p_username_key text,
  p_password_hash text,
  p_post_id uuid
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_account public.angler_accounts%rowtype;
  v_post public.feed_posts%rowtype;
  v_owned boolean;
  v_photo_deleted boolean := false;
begin
  v_account := public.assert_angler(p_username_key, p_password_hash);
  select * into v_post from public.feed_posts where id = p_post_id;
  if not found then
    raise exception 'NOT_FOUND';
  end if;

  -- Account id is authoritative for posts created by create_feed_post.
  -- Older rows only stored a browser-supplied username, so the password-checked
  -- account may delete those only when the username key matches.
  -- Comparisons with NULL must stay boolean false; IF NOT NULL does not raise.
  v_owned := (
    v_post.author_account_id is not null
    and v_post.author_account_id = v_account.id
  ) or (
    v_post.author_account_id is null
    and lower(trim(v_post.author_username)) = v_account.username_key
  );
  if v_owned is not true then
    raise exception 'NOT_OWNER';
  end if;

  if v_post.photo_path is not null and v_post.photo_path ~ '^posts/[0-9a-fA-F-]{36}\.jpg$' then
    begin
      -- Supabase blocks storage deletes unless this transaction-local flag is set.
      perform set_config('storage.allow_delete_query', 'true', true);
      delete from storage.objects
      where bucket_id = 'catch-photos'
        and name = v_post.photo_path;
      v_photo_deleted := true;
    exception when others then
      v_photo_deleted := false;
    end;
  end if;

  delete from public.feed_posts where id = v_post.id;
  return jsonb_build_object('deleted', true, 'photoDeleted', v_photo_deleted);
end;
$$;

revoke all on function public.assert_angler(text, text) from public, anon, authenticated;
revoke all on function public.sync_angler_catches(text, text, jsonb, jsonb) from public;
revoke all on function public.create_feed_post(text, text, text, text, text, text, numeric, text, text) from public;
revoke all on function public.delete_own_feed_post(text, text, uuid) from public;
revoke all on function public.login_angler_account(text, text) from public;
revoke all on function public.register_angler_account(text, text, text) from public;

grant execute on function public.login_angler_account(text, text) to anon;
grant execute on function public.register_angler_account(text, text, text) to anon;
grant execute on function public.sync_angler_catches(text, text, jsonb, jsonb) to anon;
grant execute on function public.create_feed_post(text, text, text, text, text, text, numeric, text, text) to anon;
grant execute on function public.delete_own_feed_post(text, text, uuid) to anon;
