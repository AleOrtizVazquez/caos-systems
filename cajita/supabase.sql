-- =============================================================
-- CAJITA · por CAOS Systems
-- Pega TODO este archivo en Supabase > SQL Editor > New query > Run
-- Se puede correr varias veces sin romper nada.
-- =============================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- Tablas ----------

create table if not exists public.cajitas (
  id           text primary key,
  nombre       text not null check (char_length(nombre) between 1 and 40),
  codigo_hash  text not null unique,
  abre_en      timestamptz not null,
  creada       timestamptz not null default now()
);

create table if not exists public.regalos (
  id         uuid primary key default gen_random_uuid(),
  cajita_id  text not null references public.cajitas(id) on delete cascade,
  de         text check (char_length(de) <= 40),
  mensaje    text not null check (char_length(mensaje) between 1 and 600),
  foto       text check (foto ~ '^[0-9a-f-]{36}\.jpg$'),
  envoltura  smallint not null default 0 check (envoltura between 0 and 5),
  oculto     boolean not null default false,
  creado     timestamptz not null default now()
);

create index if not exists regalos_cajita_idx on public.regalos (cajita_id, creado);

-- Nadie toca las tablas directamente: todo pasa por las funciones de abajo.
alter table public.cajitas enable row level security;
alter table public.regalos enable row level security;
revoke all on public.cajitas, public.regalos from anon, authenticated;

-- ---------- Utilidades ----------

create or replace function public._cajita_hash(p_codigo text)
returns text language sql immutable
set search_path = public, extensions
as $$
  select encode(extensions.digest(upper(regexp_replace(coalesce(p_codigo, ''), '[^A-Za-z0-9]', '', 'g')), 'sha256'), 'hex');
$$;

create or replace function public._cajita_aleatorio(p_alfabeto text, p_largo int)
returns text language plpgsql volatile
set search_path = public, extensions
as $$
declare
  v text := '';
  b bytea := extensions.gen_random_bytes(p_largo);
begin
  for i in 0 .. p_largo - 1 loop
    v := v || substr(p_alfabeto, 1 + (get_byte(b, i) % length(p_alfabeto)), 1);
  end loop;
  return v;
end $$;

-- Lo que devuelve una cajita. Los mensajes solo van si p_con_contenido y ya se abrió.
create or replace function public._cajita_json(p_id text, p_con_contenido boolean)
returns json language plpgsql stable
set search_path = public
as $$
declare
  c public.cajitas;
  v_abierta boolean;
begin
  select * into c from public.cajitas where id = p_id;
  if not found then return null; end if;
  v_abierta := now() >= c.abre_en;

  return json_build_object(
    'id', c.id,
    'nombre', c.nombre,
    'abre_en', c.abre_en,
    'abierta', v_abierta,
    'ahora', now(),
    'total', (select count(*) from public.regalos r where r.cajita_id = c.id and not r.oculto),
    'regalos', coalesce((
      select json_agg(
        case when p_con_contenido and v_abierta then
          json_build_object('id', r.id, 'envoltura', r.envoltura, 'de', r.de,
                            'mensaje', r.mensaje, 'foto', r.foto, 'creado', r.creado)
        else
          json_build_object('envoltura', r.envoltura)
        end
        order by r.creado)
      from public.regalos r
      where r.cajita_id = c.id and not r.oculto
    ), '[]'::json)
  );
end $$;

-- ---------- Funciones públicas ----------

-- Crear una cajita. Devuelve el id (para el enlace) y el código secreto (la llave).
create or replace function public.crear_cajita(p_nombre text)
returns json language plpgsql volatile security definer
set search_path = public, extensions
as $$
declare
  v_nombre text := btrim(coalesce(p_nombre, ''));
  v_id text;
  v_codigo text;
  v_anio int := extract(year from (now() at time zone 'America/Mexico_City'))::int;
  v_abre timestamptz;
begin
  if char_length(v_nombre) not between 1 and 40 then
    raise exception 'nombre_invalido';
  end if;

  -- Se abre el próximo 25 de diciembre a las 00:00 (hora del centro de México).
  v_abre := make_timestamptz(v_anio, 12, 25, 0, 0, 0, 'America/Mexico_City');
  if now() >= v_abre + interval '1 day' then
    v_abre := make_timestamptz(v_anio + 1, 12, 25, 0, 0, 0, 'America/Mexico_City');
  end if;

  loop
    v_id := public._cajita_aleatorio('abcdefghjkmnpqrstuvwxyz23456789', 6);
    exit when not exists (select 1 from public.cajitas where id = v_id);
  end loop;

  loop
    v_codigo := public._cajita_aleatorio('ABCDEFGHJKMNPQRSTUVWXYZ23456789', 8);
    exit when not exists (select 1 from public.cajitas where codigo_hash = public._cajita_hash(v_codigo));
  end loop;

  insert into public.cajitas (id, nombre, codigo_hash, abre_en)
  values (v_id, v_nombre, public._cajita_hash(v_codigo), v_abre);

  return json_build_object('id', v_id, 'codigo', substr(v_codigo, 1, 4) || '-' || substr(v_codigo, 5, 4));
end $$;

-- Ver una cajita como visitante: nombre, cuántos regalos, fecha. Nunca el contenido.
create or replace function public.ver_cajita(p_id text)
returns json language sql stable security definer
set search_path = public
as $$ select public._cajita_json(lower(btrim(p_id)), false); $$;

-- Entrar como dueño con el código. Si ya es la fecha, trae los mensajes.
create or replace function public.abrir_cajita(p_codigo text)
returns json language plpgsql stable security definer
set search_path = public, extensions
as $$
declare v_id text;
begin
  select id into v_id from public.cajitas where codigo_hash = public._cajita_hash(p_codigo);
  if v_id is null then raise exception 'codigo_invalido'; end if;
  return public._cajita_json(v_id, true);
end $$;

-- Dejar un regalo.
create or replace function public.dejar_regalo(
  p_id text, p_de text, p_mensaje text, p_foto text, p_envoltura int)
returns json language plpgsql volatile security definer
set search_path = public
as $$
declare
  v_id text := lower(btrim(coalesce(p_id, '')));
  v_de text := nullif(btrim(coalesce(p_de, '')), '');
  v_mensaje text := btrim(coalesce(p_mensaje, ''));
  v_total int;
begin
  if not exists (select 1 from public.cajitas where id = v_id) then
    raise exception 'cajita_no_existe';
  end if;
  if char_length(v_mensaje) not between 1 and 600 then raise exception 'mensaje_invalido'; end if;
  if v_de is not null and char_length(v_de) > 40 then raise exception 'nombre_invalido'; end if;

  select count(*) into v_total from public.regalos where cajita_id = v_id;
  if v_total >= 300 then raise exception 'cajita_llena'; end if;

  insert into public.regalos (cajita_id, de, mensaje, foto, envoltura)
  values (v_id, v_de, v_mensaje, nullif(p_foto, ''), greatest(0, least(5, coalesce(p_envoltura, 0))));

  return json_build_object('total', v_total + 1);
end $$;

-- El dueño puede esconder un regalo que no le guste.
create or replace function public.ocultar_regalo(p_codigo text, p_regalo uuid)
returns json language plpgsql volatile security definer
set search_path = public, extensions
as $$
declare v_id text;
begin
  select id into v_id from public.cajitas where codigo_hash = public._cajita_hash(p_codigo);
  if v_id is null then raise exception 'codigo_invalido'; end if;
  update public.regalos set oculto = true where id = p_regalo and cajita_id = v_id;
  return public._cajita_json(v_id, true);
end $$;

-- Las funciones internas no se llaman desde fuera.
revoke all on function public._cajita_hash(text), public._cajita_aleatorio(text, int),
  public._cajita_json(text, boolean) from public, anon, authenticated;

grant execute on function public.crear_cajita(text), public.ver_cajita(text),
  public.abrir_cajita(text), public.dejar_regalo(text, text, text, text, int),
  public.ocultar_regalo(text, uuid) to anon, authenticated;

-- ---------- Fotos ----------
-- Carpeta pública con nombres imposibles de adivinar. El nombre de cada foto
-- solo lo devuelve abrir_cajita, al dueño y después de la fecha.
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('cajita-fotos', 'cajita-fotos', true, 1572864, array['image/jpeg'])
on conflict (id) do update
  set public = true, file_size_limit = 1572864, allowed_mime_types = array['image/jpeg'];

drop policy if exists "cajita subir fotos" on storage.objects;
create policy "cajita subir fotos" on storage.objects
  for insert to anon, authenticated
  with check (bucket_id = 'cajita-fotos' and name ~ '^[0-9a-f-]{36}\.jpg$');
