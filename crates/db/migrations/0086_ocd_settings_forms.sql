-- The settings of apps and game servers become custom forms, so they are edited in CAMOS under
-- Service Forms like the order forms of products.
--
-- `ocd_app_templates.env_schema` stays the list every client reads (storefront, order checks,
-- compose export). From now on it is written from the linked form whenever that form is saved
-- (crates/api/src/app_forms.rs). An app without a form keeps the list it has.
--
-- Only adds: one nullable column, one form per app with settings, and extra attributes
-- (`type`, `advanced`, `min`, `max`, `on`, `off`) in the existing entries. Keys, labels,
-- defaults, required and secret flags stay as they were.

ALTER TABLE ocd_app_templates
    ADD COLUMN IF NOT EXISTS service_form_id UUID REFERENCES service_forms(id);

CREATE INDEX IF NOT EXISTS idx_ocd_app_templates_service_form_id
    ON ocd_app_templates (service_form_id)
    WHERE service_form_id IS NOT NULL;

WITH entries AS (
    SELECT t.id AS app,
           t.slug,
           e.ordinality AS n,
           e.value AS s,
           COALESCE(e.value->>'key', e.value->>'env_variable') AS key,
           COALESCE(e.value->>'default', '') AS def
    FROM ocd_app_templates t
    CROSS JOIN LATERAL jsonb_array_elements(
        CASE WHEN jsonb_typeof(t.env_schema) = 'array' THEN t.env_schema ELSE '[]'::jsonb END
    ) WITH ORDINALITY e
    WHERE t.service_form_id IS NULL
),
typed AS (
    SELECT *,
           CASE
               WHEN s->>'secret' = 'true' THEN 'password'
               WHEN jsonb_typeof(s->'options') = 'array' THEN 'select'
               WHEN key IN ('TZ', 'GENERIC_TIMEZONE', 'PAPERLESS_TIME_ZONE', 'NODVARD_DECK_TIMEZONE') THEN 'timezone'
               WHEN lower(def) IN ('true', 'false') THEN 'checkbox'
               WHEN key IN ('CREATE_ADMIN', 'RUN_MIGRATIONS') AND def IN ('0', '1') THEN 'checkbox'
               WHEN key IN ('MAX_PLAYERS', 'MAXPLAYERS', 'WORLD_SIZE', 'NUM_AUTOSAVES', 'PUID', 'PGID') THEN 'number'
               ELSE 'text'
           END AS type,
           -- Shown under "More settings": things most people never change, and secrets that are
           -- created automatically when left empty.
           (
               def LIKE '%vaultscope.dev%'
               OR key IN (
                   'LISTMONK_app__address', 'LISTMONK_db__host', 'OLLAMA_HOST', 'OLLAMA_BASE_URL', 'OLLAMA_KEEP_ALIVE',
                   'DB_HOST', 'DB_TYPE', 'DB_USER', 'PUID', 'PGID', 'NODE_ENV', 'MEILI_ENV', 'RUST_LOG', 'MEMORY',
                   'VALKEY_EXTRA_FLAGS', 'DISABLE_IPV6', 'COLLECTOR_OTLP_ENABLED', 'TRAEFIK_PROVIDERS_DOCKER',
                   'AP_TELEMETRY_ENABLED', 'AP_EXECUTION_MODE', 'DOZZLE_NO_ANALYTICS', 'IMMICH_TELEMETRY_INCLUDE',
                   'AUTHENTIK_ERROR_REPORTING__ENABLED', 'N8N_SECURE_COOKIE', 'NODVARD_DECK_COOKIE_SECURE',
                   'NODVARD_DECK_TRUSTED_PROXIES', 'RUN_MIGRATIONS', 'CREATE_ADMIN', 'WEBSOCKET_ENABLED',
                   'REGISTRY_STORAGE_DELETE_ENABLED', 'IS_HTTPS_ENABLED', 'HOMEPAGE_ALLOWED_HOSTS', 'CRON_MIN',
                   'ND_SCANSCHEDULE', 'DEFAULT_WORKSPACE', 'PROMETHEUS_RETENTION_TIME', 'GEOLITE_LICENSE_KEY',
                   'LOADER_VERSION', 'FTB_MODPACK_VERSION_ID', 'VERSION_ID',
                   'WORDPRESS_DB_HOST', 'WORDPRESS_DB_NAME', 'WORDPRESS_DB_USER', 'WORDPRESS_DB_PASSWORD',
                   'APP_KEY', 'APP_SECRET', 'SECRET', 'SECRET_ENCRYPTION_KEY', 'SECRET_KEY_BASE', 'API_BEARER_TOKEN',
                   'AUTHELIA_JWT_SECRET', 'AUTHENTIK_SECRET_KEY', 'CMD_SESSION_SECRET', 'NC_AUTH_JWT_SECRET',
                   'NEXTAUTH_SECRET', 'VIKUNJA_SERVICE_JWTSECRET', 'WEBUI_SECRET_KEY', 'WOODPECKER_AGENT_SECRET'
               )
           )
           AND s->>'required' IS DISTINCT FROM 'true' AS advanced,
           CASE
               WHEN key = 'WORLD_SIZE' THEN 1000
               WHEN key IN ('MAX_PLAYERS', 'MAXPLAYERS', 'NUM_AUTOSAVES') THEN 1
           END AS min,
           CASE
               WHEN key = 'WORLD_SIZE' THEN 6000
               WHEN key = 'MAX_PLAYERS' AND slug = 'game-palworld' THEN 32
               WHEN key = 'MAXPLAYERS' AND slug = 'terraria-tshock' THEN 255
           END AS max
    FROM entries
    WHERE key IS NOT NULL AND key <> ''
),
fields AS (
    SELECT app, n,
           -- The field as CAMOS edits it.
           jsonb_strip_nulls(jsonb_build_object(
               'id', 'f_' || n,
               'label', COALESCE(NULLIF(btrim(s->>'label'), ''), key),
               'variable', key,
               'type', type,
               'required', COALESCE(s->>'required' = 'true', false),
               'options', CASE WHEN type = 'select'
                               THEN (SELECT string_agg(o, ', ') FROM jsonb_array_elements_text(s->'options') o)
                               ELSE '' END,
               'default', def,
               'help', COALESCE(btrim(s->>'help'), ''),
               'advanced', advanced,
               'min', min,
               'max', max,
               'on', CASE WHEN type = 'checkbox' THEN CASE WHEN def IN ('0', '1') THEN '1' WHEN def = upper(def) THEN 'TRUE' ELSE 'true' END END,
               'off', CASE WHEN type = 'checkbox' THEN CASE WHEN def IN ('0', '1') THEN '0' WHEN def = upper(def) THEN 'FALSE' ELSE 'false' END END
           )) AS field,
           -- The same setting as clients read it (what app_forms.rs writes for this field).
           jsonb_strip_nulls(jsonb_build_object(
               'key', key,
               'label', COALESCE(NULLIF(btrim(s->>'label'), ''), key),
               'type', type,
               'default', CASE WHEN type = 'password' AND def = '' THEN NULL ELSE def END,
               'required', CASE WHEN s->>'required' = 'true' THEN true END,
               'secret', CASE WHEN type = 'password' THEN true END,
               'options', CASE WHEN type = 'select' THEN s->'options' END,
               'help', NULLIF(btrim(s->>'help'), ''),
               'advanced', CASE WHEN advanced THEN true END,
               'min', min,
               'max', max,
               'on', CASE WHEN type = 'checkbox' THEN CASE WHEN def IN ('0', '1') THEN '1' WHEN def = upper(def) THEN 'TRUE' ELSE 'true' END END,
               'off', CASE WHEN type = 'checkbox' THEN CASE WHEN def IN ('0', '1') THEN '0' WHEN def = upper(def) THEN 'FALSE' ELSE 'false' END END
           )) AS entry
    FROM typed
),
forms AS MATERIALIZED (
    SELECT gen_random_uuid() AS form,
           f.app,
           t.name,
           CASE WHEN t.kind = 'game' THEN 'Settings of this game server' ELSE 'Settings of this app' END AS description,
           jsonb_agg(f.field ORDER BY f.n) AS fields,
           jsonb_agg(f.entry ORDER BY f.n) AS env
    FROM fields f
    JOIN ocd_app_templates t ON t.id = f.app
    GROUP BY f.app, t.name, t.kind
),
created AS (
    INSERT INTO service_forms (id, name, description, fields)
    SELECT form, name, description, fields FROM forms
)
UPDATE ocd_app_templates t
SET service_form_id = f.form,
    env_schema = f.env
FROM forms f
WHERE t.id = f.app;
