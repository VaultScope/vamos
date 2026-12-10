-- Some catalog entries (filebrowser, gitea, …) listed OCD_APP_SLUG as a customer setting. The
-- storefront sends every listed setting, and the order API refuses reserved keys, so those apps
-- could not be ordered at all. The platform sets OCD_APP_SLUG itself; remove it (and the other
-- reserved keys) from every app's customer settings.
UPDATE ocd_app_templates t
SET env_schema = COALESCE((
        SELECT jsonb_agg(item)
        FROM jsonb_array_elements(t.env_schema) AS item
        WHERE UPPER(COALESCE(item->>'key', item->>'env_variable', '')) NOT IN
              ('OCD_APP_SLUG', 'APP_IMAGE', 'STARTUP_COMMAND', 'STARTUP', 'DOCKER_HOST', 'LD_PRELOAD', 'LD_LIBRARY_PATH')
    ), '[]'::jsonb),
    updated_at = now()
WHERE jsonb_typeof(t.env_schema) = 'array'
  AND EXISTS (
        SELECT 1 FROM jsonb_array_elements(t.env_schema) AS item
        WHERE UPPER(COALESCE(item->>'key', item->>'env_variable', '')) IN
              ('OCD_APP_SLUG', 'APP_IMAGE', 'STARTUP_COMMAND', 'STARTUP', 'DOCKER_HOST', 'LD_PRELOAD', 'LD_LIBRARY_PATH')
  );
