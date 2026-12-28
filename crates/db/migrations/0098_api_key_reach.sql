-- An API key or a connected app can be limited to single services, and to groups of apps (whatever
-- is in the group at that moment). NULL in both columns: the whole account, as before. Services or
-- groups that no longer exist open nothing, so a limited key never gets more than it was given.
ALTER TABLE customer_api_keys
    ADD COLUMN only_services UUID[],
    ADD COLUMN only_groups UUID[];

-- What was chosen while an app asked, until the app fetches its access.
ALTER TABLE app_grants
    ADD COLUMN only_services UUID[],
    ADD COLUMN only_groups UUID[];
