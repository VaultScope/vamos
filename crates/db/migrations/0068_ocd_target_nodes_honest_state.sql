-- BYO VPS targets were stored as 'ready' with a fixed Docker version, and customers' SSH private
-- keys were kept even though no code ever connects over SSH. Record only what is known.

-- 1. Delete stored SSH private keys: nothing uses them, and they are high-value secrets.
UPDATE ocd_target_nodes SET encrypted_ssh_key = NULL WHERE encrypted_ssh_key IS NOT NULL;

-- 2. No Docker version has ever been detected.
ALTER TABLE ocd_target_nodes ALTER COLUMN docker_version DROP NOT NULL;
ALTER TABLE ocd_target_nodes ALTER COLUMN docker_version DROP DEFAULT;
UPDATE ocd_target_nodes SET docker_version = NULL;

-- 3. No node has ever been checked, so none is known to be ready.
ALTER TABLE ocd_target_nodes ALTER COLUMN status SET DEFAULT 'unverified';
UPDATE ocd_target_nodes SET status = 'unverified', last_checked_at = NULL WHERE status = 'ready';
