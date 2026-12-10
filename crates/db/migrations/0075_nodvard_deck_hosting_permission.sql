-- Nodvard Deck: VaultScope hosts it with Nodvard's written permission (not a commercial
-- licence held by VaultScope), and the Pelican egg now runs the pinned 0.15.2 image
-- instead of the floating `test` tag (which was 0.14.3).
UPDATE ocd_app_templates
SET description = 'Nodvard Deck for Pelican. Runs rootless under /home/container. Licensed under PolyForm-Noncommercial-1.0.0; VaultScope hosts it with written permission from Nodvard, including for business customers.',
    description_de = 'Nodvard Deck für Pelican. Läuft rootless unter /home/container. Lizenziert unter PolyForm-Noncommercial-1.0.0; VaultScope hostet es mit schriftlicher Genehmigung von Nodvard, auch für Geschäftskunden.',
    default_tag = '0.15.2',
    compose_template = (compose_template - 'commercial_license_holder')
        || '{"hosting_permission":"Written permission from Nodvard, including for business customers"}'::jsonb,
    updated_at = now()
WHERE slug = 'nodvard-deck';
