-- Nodvard Deck: listing as the signed usage agreement (Nutzungsvereinbarung, 10.12.2026) requires.
-- §4(1): say it is based on Nodvard Deck, developed by Nico Benks, run and supported by VaultScope alone.
-- §4(4): licence shown as "PolyForm Noncommercial 1.0.0, hosted with permission from Nodvard".
-- §1(1): the software is the one published at github.com/Nodvard/deck.
-- §2(1)a/§2(5): the rights cover VaultScope's own or rented servers only, so no deployment onto a
-- customer's own server (BYO VPS).
UPDATE ocd_app_templates
SET description = 'Based on Nodvard Deck, developed by Nico Benks. VaultScope alone operates it and provides support. Runs rootless under /home/container. Licence: PolyForm Noncommercial 1.0.0, hosted with permission from Nodvard.',
    description_de = 'Beruht auf Nodvard Deck, entwickelt von Nico Benks. Betrieb und Kundenbetreuung liegen allein bei VaultScope. Läuft rootless unter /home/container. Lizenz: PolyForm Noncommercial 1.0.0, gehostet mit Erlaubnis von Nodvard.',
    source_code_url = 'https://github.com/Nodvard/deck',
    allow_byo_vps = false,
    updated_at = now()
WHERE slug = 'nodvard-deck';
