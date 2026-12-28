//! Self-service data export: the customer's account data as JSON files in a ZIP, emailed to
//! the account's (verified) address.
//!
//! The ZIP is written here without a compression library: entries are stored (method 0) with
//! a CRC-32, which every unzip tool reads. Secrets never leave: any object key that looks like a
//! password, token, hash or key is dropped at every depth (see [`is_secret_key`]), so service
//! configs and environment variables are exported without their secret values.

use serde_json::Value;
use sqlx::PgPool;
use uuid::Uuid;

/// Emails above this size are often refused by mail servers.
pub const MAX_EXPORT_BYTES: usize = 15 * 1024 * 1024;

/* ───────────────────────────── ZIP ───────────────────────────── */

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, slot) in table.iter_mut().enumerate() {
        let mut c = i as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for b in data {
        crc = table[((crc ^ u32::from(*b)) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// DOS date/time for the ZIP headers.
fn dos_datetime(t: chrono::DateTime<chrono::Utc>) -> (u16, u16) {
    use chrono::{Datelike, Timelike};
    let time = ((t.hour() as u16) << 11) | ((t.minute() as u16) << 5) | ((t.second() as u16) / 2);
    let date = (((t.year().clamp(1980, 2107) - 1980) as u16) << 9) | ((t.month() as u16) << 5) | (t.day() as u16);
    (time, date)
}

/// Builds a ZIP archive with stored (uncompressed) entries.
pub fn build_zip(files: &[(String, Vec<u8>)], now: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    let (time, date) = dos_datetime(now);
    let mut out = Vec::new();
    let mut central = Vec::new();
    for (name, data) in files {
        let crc = crc32(data);
        let offset = out.len() as u32;
        let size = data.len() as u32;
        let name_bytes = name.as_bytes();
        // Local file header. Flag bit 11: names are UTF-8.
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0x0800u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&time.to_le_bytes());
        out.extend_from_slice(&date.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(data);
        // Central directory entry.
        central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&0x0800u16.to_le_bytes());
        central.extend_from_slice(&0u16.to_le_bytes());
        central.extend_from_slice(&time.to_le_bytes());
        central.extend_from_slice(&date.to_le_bytes());
        central.extend_from_slice(&crc.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0u8; 12]); // extra len, comment len, disk, internal attrs, external attrs
        central.extend_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(name_bytes);
    }
    let central_offset = out.len() as u32;
    let central_len = central.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]); // disk numbers
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&central_len.to_le_bytes());
    out.extend_from_slice(&central_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/* ─────────────────────────── Redaction ─────────────────────────── */

/// Object keys whose values are never exported.
pub fn is_secret_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    [
        "pass", "pwd", "secret", "token", "hash", "totp", "_enc", "encrypted", "private", "api_key", "apikey",
        "license", "credential", "rcon", "jwt", "salt", "cookie", "session", "signature", "dsn", "database_url",
        "connection_string", "webhook",
    ]
        .iter()
        .any(|needle| k.contains(needle))
        || k.ends_with("_key")
        || k == "key"
}

pub fn redact(value: &mut Value) {
    match value {
        Value::Object(map) => {
            map.retain(|k, _| !is_secret_key(k));
            map.values_mut().for_each(redact);
        }
        Value::Array(items) => items.iter_mut().for_each(redact),
        _ => {}
    }
}

/* ─────────────────────────── Collection ─────────────────────────── */

/// (file name, SQL returning one JSON value, bound to the customer id as $1)
const QUERIES: &[(&str, &str)] = &[
    (
        "account.json",
        "SELECT to_jsonb(c) - 'notes' - 'stripe_customer_id' - 'external_id' - 'auth_version' - 'lifecycle_state'
         FROM customers c WHERE id = $1",
    ),
    ("services.json", "SELECT COALESCE(jsonb_agg(to_jsonb(s) - 'provider_resource_id' ORDER BY s.created_at), '[]') FROM services s WHERE customer_id = $1"),
    ("orders.json", "SELECT COALESCE(jsonb_agg(to_jsonb(o) - 'api_key_id' ORDER BY o.created_at), '[]') FROM order_checkouts o WHERE customer_id = $1"),
    (
        "invoices.json",
        "SELECT COALESCE(jsonb_agg(to_jsonb(i) || jsonb_build_object('line_items',
            (SELECT COALESCE(jsonb_agg(to_jsonb(l)), '[]') FROM invoice_line_items l WHERE l.invoice_id = i.id))
          ORDER BY i.issue_date), '[]')
         FROM invoices i WHERE customer_id = $1",
    ),
    (
        "support_tickets.json",
        "SELECT COALESCE(jsonb_agg(to_jsonb(t) - 'assignee_id' - 'mailbox' || jsonb_build_object('messages',
            (SELECT COALESCE(jsonb_agg(jsonb_build_object('from', m.author_type, 'content', m.content, 'created_at', m.created_at,
                     'attachments', m.attachments) ORDER BY m.created_at), '[]')
             FROM ticket_messages m WHERE m.ticket_id = t.id AND NOT m.internal),
            'offers', (SELECT COALESCE(jsonb_agg(to_jsonb(o) - 'ticket_id' - 'message_id' ORDER BY o.created_at), '[]') FROM ticket_offers o WHERE o.ticket_id = t.id))
          ORDER BY t.created_at), '[]')
         FROM tickets t WHERE customer_id = $1",
    ),
    (
        "forum_posts.json",
        "SELECT COALESCE(jsonb_agg(jsonb_build_object('discussion', t.title, 'category', t.category, 'text', p.body,
             'created_at', p.created_at, 'edited_at', p.edited_at,
             'removed_at', COALESCE(p.deleted_at, t.deleted_at), 'removed_reason', COALESCE(p.deleted_reason, t.deleted_reason))
          ORDER BY p.created_at), '[]')
         FROM forum_posts p JOIN forum_threads t ON t.id = p.thread_id WHERE p.customer_id = $1",
    ),
    ("hidden_notifications.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('title', n.title_en, 'hidden_at', d.created_at) ORDER BY d.created_at), '[]') FROM notice_dismissals d JOIN notices n ON n.id = d.notice_id WHERE d.customer_id = $1"),
    ("app_passwords.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('service', s.name, 'user_name', w.username, 'set_at', w.updated_at) ORDER BY w.updated_at), '[]') FROM service_web_logins w JOIN services s ON s.id = w.service_id WHERE s.customer_id = $1"),
    ("automatic_updates.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('service', s.name, 'on', u.enabled, 'weekdays', u.days, 'from_hour', u.from_hour, 'hours', u.hours, 'time_zone', u.time_zone, 'major_versions', u.major, 'last_result', u.result, 'last_from', u.from_version, 'last_to', u.to_version, 'last_at', u.finished_at) ORDER BY u.updated_at), '[]') FROM service_auto_updates u JOIN services s ON s.id = u.service_id WHERE s.customer_id = $1"),
    ("alerts.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('kind', kind, 'goes_to', hint, 'events', events, 'storage_percent', storage_percent, 'enabled', enabled, 'created_at', created_at, 'last_sent_at', last_sent_at) ORDER BY created_at), '[]') FROM customer_alert_channels WHERE customer_id = $1"),
    ("billing_emails.json", "SELECT COALESCE(jsonb_agg(to_jsonb(b)), '[]') FROM customer_billing_emails b WHERE customer_id = $1"),
    ("consents.json", "SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.consented_at), '[]') FROM customer_consents c WHERE customer_id = $1"),
    ("marketing_attribution.json", "SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY a.created_at), '[]') FROM analytics_conversions a WHERE customer_id = $1"),
    ("sessions.json", "SELECT COALESCE(jsonb_agg(to_jsonb(s) - 'id' - 'jti' - 'customer_id' - 'auth_version' ORDER BY s.created_at), '[]') FROM customer_sessions s WHERE customer_id = $1"),
    ("storage_links.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('service', s.name, 'path', l.path, 'expires_at', l.expires_at, 'opened', l.opened, 'created_at', l.created_at) ORDER BY l.created_at), '[]') FROM storage_shares l JOIN services s ON s.id = l.service_id WHERE s.customer_id = $1"),
    ("backup_copies.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('service', s.name, 'path', c.path, 'state', c.state, 'automatic', c.automatic, 'started_at', c.started_at) ORDER BY c.started_at), '[]') FROM backup_copies c JOIN services s ON s.id = c.service_id WHERE s.customer_id = $1"),
    ("moves_to_other_servers.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('services', service_ids, 'server', server_name, 'state', state, 'created_at', created_at, 'finished_at', finished_at) ORDER BY created_at), '[]') FROM ocd_moves WHERE customer_id = $1"),
    ("server_backups.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('service', s.name, 'folder', b.folder, 'connected_at', b.connected_at, 'last_ok_at', b.last_ok_at, 'last_failed_at', b.last_failed_at) ORDER BY b.created_at), '[]') FROM server_backups b JOIN services s ON s.id = b.service_id WHERE s.customer_id = $1"),
    ("firewalls.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('name', name, 'rules', rules, 'created_at', created_at) ORDER BY created_at), '[]') FROM customer_firewalls WHERE customer_id = $1"),
    ("ssh_keys.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('name', name, 'public_key', public_key, 'fingerprint', fingerprint, 'created_at', created_at) ORDER BY created_at), '[]') FROM customer_ssh_keys WHERE customer_id = $1"),
    // What they say may hold passwords, which this export leaves out.
    ("start_scripts.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('name', name, 'created_at', created_at, 'updated_at', updated_at) ORDER BY created_at), '[]') FROM customer_scripts WHERE customer_id = $1"),
    ("shared_access.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('service', s.name, 'service_id', g.service_id, 'yours', s.customer_id = $1, 'email', g.email, 'rights', g.rights, 'invited_at', g.created_at, 'accepted_at', g.accepted_at) ORDER BY g.created_at), '[]') FROM ocd_guests g JOIN services s ON s.id = g.service_id WHERE s.customer_id = $1 OR g.customer_id = $1"),
    ("passkeys.json", "SELECT COALESCE(jsonb_agg(jsonb_build_object('name', name, 'created_at', created_at, 'last_used_at', last_used_at) ORDER BY created_at), '[]') FROM customer_passkeys WHERE customer_id = $1"),
    ("coupon_uses.json", "SELECT COALESCE(jsonb_agg(to_jsonb(r) - 'payment_intent_id' ORDER BY r.created_at), '[]') FROM coupon_redemptions r WHERE customer_id = $1"),
    ("cancellations.json", "SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.created_at), '[]') FROM cancellation_requests c WHERE customer_id = $1"),
    ("api_keys.json", "SELECT COALESCE(jsonb_agg(to_jsonb(k) - 'key_hash' || jsonb_build_object('used_by',
             (SELECT COALESCE(jsonb_agg(to_jsonb(c) - 'key_id' ORDER BY c.last_seen_at), '[]') FROM api_key_clients c WHERE c.key_id = k.id)) ORDER BY k.created_at), '[]')
         FROM customer_api_keys k WHERE customer_id = $1"),
    ("ocd_domains.json", "SELECT COALESCE(jsonb_agg(to_jsonb(d) ORDER BY d.domain), '[]') FROM ocd_domains d WHERE customer_id = $1"),
    ("ocd_groups.json", "SELECT COALESCE(jsonb_agg(to_jsonb(g) ORDER BY g.created_at), '[]') FROM ocd_groups g WHERE customer_id = $1"),
    ("ocd_domain_addons.json", "SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY a.created_at), '[]') FROM ocd_domain_addons a WHERE customer_id = $1"),
    ("ocd_own_servers.json", "SELECT COALESCE(jsonb_agg(to_jsonb(n) ORDER BY n.created_at), '[]') FROM ocd_target_nodes n WHERE customer_id = $1"),
    (
        "discord_link.json",
        "SELECT COALESCE(jsonb_agg(jsonb_build_object('discord_user_id', d.discord_user_id, 'discord_username', d.discord_username,
            'linked_at', d.created_at)), '[]') FROM discord_links d WHERE customer_id = $1",
    ),
    (
        "activity.json",
        "SELECT COALESCE(jsonb_agg(jsonb_build_object('category', a.category, 'action', a.action, 'target', a.target,
            'detail', a.detail, 'created_at', a.created_at) ORDER BY a.created_at DESC), '[]')
         FROM (SELECT * FROM activity_log WHERE (actor_id = $1 AND actor_type IN ('customer'::actor_type, 'system'::actor_type)) OR target = $1::text
               ORDER BY created_at DESC LIMIT 5000) a",
    ),
];

const README: &str = "VaultScope data export\n\
=====================\n\
\n\
This archive contains the data stored for your VaultScope account, one JSON file per area:\n\
account, services, orders, invoices (with line items), support tickets (with messages),\n\
forum posts, billing emails, consents, cancellations, API keys (name and permissions only), OCD domains,\n\
groups, add-ons, own servers, shared access, SSH keys, the names of your start scripts, your Discord link and your account activity.\n\
\n\
For your safety, fields that hold secrets are left out: passwords, password hashes, tokens,\n\
API key values, 2FA secrets, licence keys and similar values (also inside service settings\n\
and environment variables). Free text you entered yourself, such as a Docker Compose file,\n\
is included as you saved it. Secret values can be viewed in the dashboard.\n\
\n\
Invoice PDFs can be downloaded under Dashboard > Billing. Files of your servers and apps are\n\
not part of this export; download them over SFTP or in the OCD Panel.\n\
\n\
Questions about your data: support@vaultscope.de\n";

/// Collects the customer's data and returns the ZIP bytes.
pub async fn build_export(db: &PgPool, customer_id: Uuid) -> Result<Vec<u8>, sqlx::Error> {
    let mut files: Vec<(String, Vec<u8>)> = vec![("README.txt".into(), README.as_bytes().to_vec())];
    for (name, sql) in QUERIES {
        let mut value: Value = sqlx::query_scalar::<_, Option<Value>>(sql)
            .bind(customer_id)
            .fetch_one(db)
            .await?
            .unwrap_or(Value::Null);
        redact(&mut value);
        let bytes = serde_json::to_vec_pretty(&value).unwrap_or_default();
        files.push(((*name).to_string(), bytes));
    }
    Ok(build_zip(&files, chrono::Utc::now()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn crc32_matches_reference() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn zip_has_valid_structure() {
        let files = vec![("a.txt".to_string(), b"hello".to_vec()), ("b.json".to_string(), b"{}".to_vec())];
        let zip = build_zip(&files, chrono::Utc::now());
        assert_eq!(&zip[..4], &[0x50, 0x4b, 0x03, 0x04]);
        let eocd = zip.len() - 22;
        assert_eq!(&zip[eocd..eocd + 4], &[0x50, 0x4b, 0x05, 0x06]);
        assert_eq!(u16::from_le_bytes([zip[eocd + 10], zip[eocd + 11]]), 2);
        let cd_size = u32::from_le_bytes(zip[eocd + 12..eocd + 16].try_into().unwrap()) as usize;
        let cd_off = u32::from_le_bytes(zip[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
        assert_eq!(cd_off + cd_size, eocd);
        assert_eq!(&zip[cd_off..cd_off + 4], &[0x50, 0x4b, 0x01, 0x02]);
        // Stored data is readable right after the first local header (30 bytes + name).
        assert_eq!(&zip[30 + 5..30 + 5 + 5], b"hello");
    }

    #[test]
    fn secrets_are_removed_at_every_depth() {
        let mut v = json!({
            "email": "a@b.c",
            "password_hash": "x",
            "totp_secret": "x",
            "config": { "env": { "DB_PASS": "x", "RCON_PASSWORD": "x", "FIVEM_LICENSE": "x", "MAX_PLAYERS": "20" }, "api_key": "x" },
            "keys": [{ "name": "ci", "key_hash": "x", "key_prefix": "vs_" }]
        });
        redact(&mut v);
        assert_eq!(
            v,
            json!({
                "email": "a@b.c",
                "config": { "env": { "MAX_PLAYERS": "20" } },
                "keys": [{ "name": "ci", "key_prefix": "vs_" }]
            })
        );
    }
}
