use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use sqlx::PgPool;
use tokio::sync::watch;
use tracing::{error, info, warn};

use vaultscope_connectors::{ConnectorError, ProvisioningProvider};
use vaultscope_db::models::Job;

use crate::tasks;

pub struct JobRunner {
    pool: PgPool,
    connectors: Arc<dyn ConnectorRegistry>,
    poll_interval: Duration,
    notifier: Option<Arc<dyn JobNotifier>>,
    encryption_key: Option<[u8; 32]>,
}

#[async_trait::async_trait]
pub trait JobNotifier: Send + Sync {
    async fn on_service_provisioned(&self, service_id: uuid::Uuid, response: &serde_json::Value);
}

#[async_trait::async_trait]
pub trait ConnectorRegistry: Send + Sync {
    async fn get(&self, provider: &str) -> Option<Arc<dyn ProvisioningProvider>>;
}

/// Extracts a provisioned service password (`raw_response.password`,
/// `raw_response.root_password`, top-level `password`, `root_password`, or
/// `raw_response.sftpgo_user.password`) from a connector provision response.
pub fn extract_provision_password(response: &serde_json::Value) -> Option<String> {
    let raw = response.get("raw_response");
    raw.and_then(|r| r.get("password"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            raw.and_then(|r| r.get("root_password"))
                .and_then(|v| v.as_str())
        })
        .or_else(|| response.get("password").and_then(|v| v.as_str()))
        .or_else(|| response.get("root_password").and_then(|v| v.as_str()))
        .or_else(|| {
            raw.and_then(|r| r.get("sftpgo_user"))
                .and_then(|u| u.get("password"))
                .and_then(|v| v.as_str())
        })
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Returns a copy of a provision response with any plaintext `password` or
/// `root_password` fields removed from both top-level and `raw_response`.
pub fn strip_provision_passwords(response: &serde_json::Value) -> serde_json::Value {
    let mut sanitized = response.clone();
    if let Some(obj) = sanitized.as_object_mut() {
        obj.remove("password");
        obj.remove("root_password");
        if let Some(raw_obj) = obj.get_mut("raw_response").and_then(|v| v.as_object_mut()) {
            raw_obj.remove("password");
            raw_obj.remove("root_password");
            if let Some(sftp_obj) = raw_obj
                .get_mut("sftpgo_user")
                .and_then(|v| v.as_object_mut())
            {
                sftp_obj.remove("password");
            }
        }
    }
    sanitized
}

/// Returns a copy of a job `request_payload` with plaintext environment secrets and credentials
/// (`extra.config.env`, `password`, `root_password`, `secret`, `token`, etc.) scrubbed so secrets
/// are never left in `jobs.request_payload` after provisioning finishes.
pub fn scrub_request_payload_secrets(payload: &serde_json::Value) -> serde_json::Value {
    let mut sanitized = payload.clone();
    if let Some(obj) = sanitized.as_object_mut() {
        obj.remove("password");
        obj.remove("root_password");
        if let Some(extra) = obj.get_mut("extra").and_then(|v| v.as_object_mut()) {
            extra.remove("user_data");
            if let Some(cfg) = extra.get_mut("config").and_then(|v| v.as_object_mut()) {
                if let Some(env_obj) = cfg.get_mut("env").and_then(|v| v.as_object_mut()) {
                    for val in env_obj.values_mut() {
                        *val = serde_json::Value::String("[REDACTED]".to_string());
                    }
                }
                for (k, v) in cfg.iter_mut() {
                    let kl = k.to_ascii_lowercase();
                    if kl.contains("password") || kl.contains("secret") || kl.contains("token") {
                        *v = serde_json::Value::String("[REDACTED]".to_string());
                    }
                }
            }
        }
    }
    sanitized
}

impl JobRunner {
    pub fn new(
        pool: PgPool,
        connectors: Arc<dyn ConnectorRegistry>,
        poll_interval: Duration,
    ) -> Self {
        Self {
            pool,
            connectors,
            poll_interval,
            notifier: None,
            encryption_key: None,
        }
    }

    pub fn with_notifier(mut self, notifier: Arc<dyn JobNotifier>) -> Self {
        self.notifier = Some(notifier);
        self
    }

    pub fn with_encryption_key(mut self, key: [u8; 32]) -> Self {
        self.encryption_key = Some(key);
        self
    }

    pub async fn run(self, mut shutdown: watch::Receiver<bool>) {
        info!("job runner started, polling every {:?}", self.poll_interval);
        let semaphore = Arc::new(tokio::sync::Semaphore::new(10));

        loop {
            tokio::select! {
                _ = tokio::time::sleep(self.poll_interval) => {
                    // Process as many jobs as possible before sleeping again
                    loop {
                        let Ok(permit) = semaphore.clone().try_acquire_owned() else {
                            break;
                        };
                        match self.poll_once_with_permit(permit).await {
                            Ok(true) => continue, // A job was picked up, try to pick up another one immediately
                            Ok(false) => break,   // No jobs left, break and sleep
                            Err(e) => {
                                error!("job runner poll error: {}", e);
                                break;
                            }
                        }
                    }
                }
                _ = shutdown.changed() => {
                    info!("job runner shutting down");
                    break;
                }
            }
        }
    }

    async fn claim_next_job(&self) -> Result<Option<Job>, sqlx::Error> {
        sqlx::query_as(
            r#"
            UPDATE jobs
            SET status = 'in_progress', started_at = now(), attempts = attempts + 1
            WHERE id = (
                SELECT id FROM jobs
                WHERE status = 'queued' AND scheduled_at <= now()
                ORDER BY scheduled_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            RETURNING *
            "#,
        )
        .fetch_optional(&self.pool)
        .await
    }

    async fn poll_once_with_permit(
        &self,
        permit: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<bool, sqlx::Error> {
        let Some(job) = self.claim_next_job().await? else {
            return Ok(false);
        };

        info!(job_id = %job.id, task = %job.task, "executing job");

        let pool = self.pool.clone();
        let connectors = self.connectors.clone();
        let notifier = self.notifier.clone();
        let encryption_key = self.encryption_key;

        tokio::spawn(async move {
            let _permit = permit;
            execute_and_persist_job(pool, connectors, notifier, encryption_key, job).await;
        });

        Ok(true)
    }

    /// Claims and executes a single queued job inline (useful for deterministic integration tests).
    pub async fn run_one_inline(&self) -> Result<bool, sqlx::Error> {
        let Some(job) = self.claim_next_job().await? else {
            return Ok(false);
        };

        execute_and_persist_job(
            self.pool.clone(),
            self.connectors.clone(),
            self.notifier.clone(),
            self.encryption_key,
            job,
        )
        .await;

        Ok(true)
    }
}

/// The job with the start script of a new server in plain text, if it has one. In the database it stays encrypted.
fn with_open_script(job: &Job, key: Option<&[u8; 32]>) -> Result<Option<Job>, vaultscope_connectors::ConnectorError> {
    let Some(sealed) = job.request_payload.as_ref().and_then(|p| p.pointer("/extra/user_data")).and_then(|v| v.as_str()) else { return Ok(None) };
    let script = key
        .and_then(|key| vaultscope_common::crypto::decrypt_secret_string(key, sealed).ok())
        .ok_or_else(|| vaultscope_connectors::ConnectorError::Api("the start script can't be decrypted".into()))?;
    let mut opened = job.clone();
    if let Some(payload) = opened.request_payload.as_mut() {
        payload["extra"]["user_data"] = script.into();
    }
    Ok(Some(opened))
}

async fn execute_and_persist_job(
    pool: PgPool,
    connectors: Arc<dyn ConnectorRegistry>,
    notifier: Option<Arc<dyn JobNotifier>>,
    encryption_key: Option<[u8; 32]>,
    job: Job,
) {
    let result = match with_open_script(&job, encryption_key.as_ref()) {
        Ok(Some(opened)) => tasks::execute(&opened, &connectors).await,
        Ok(None) => tasks::execute(&job, &connectors).await,
        Err(e) => Err(e),
    };

    match result {
        Ok(response) => {
            // Provisioning and reinstalls can return a root password: it is stored encrypted on the
            // service only, never in the job history.
            let returns_password = job.task == "provision" || job.task == "reinstall";
            let sanitized_response = if returns_password {
                strip_provision_passwords(&response)
            } else {
                response.clone()
            };

            let encrypted_password: Option<String> = if returns_password {
                match extract_provision_password(&response) {
                    Some(pw) => match encryption_key {
                        Some(ref key) => match vaultscope_common::crypto::encrypt_secret_string(key, &pw) {
                            Ok(enc) => Some(enc),
                            Err(e) => {
                                error!("Failed to encrypt service password for job {}: {}", job.id, e);
                                None
                            }
                        },
                        None => {
                            warn!("JobRunner missing encryption_key; skipping encrypted_password persistence for job {}", job.id);
                            None
                        }
                    },
                    None => None,
                }
            } else {
                None
            };

            let mut tx = match pool.begin().await {
                Ok(t) => t,
                Err(e) => {
                    error!("Failed to begin tx for job {}: {}", job.id, e);
                    return;
                }
            };

            let scrubbed_request = job.request_payload.as_ref().map(scrub_request_payload_secrets);

            if let Err(e) = sqlx::query(
                "UPDATE jobs SET status = 'completed', completed_at = now(), response_payload = $1, request_payload = $2 WHERE id = $3",
            )
            .bind(&sanitized_response)
            .bind(&scrubbed_request)
            .bind(job.id)
            .execute(&mut *tx)
            .await
            {
                error!("Failed to update completed job {}: {}", job.id, e);
            }

            if job.task == "reinstall" {
                if let (Some(service_id), Some(enc)) = (job.service_id, encrypted_password.as_deref()) {
                    if let Err(e) = sqlx::query("UPDATE services SET encrypted_password = $1, updated_at = now() WHERE id = $2")
                        .bind(enc)
                        .bind(service_id)
                        .execute(&mut *tx)
                        .await
                    {
                        error!("Failed to store new root password after reinstall of {}: {}", service_id, e);
                    }
                }
            }

            if job.task == "provision" {
                if let Some(service_id) = job.service_id {
                    let resource_id = sanitized_response
                        .get("resource_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let ip = sanitized_response
                        .get("ip")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let hostname = sanitized_response
                        .get("hostname")
                        .and_then(|v| v.as_str())
                        .unwrap_or("");

                    let (target_status, target_order_state) =
                        if matches!(job.target_api.as_str(), "reliablesite" | "hetzner_robot") && ip.is_empty() {
                            ("pending", "provisioning")
                        } else {
                            ("running", "active")
                        };

                    let update_res = sqlx::query(
                        r#"UPDATE services
                           SET status = $1::service_status,
                               config = COALESCE(services.config, '{}'::jsonb) || $2,
                               provider_resource_id = $3,
                               ip = COALESCE(NULLIF($4, ''), ip),
                               hostname = COALESCE(NULLIF($5, ''), hostname),
                               encrypted_password = COALESCE($6, encrypted_password),
                               order_state = $7,
                               order_state_updated_at = now()
                           WHERE id = $8
                             AND status != 'terminated'::service_status"#,
                    )
                    .bind(target_status)
                    .bind(&sanitized_response)
                    .bind(resource_id)
                    .bind(ip)
                    .bind(hostname)
                    .bind(encrypted_password.as_deref())
                    .bind(target_order_state)
                    .bind(service_id)
                    .execute(&mut *tx)
                    .await;

                    let updated_rows = match update_res {
                        Ok(res) => res.rows_affected(),
                        Err(e) => {
                            error!("Failed to update service after provisioning {}: {}", service_id, e);
                            0
                        }
                    };

                    if updated_rows == 0 {
                        if !resource_id.is_empty() {
                            tracing::warn!(
                                service_id = %service_id,
                                resource_id = %resource_id,
                                "Service was already terminated before provision completed; scheduling compensating provider delete"
                            );
                            let cleanup_job_id = uuid::Uuid::now_v7();
                            let cleanup_payload = serde_json::json!({
                                "resource_id": resource_id,
                            });
                            let _ = sqlx::query(
                                "INSERT INTO jobs (id, task, target_api, customer_id, service_id, request_payload, scheduled_at)
                                 VALUES ($1, 'delete', $2, $3, $4, $5, now())",
                            )
                            .bind(cleanup_job_id)
                            .bind(&job.target_api)
                            .bind(job.customer_id)
                            .bind(service_id)
                            .bind(cleanup_payload)
                            .execute(&mut *tx)
                            .await;
                        }
                        if let Err(e) = tx.commit().await {
                            error!("Failed to commit job completion for terminated service {}: {}", service_id, e);
                        }
                        return;
                    }

                    // Every OCD app and game server gets its own VaultScope subdomain (`*.vaultscope.dev`);
                    // record it in `ocd_domains` so it shows as active in the customer's Domains panel and
                    // counts against the free slot the service brings. Apps are routed by the HTTPS ingress;
                    // a game server's name points straight at its node (A, plus SRV for Minecraft).
                    let raw_resp = sanitized_response.get("raw_response");
                    let is_game = raw_resp
                        .and_then(|r| r.get("is_game"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if job.target_api == "ocd_engine"
                        && !hostname.is_empty()
                        && (hostname.ends_with(".vaultscope.dev") || hostname.ends_with(".ocd.vaultscope.de"))
                    {
                        if let Some(customer_id) = job.customer_id {
                            let target_port = raw_resp
                                .and_then(|r| r.get("assigned_port"))
                                .and_then(|v| v.as_i64())
                                .map(|p| p as i32)
                                .unwrap_or(80);
                            let cf_record_id = raw_resp
                                .and_then(|r| r.get("cloudflare_record_id"))
                                .and_then(|v| v.as_str());
                            let srv_service = raw_resp
                                .and_then(|r| r.get("srv_service"))
                                .and_then(|v| v.as_str())
                                .filter(|_| is_game);
                            let game_ip = raw_resp
                                .and_then(|r| r.get("game_ip"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let (routing_mode, routing_target, record_type, record_value) = if is_game {
                                (
                                    "game",
                                    format!("{}:{}", game_ip, target_port),
                                    if srv_service.is_some() { "A + SRV (Cloudflare Auto-DNS)" } else { "A (Cloudflare Auto-DNS)" },
                                    game_ip.to_string(),
                                )
                            } else {
                                (
                                    "https",
                                    format!("fsn1.vaultscope.dev:{}", target_port),
                                    "A",
                                    "176.9.0.167".to_string(),
                                )
                            };
                            let token_secret = vaultscope_common::crypto::generate_random_secret(32).to_ascii_lowercase();
                            let v_token = format!("vs-auto-{}", token_secret);

                            // The name is written inside a savepoint: if it cannot be stored, only
                            // the name is lost. An error here must never abort the transaction,
                            // because Postgres would then turn the COMMIT below into a silent
                            // rollback of the whole job result (service, IP, ports).
                            if let Err(e) = sqlx::query("SAVEPOINT ocd_domain_record").execute(&mut *tx).await {
                                error!("Failed to open savepoint for subdomain of service {}: {}", service_id, e);
                            }
                            let inserted = sqlx::query(
                                r#"INSERT INTO ocd_domains (
                                       customer_id, service_id, domain, domain_type, target_port,
                                       verification_token, verification_record_type, verification_record_name,
                                       verification_record_value, routing_target, cloudflare_record_id,
                                       dns_verified, tls_status, verified_at, last_checked_at,
                                       routing_mode, srv_service
                                   )
                                   VALUES ($1, $2, $3, 'vaultscope_subdomain', $4, $5, $6, $3, $7, $8, $9,
                                           $12, CASE WHEN NOT $12 THEN 'pending_dns' WHEN $10 = 'https' THEN 'issuing' ELSE 'active' END,
                                           CASE WHEN $12 THEN now() END, now(), $10, $11)
                                   ON CONFLICT DO NOTHING"#,
                            )
                            .bind(customer_id)
                            .bind(service_id)
                            .bind(hostname)
                            .bind(target_port)
                            .bind(&v_token)
                            .bind(record_type)
                            .bind(&record_value)
                            .bind(&routing_target)
                            .bind(cf_record_id)
                            .bind(routing_mode)
                            .bind(srv_service)
                            // A game's records are only right once Cloudflare has them; an app is
                            // served by the ingress whatever the record says.
                            .bind(!is_game || cf_record_id.is_some())
                            .execute(&mut *tx)
                            .await;
                            let end_savepoint = match inserted {
                                Ok(_) => "RELEASE SAVEPOINT ocd_domain_record",
                                Err(ref e) => {
                                    error!(
                                        "Failed to record subdomain {} for service {}: {}",
                                        hostname, service_id, e
                                    );
                                    "ROLLBACK TO SAVEPOINT ocd_domain_record"
                                }
                            };
                            if let Err(e) = sqlx::query(end_savepoint).execute(&mut *tx).await {
                                error!("Failed to close savepoint for subdomain of service {}: {}", service_id, e);
                            }
                        }
                    }
                }
            }

            if let Err(e) = tx.commit().await {
                error!("Failed to commit job {} tx: {}", job.id, e);
                return;
            }

            // A deleted Pelican server frees its allocations; the port records go with it.
            if job.task == "delete" && job.target_api == "ocd_engine" {
                if let Some(service_id) = job.service_id {
                    if let Err(e) = sqlx::query("DELETE FROM service_ports WHERE service_id = $1")
                        .bind(service_id)
                        .execute(&pool)
                        .await
                    {
                        error!("Failed to release ports of service {}: {}", service_id, e);
                    }
                }
            }

            if job.task == "provision" {
                if let Some(service_id) = job.service_id {
                    if let Some(ref n) = notifier {
                        n.on_service_provisioned(service_id, &sanitized_response).await;
                    }
                    if job.target_api == "ocd_engine" {
                        record_service_ports(&pool, service_id, &sanitized_response).await;
                    }
                    queue_service_webhook(&pool, service_id, "service.provisioned", None).await;
                }
            }
        }
        Err(e) => {
            let error_msg = e.to_string();
            warn!(job_id = %job.id, error = %error_msg, "job failed");

            if waits_for_lock(&e, Utc::now() - job.created_at) {
                // Not the job's fault, so this attempt doesn't count.
                if let Err(db_err) = sqlx::query(
                    "UPDATE jobs SET status = 'queued', attempts = attempts - 1, scheduled_at = now() + interval '15 seconds', error = $1 WHERE id = $2",
                )
                .bind(&error_msg)
                .bind(job.id)
                .execute(&pool)
                .await
                {
                    error!("Failed to put off job {}: {}", job.id, db_err);
                }
            } else if job.attempts >= job.max_attempts {
                let scrubbed_request = job.request_payload.as_ref().map(scrub_request_payload_secrets);
                if let Err(db_err) = sqlx::query(
                    "UPDATE jobs SET status = 'failed', completed_at = now(), error = $1, request_payload = $2 WHERE id = $3",
                )
                .bind(&error_msg)
                .bind(&scrubbed_request)
                .bind(job.id)
                .execute(&pool)
                .await
                {
                    error!("Failed to update failed job {}: {}", job.id, db_err);
                }
                if job.task == "provision" {
                    if let Some(service_id) = job.service_id {
                        let detail = format!("{} attempts", job.attempts);
                        queue_service_webhook(&pool, service_id, "service.provision_failed", Some(detail)).await;
                    }
                }
            } else {
                let exp = job.attempts.clamp(0, 10) as u32;
                let backoff = Duration::from_secs(2u64.pow(exp));
                let retry_at = Utc::now() + backoff;
                if let Err(db_err) = sqlx::query(
                    "UPDATE jobs SET status = 'queued', scheduled_at = $1, error = $2 WHERE id = $3",
                )
                .bind(retry_at)
                .bind(&error_msg)
                .bind(job.id)
                .execute(&pool)
                .await
                {
                    error!("Failed to update retrying job {}: {}", job.id, db_err);
                }
            }
        }
    }
}

/// Hetzner locks a server while it makes a snapshot or restores one, which can take minutes. A job
/// that meets such a lock waits for up to half an hour instead of failing after three quick tries.
fn waits_for_lock(e: &ConnectorError, age: chrono::Duration) -> bool {
    age < chrono::Duration::minutes(30) && vaultscope_connectors::hetzner_live::error_code(e).as_deref() == Some("locked")
}

#[cfg(test)]
#[test]
fn a_locked_server_is_waited_for_but_not_forever() {
    let locked = ConnectorError::Api(r#"423 Locked: {"error":{"code":"locked","message":"server is locked"}}"#.into());
    let other = ConnectorError::Api(r#"422 Unprocessable: {"error":{"code":"invalid_input","message":"no"}}"#.into());
    assert!(waits_for_lock(&locked, chrono::Duration::minutes(5)));
    assert!(!waits_for_lock(&locked, chrono::Duration::minutes(31)));
    assert!(!waits_for_lock(&other, chrono::Duration::zero()));
    assert!(!waits_for_lock(&ConnectorError::RateLimited, chrono::Duration::zero()));
}

/// Queues `service.provisioned` / `service.provision_failed` for outgoing webhooks.
/// The job error itself stays out of the message: it can contain provider details.
async fn queue_service_webhook(pool: &PgPool, service_id: uuid::Uuid, event: &str, attempts: Option<String>) {
    use vaultscope_db::webhooks::{enqueue_logged, Severity, WebhookMessage};
    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT s.name, COALESCE(p.name, ''), COALESCE(NULLIF(c.name, ''), c.email, '')
         FROM services s LEFT JOIN products p ON p.id = s.product_id LEFT JOIN customers c ON c.id = s.customer_id
         WHERE s.id = $1",
    )
    .bind(service_id)
    .fetch_optional(pool)
    .await
    .ok()
    .flatten();
    let (name, product, customer) = row.unwrap_or_default();
    let failed = event == "service.provision_failed";
    let msg = WebhookMessage::new(
        format!("{}: {}", if failed { "Provisioning failed" } else { "Service ready" }, name),
        if failed { "The job gave up after its last retry. See the provisioning queue." } else { "Provisioning finished." },
    )
    .field("Product", product)
    .field("Customer", customer)
    .field("Attempts", attempts.unwrap_or_default())
    .link(if failed { "/jobs".to_string() } else { format!("/services/{service_id}") })
    .severity(if failed { Severity::Critical } else { Severity::Success });
    enqueue_logged(pool, event, msg).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_scrub_request_payload_secrets_redacts_env_and_passwords() {
        let payload = serde_json::json!({
            "hostname": "app-1",
            "password": "top-secret-password",
            "extra": {
                "user_data": "enc:v1:00",
                "config": {
                    "api_token": "tok_123",
                    "env": {
                        "DB_PASSWORD": "db_secret_value",
                        "PUBLIC_MODE": "production"
                    }
                }
            }
        });
        let scrubbed = scrub_request_payload_secrets(&payload);
        assert!(scrubbed.get("password").is_none());
        assert_eq!(scrubbed["extra"]["config"]["api_token"], "[REDACTED]");
        assert_eq!(scrubbed["extra"]["config"]["env"]["DB_PASSWORD"], "[REDACTED]");
        assert_eq!(scrubbed["extra"]["config"]["env"]["PUBLIC_MODE"], "[REDACTED]");
        assert_eq!(scrubbed["hostname"], "app-1");
        assert!(scrubbed["extra"].get("user_data").is_none());
    }
}

/// Records which Pelican allocations a new OCD service holds (CAMOS → Ports). Outside the job
/// transaction: a failed insert must not undo the provisioning, and it is repaired by "Sync".
async fn record_service_ports(pool: &sqlx::PgPool, service_id: uuid::Uuid, response: &serde_json::Value) {
    let Some(ports) = response.pointer("/raw_response/ports").and_then(|v| v.as_array()) else {
        return;
    };
    let node_id = response
        .pointer("/raw_response/pelican_node_id")
        .and_then(|v| v.as_i64())
        .unwrap_or(0);
    for p in ports {
        let (Some(alloc), Some(ip), Some(port)) = (
            p.get("allocation_id").and_then(|v| v.as_i64()),
            p.get("ip").and_then(|v| v.as_str()),
            p.get("port").and_then(|v| v.as_i64()),
        ) else {
            continue;
        };
        if let Err(e) = sqlx::query(
            "INSERT INTO service_ports (service_id, pelican_allocation_id, node_id, ip, port, role, env_variable, is_primary)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
             ON CONFLICT (pelican_allocation_id) DO UPDATE
               SET service_id = EXCLUDED.service_id, node_id = EXCLUDED.node_id, ip = EXCLUDED.ip, port = EXCLUDED.port,
                   role = EXCLUDED.role, env_variable = EXCLUDED.env_variable, is_primary = EXCLUDED.is_primary",
        )
        .bind(service_id)
        .bind(alloc)
        .bind(node_id)
        .bind(ip)
        .bind(port as i32)
        .bind(p.get("role").and_then(|v| v.as_str()).unwrap_or("extra"))
        .bind(p.get("env_variable").and_then(|v| v.as_str()))
        .bind(p.get("is_primary").and_then(|v| v.as_bool()).unwrap_or(false))
        .execute(pool)
        .await
        {
            error!("Failed to record port {} for service {}: {}", port, service_id, e);
        }
    }
}
