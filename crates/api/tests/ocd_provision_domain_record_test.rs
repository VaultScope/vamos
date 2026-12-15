//! An OCD provision must be saved even when its subdomain cannot be recorded.
//!
//! Regression test: migration 0083 replaced the unique constraint on `ocd_domains.domain` with
//! partial unique indexes, and the runner's `ON CONFLICT (domain)` then failed on every OCD
//! provision. The error aborted the transaction, so Postgres turned the COMMIT into a silent
//! rollback and the service never left "provisioning".

mod common;

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use chrono::Utc;
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};

use vaultscope_common::types::{
    PowerAction, ProvisionParams, ProvisionResult, ReinstallParams, ResourceStatus,
};
use vaultscope_connectors::{ConnectorResult, ProvisioningProvider};
use vaultscope_jobs::runner::{ConnectorRegistry, JobRunner};

/// Answers from the job itself (resource id = job name, hostname from `extra`), so tests that
/// run at the same time get the right result whichever runner claims their job.
struct MockOcdProvider;

#[async_trait::async_trait]
impl ProvisioningProvider for MockOcdProvider {
    fn name(&self) -> &'static str {
        "ocd_engine"
    }
    async fn test_connection(&self) -> ConnectorResult<()> {
        Ok(())
    }
    async fn provision(&self, params: &ProvisionParams) -> ConnectorResult<ProvisionResult> {
        Ok(ProvisionResult {
            resource_id: params.name.clone(),
            ip: "176.9.0.167".to_string(),
            hostname: params.extra["test_hostname"].as_str().unwrap_or_default().to_string(),
            raw_response: json!({ "assigned_port": 3456, "is_game": false }),
        })
    }
    async fn power_action(&self, _resource_id: &str, _action: PowerAction) -> ConnectorResult<()> {
        Ok(())
    }
    async fn status(&self, _resource_id: &str) -> ConnectorResult<ResourceStatus> {
        Ok(ResourceStatus::Running)
    }
    async fn delete(&self, _resource_id: &str) -> ConnectorResult<()> {
        Ok(())
    }
    async fn reinstall(&self, _resource_id: &str, _params: &ReinstallParams) -> ConnectorResult<()> {
        Ok(())
    }
    async fn modify(&self, _resource_id: &str, _params: &Value) -> ConnectorResult<()> {
        Ok(())
    }
}

struct OcdRegistry(Arc<dyn ProvisioningProvider>);

#[async_trait::async_trait]
impl ConnectorRegistry for OcdRegistry {
    async fn get(&self, provider: &str) -> Option<Arc<dyn ProvisioningProvider>> {
        (provider == "ocd_engine").then(|| self.0.clone())
    }
}

async fn insert_customer(pool: &sqlx::PgPool, label: &str) -> Uuid {
    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified) VALUES ($1, $2, $3, $4, $5, 'active', true)",
    )
    .bind(id)
    .bind(format!("cust_{label}_{short}"))
    .bind(format!("u_{label}_{}", &short[20..]))
    .bind(format!("Test Customer {label}"))
    .bind(format!("{label}_{}@test.local", &short[20..]))
    .execute(pool)
    .await
    .unwrap();
    id
}

/// Queues an OCD provision job for a new pending service and runs it.
async fn provision(pool: &sqlx::PgPool, customer_id: Uuid, hostname: &str, resource_id: &str) -> (Uuid, Uuid) {
    // Any seeded product works: the runner does not look at the product.
    let product_id = Uuid::from_str("d9d9d9d9-d9d9-d9d9-d9d9-d9d9d9d9d9d9").unwrap();
    let service_id = Uuid::now_v7();
    let job_id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO services (id, customer_id, product_id, name, status, price) VALUES ($1, $2, $3, 'OCD Test', 'pending', 0.00)",
    )
    .bind(service_id)
    .bind(customer_id)
    .bind(product_id)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        r#"INSERT INTO jobs (id, task, target_api, customer_id, service_id, status, request_payload, scheduled_at)
           VALUES ($1, 'provision', 'ocd_engine', $2, $3, 'queued', $4, now() - interval '100 years')"#,
    )
    .bind(job_id)
    .bind(customer_id)
    .bind(service_id)
    .bind(json!({
        "server_type": "starter", "location": "fsn1", "image": "", "ssh_keys": [],
        "name": resource_id,
        "extra": { "customer_id": customer_id.to_string(), "test_hostname": hostname }
    }))
    .execute(pool)
    .await
    .unwrap();

    let provider: Arc<dyn ProvisioningProvider> = Arc::new(MockOcdProvider);
    let registry: Arc<dyn ConnectorRegistry> = Arc::new(OcdRegistry(provider));
    let runner = JobRunner::new(pool.clone(), registry, Duration::from_secs(60));
    // Run until this job is done; a parallel test's runner may claim it first.
    for _ in 0..50 {
        let done: bool = sqlx::query_scalar("SELECT status::text <> 'queued' AND status::text <> 'in_progress' FROM jobs WHERE id = $1")
            .bind(job_id)
            .fetch_one(pool)
            .await
            .unwrap();
        if done {
            break;
        }
        if !runner.run_one_inline().await.unwrap() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    (service_id, job_id)
}

async fn assert_saved(pool: &sqlx::PgPool, service_id: Uuid, job_id: Uuid, resource_id: &str) {
    let job_status: String = sqlx::query_scalar("SELECT status::text FROM jobs WHERE id = $1")
        .bind(job_id)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(job_status, "completed", "job result must be committed");

    let (status, order_state, rid, ip): (String, String, String, String) = sqlx::query_as(
        "SELECT status::text, order_state::text, provider_resource_id, ip FROM services WHERE id = $1",
    )
    .bind(service_id)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(status, "running");
    assert_eq!(order_state, "active");
    assert_eq!(rid, resource_id);
    assert_eq!(ip, "176.9.0.167");
}

#[tokio::test]
async fn db_ocd_provision_records_service_and_subdomain() {
    let state = common::test_app_state().await;
    let customer = insert_customer(&state.db, "ocdprov").await;
    let name = format!("srv-{}.vaultscope.dev", &Uuid::now_v7().simple().to_string()[20..]);

    let (service_id, job_id) = provision(&state.db, customer, &name, "pelican:9101").await;
    assert_saved(&state.db, service_id, job_id, "pelican:9101").await;

    let (domain, port, routing_mode): (String, i32, String) = sqlx::query_as(
        "SELECT domain, target_port, routing_mode FROM ocd_domains WHERE service_id = $1",
    )
    .bind(service_id)
    .fetch_one(&state.db)
    .await
    .expect("the app's subdomain must be recorded");
    assert_eq!(domain, name);
    assert_eq!(port, 3456);
    assert_eq!(routing_mode, "https");
}

#[tokio::test]
async fn db_ocd_provision_is_saved_when_its_subdomain_is_taken() {
    let state = common::test_app_state().await;
    let first = insert_customer(&state.db, "ocdtaken1").await;
    let second = insert_customer(&state.db, "ocdtaken2").await;
    let name = format!("srv-{}.vaultscope.dev", &Uuid::now_v7().simple().to_string()[20..]);

    let (first_service, first_job) = provision(&state.db, first, &name, "pelican:9102").await;
    assert_saved(&state.db, first_service, first_job, "pelican:9102").await;

    // Same name for another customer: the name stays with its owner, the provision is still saved.
    let (second_service, second_job) = provision(&state.db, second, &name, "pelican:9103").await;
    assert_saved(&state.db, second_service, second_job, "pelican:9103").await;

    let owners: Vec<Uuid> = sqlx::query_scalar("SELECT service_id FROM ocd_domains WHERE lower(domain) = lower($1)")
        .bind(&name)
        .fetch_all(&state.db)
        .await
        .unwrap();
    assert_eq!(owners, vec![first_service]);
}

async fn insert_admin(pool: &sqlx::PgPool, label: &str) -> Uuid {
    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    let role_id: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE '*' = ANY(permissions) LIMIT 1")
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO staff (id, external_id, username, first_name, last_name, email, email_verified, role_id) VALUES ($1, $2, $3, 'Test', 'Admin', $4, true, $5)",
    )
    .bind(id)
    .bind(format!("adm_{label}_{short}"))
    .bind(format!("a_{label}_{}", &short[20..]))
    .bind(format!("adm_{label}_{}@test.local", &short[20..]))
    .bind(role_id)
    .execute(pool)
    .await
    .unwrap();
    id
}

/// CAMOS "Manual Service Provisioning" leaves the hostname empty unless staff type one;
/// `services.hostname` is NOT NULL, so the API must name the service itself.
#[tokio::test]
async fn db_admin_manual_service_without_hostname_is_created() {
    let state = common::test_app_state().await;
    let admin = insert_admin(&state.db, "manualsvc").await;
    let customer = insert_customer(&state.db, "manualsvc").await;
    let token = jwt::sign(
        &Claims {
            sub: admin,
            email: "admin@test.local".into(),
            role: "admin".into(),
            audience: Audience::Admin,
            iat: Utc::now().timestamp(),
            exp: jwt::new_expiry(),
            auth_version: Some(1),
            jti: None,
        },
        &state.config.jwt_secret,
    )
    .unwrap();
    let app = vaultscope_api::routes::build_router(state.clone());

    let csrf_resp = app
        .clone()
        .oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie = csrf_resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim().to_string())
        .collect::<Vec<_>>()
        .join("; ");
    let csrf_body: Value = serde_json::from_slice(&to_bytes(csrf_resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let csrf = csrf_body["token"].as_str().unwrap().to_string();

    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/admin/services")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .header(header::COOKIE, &cookie)
                .header("x-csrf-token", &csrf)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({
                        "customer_id": customer,
                        "product_id": "d9d9d9d9-d9d9-d9d9-d9d9-d9d9d9d9d9d9",
                        "price": "0.00"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = resp.status();
    let body: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["id"].as_str().unwrap();
    let hostname = body["hostname"].as_str().unwrap();
    assert_eq!(hostname, format!("srv-{}", &id.replace('-', "")[20..]));
}
