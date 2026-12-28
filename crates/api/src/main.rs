mod activity;
mod alerts;
mod analytics;
mod apps;
mod app_forms;
mod auth;
mod config;
mod coupons;
mod data_export;
mod device;
mod error;
mod forum;
mod mailer;
mod maybe;
mod media;
mod middleware;
mod openapi;
mod order_forms;
mod notices;
mod service_stream;
mod sessions;
mod support;
mod ticket_stream;
mod outbound_webhooks;
mod payments;
mod ocd_images;
mod ocd_versions;
mod discord_roles;
mod pricing_changes;
mod pdf;
mod reliablesite_catalog;
mod routes;
// Made-up container logs for local work; never part of a release build.
#[cfg(debug_assertions)]
mod sample_logs;
mod servers;
mod state;
mod validation;

use std::net::SocketAddr;
use std::sync::Arc;

use sentry::integrations::tower::{NewSentryLayer, SentryHttpLayer};
use sentry::integrations::tracing::{ErrorLayer, LogLayer, SpanLayer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tower::ServiceBuilder;
use tower_http::trace::TraceLayer;
use tracing::{info, warn};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::prelude::*;
use tracing_subscriber::EnvFilter;

use vaultscope_connectors::ProvisioningProvider;
use vaultscope_jobs::billing::BillingNotifier;
use vaultscope_jobs::runner::{ConnectorRegistry, JobNotifier, JobRunner};

use config::Config;
use state::AppState;

struct EnvConnectorRegistry {
    config: Arc<Config>,
    db: sqlx::PgPool,
}

#[async_trait::async_trait]
impl ConnectorRegistry for EnvConnectorRegistry {
    async fn get(&self, provider: &str) -> Option<Arc<dyn ProvisioningProvider>> {
        match provider {
            "hetzner_cloud" => Some(Arc::new(servers::hetzner_cloud(&self.config)?)),
            "hetzner_robot" => Some(Arc::new(servers::hetzner_robot())),
            "sftpgo" => Some(Arc::new(servers::sftpgo(&self.config)?)),
            "reliablesite" => Some(Arc::new(self.config.reliablesite_connector())),
            "ocd_engine" | "odp" | "ocd" | "pelican" => {
                let engine = self.config.ocd_engine_connector(Some(&self.db)).await;
                Some(Arc::new(engine))
            }
            _ => None,
        }
    }
}

struct ApiJobNotifier {
    state: AppState,
}

#[async_trait::async_trait]
impl JobNotifier for ApiJobNotifier {
    async fn on_service_provisioned(&self, service_id: uuid::Uuid, response: &serde_json::Value) {
        mailer::spawn_service_welcome_notification(self.state.clone(), service_id, response.clone());
    }
}

#[async_trait::async_trait]
impl BillingNotifier for ApiJobNotifier {
    async fn on_upcoming_renewal_7d(
        &self,
        service_id: uuid::Uuid,
        customer_id: uuid::Uuid,
        service_name: &str,
        price: rust_decimal::Decimal,
        due_date: &str,
    ) {
        mailer::spawn_upcoming_payment_7d_notification(
            self.state.clone(),
            service_id,
            customer_id,
            service_name.to_string(),
            price,
            due_date.to_string(),
        );
    }

    async fn on_invoice_created(&self, invoice_id: uuid::Uuid) {
        mailer::spawn_new_invoice_notification(self.state.clone(), invoice_id);
    }

    async fn on_invoice_payment_warning(&self, invoice_id: Uuid, is_overdue: bool) {
        mailer::spawn_payment_warning_notification(self.state.clone(), invoice_id, is_overdue);
    }

    async fn on_service_suspended_for_nonpayment(&self, service_id: Uuid, invoice_id: Uuid) {
        mailer::spawn_service_suspended_notification(self.state.clone(), service_id, Some(invoice_id));
    }

    async fn on_service_terminated(&self, service_id: Uuid) {
        mailer::spawn_service_terminated_notification(self.state.clone(), service_id);
    }
}

use uuid::Uuid;

fn main() {
    dotenvy::dotenv().ok();

    let sentry_dsn = std::env::var("SENTRY_DSN")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let sentry_env = std::env::var("SENTRY_ENVIRONMENT")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("ENVIRONMENT")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| {
            let is_dev = std::env::var("DEV_MODE")
                .map(|v| v == "true" || v == "1")
                .unwrap_or(false);
            if is_dev {
                "development".to_string()
            } else {
                "production".to_string()
            }
        });
    let traces_sample_rate = std::env::var("SENTRY_TRACES_SAMPLE_RATE")
        .ok()
        .and_then(|s| s.trim().parse::<f32>().ok())
        .unwrap_or_else(|| if sentry_env == "development" { 1.0 } else { 0.1 });

    let sentry_release = std::env::var("SENTRY_RELEASE")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(std::borrow::Cow::Owned)
        .or_else(|| sentry::release_name!());

    // Initialize Sentry before starting the Tokio runtime so spawned tasks inherit the client/hub.
    let _sentry_guard = sentry::init((
        sentry_dsn,
        sentry::ClientOptions::new()
            .maybe_release(sentry_release)
            .environment(sentry_env)
            .traces_sample_rate(traces_sample_rate)
            .send_default_pii(false),
    ));

    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    tracing_subscriber::registry()
        .with(env_filter)
        .with(tracing_subscriber::fmt::layer())
        .with(SpanLayer::new().with_filter(LevelFilter::INFO))
        .with(LogLayer::new().with_filter(LevelFilter::INFO))
        .with(ErrorLayer::new().with_filter(LevelFilter::ERROR))
        .init();

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("failed to build tokio runtime")
        .block_on(async_main());
}

async fn async_main() {

    let config = Config::from_env();
    info!("starting VaultScope API on {}:{}", config.host, config.port);

    let pool = {
        let mut attempts = 0u32;
        loop {
            attempts += 1;
            match vaultscope_db::create_pool(&config.database_url, config.db_max_connections).await {
                Ok(p) => break p,
                Err(e) if attempts < 10 => {
                    warn!("database connection attempt {}/10 failed ({}), retrying in 2s...", attempts, e);
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                }
                Err(e) => panic!("failed to connect to database after {} attempts: {}", attempts, e),
            }
        }
    };

    vaultscope_db::run_migrations(&pool)
        .await
        .expect("failed to run migrations");

    if let Some(ref pelican_key) = config.pelican_app_api_key {
        let encrypted_key = vaultscope_common::crypto::encrypt_secret_string(
            &config.encryption_key_bytes(),
            pelican_key,
        )
        .expect("failed to encrypt pelican_app_api_key for settings storage");
        let _ = sqlx::query(
            "INSERT INTO settings (key, value, updated_at) VALUES ('pelican_url', $1, now()), ('pelican_app_api_key', $2, now()) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(serde_json::Value::String(config.pelican_url.clone()))
        .bind(serde_json::Value::String(encrypted_key))
        .execute(&pool)
        .await;
    }

    info!("database connected and migrations applied");

    // SEC-001: Connect to Redis for OIDC state storage (non-blocking fallback with fast 500ms timeout)
    let redis = match redis::Client::open(config.redis_url.as_str()) {
        Ok(client) => {
            match tokio::time::timeout(
                std::time::Duration::from_millis(500),
                redis::aio::ConnectionManager::new(client),
            )
            .await
            {
                Ok(Ok(mgr)) => {
                    info!("redis connected");
                    Some(mgr)
                }
                Ok(Err(e)) => {
                    warn!("redis connection manager failed ({}), continuing without redis", e);
                    None
                }
                Err(_) => {
                    warn!("redis connection timed out after 500ms, continuing without redis");
                    None
                }
            }
        }
        Err(e) => {
            warn!("redis client open failed ({}), continuing without redis", e);
            None
        }
    };

    let (ticket_bus, _) = tokio::sync::broadcast::channel(1024);

    let state = AppState {
        db: pool.clone(),
        config: Arc::new(config.clone()),
        csrf_config: state::derive_csrf_config(&config),
        redis,
        ticket_bus,
        sse_tickets: state::new_sse_tickets(),
        impersonation_codes: state::new_impersonation_codes(),
    };

    let app = routes::build_router(state.clone())
        .layer(
            ServiceBuilder::new()
                .layer(NewSentryLayer::<axum::extract::Request>::new_from_top())
                .layer(SentryHttpLayer::new().enable_transaction()),
        )
        .layer(TraceLayer::new_for_http())
        .layer(axum::middleware::from_fn(middleware::security_headers::security_headers_middleware))
        .layer(middleware::cors::layer(&config.cors_origins));

    let addr: SocketAddr = format!("{}:{}", config.host, config.port)
        .parse()
        .expect("invalid address");

    let listener = TcpListener::bind(addr).await.expect("failed to bind");
    info!("listening on {}", addr);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let registry = EnvConnectorRegistry {
        config: Arc::new(config.clone()),
        db: pool.clone(),
    };
    let runner = JobRunner::new(
        pool.clone(),
        Arc::new(registry),
        std::time::Duration::from_secs(config.job_poll_interval_secs),
    )
    .with_encryption_key(config.encryption_key_bytes())
    .with_notifier(Arc::new(ApiJobNotifier {
        state: state.clone(),
    }));
    tokio::spawn(runner.run(shutdown_rx.clone()));

    let billing_runner = vaultscope_jobs::BillingRunner::new(
        pool.clone(),
        std::time::Duration::from_secs(3600), // Check every hour
    )
    .with_notifier(Arc::new(ApiJobNotifier {
        state: state.clone(),
    }));
    tokio::spawn(billing_runner.run(shutdown_rx.clone()));
    tokio::spawn(routes::admin::providers::run_scheduled_sync(state.clone(), shutdown_rx.clone()));
    tokio::spawn(outbound_webhooks::run_worker(state.clone(), shutdown_rx.clone()));
    ocd_versions::spawn_release_refresher(state.clone());
    tokio::spawn(routes::storefront::ocd_usage::run_sampler(state.clone(), shutdown_rx.clone()));
    tokio::spawn(routes::storefront::backup_copies::run_copies(state.clone(), shutdown_rx.clone()));
    tokio::spawn(routes::storefront::ocd_moves::run(state.clone(), shutdown_rx.clone()));
    tokio::spawn(routes::storefront::ocd_updates::run(state.clone(), shutdown_rx.clone()));
    tokio::spawn(alerts::run(state.clone(), shutdown_rx.clone()));
    tokio::spawn(routes::storefront::firewalls::run(state.clone(), shutdown_rx.clone()));
    tokio::spawn(forum::run_purge(state.clone(), shutdown_rx.clone()));
    tokio::spawn(service_stream::run(config.database_url.clone(), shutdown_rx.clone()));
    tokio::spawn(sessions::run_purge(state.db.clone(), shutdown_rx.clone()));
    tokio::spawn(discord_roles::run_sync_loop(state.clone(), shutdown_rx.clone()));

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
        .with_graceful_shutdown(async move {
            let ctrl_c = async {
                tokio::signal::ctrl_c()
                    .await
                    .expect("failed to install CTRL+C signal handler");
            };
            #[cfg(unix)]
            let terminate = async {
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .expect("failed to install SIGTERM signal handler")
                    .recv()
                    .await;
            };
            #[cfg(not(unix))]
            let terminate = std::future::pending::<()>();

            tokio::select! {
                _ = ctrl_c => {},
                _ = terminate => {},
            }
            info!("shutdown signal received, stopping server");
            let _ = shutdown_tx.send(true);
        })
        .await
        .expect("server error");
}
