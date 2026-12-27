use std::sync::Arc;

use tracing::{info, warn};
use vaultscope_common::types::{PowerAction, ProvisionParams, ReinstallParams};
use vaultscope_connectors::{ConnectorError, ProvisioningProvider};
use vaultscope_db::models::Job;

use crate::runner::ConnectorRegistry;

pub async fn execute(
    job: &Job,
    connectors: &Arc<dyn ConnectorRegistry>,
) -> Result<serde_json::Value, ConnectorError> {
    match job.task.as_str() {
        "provision" => provision(job, connectors).await,
        "power_action" => power_action(job, connectors).await,
        "delete" => delete_resource(job, connectors).await,
        "reinstall" => reinstall(job, connectors).await,
        "modify" => modify_task(job, connectors).await,
        other => Err(ConnectorError::Api(format!("unknown task: {}", other))),
    }
}

async fn get_connector(
    job: &Job,
    connectors: &Arc<dyn ConnectorRegistry>,
) -> Result<Arc<dyn ProvisioningProvider>, ConnectorError> {
    connectors
        .get(&job.target_api)
        .await
        .ok_or(ConnectorError::NotFound(format!(
            "provider {}",
            job.target_api
        )))
}

async fn provision(
    job: &Job,
    connectors: &Arc<dyn ConnectorRegistry>,
) -> Result<serde_json::Value, ConnectorError> {
    let connector = get_connector(job, connectors).await?;
    let payload = job
        .request_payload
        .as_ref()
        .ok_or(ConnectorError::BadConfig)?;
    let mut params: ProvisionParams =
        serde_json::from_value(payload.clone()).map_err(|e| ConnectorError::Api(e.to_string()))?;

    if params.extra.get("idempotency_key").is_none() {
        if let Some(obj) = params.extra.as_object_mut() {
            obj.insert(
                "idempotency_key".to_string(),
                serde_json::Value::String(job.id.to_string()),
            );
        } else {
            params.extra = serde_json::json!({ "idempotency_key": job.id.to_string() });
        }
    }

    info!(connector = connector.name(), server = %params.name, "provisioning server");
    let result = connector.provision(&params).await?;
    serde_json::to_value(&result).map_err(|e| ConnectorError::Api(e.to_string()))
}

async fn power_action(
    job: &Job,
    connectors: &Arc<dyn ConnectorRegistry>,
) -> Result<serde_json::Value, ConnectorError> {
    let connector = get_connector(job, connectors).await?;
    let payload = job
        .request_payload
        .as_ref()
        .ok_or(ConnectorError::BadConfig)?;
    let resource_id = payload["resource_id"]
        .as_str()
        .ok_or(ConnectorError::BadConfig)?;
    let action: PowerAction = serde_json::from_value(payload["action"].clone())
        .map_err(|e| ConnectorError::Api(e.to_string()))?;

    let suspend = payload
        .get("suspend")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let unsuspend = payload
        .get("unsuspend")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    // Unsuspend at the provider before powering on so suspended servers accept start.
    if unsuspend {
        connector.set_suspended(resource_id, false).await?;
    }

    if suspend {
        // Best-effort power action before marking the resource suspended at the provider.
        if let Err(e) = connector.power_action(resource_id, action).await {
            warn!(
                job_id = %job.id,
                resource_id = %resource_id,
                error = %e,
                "power_action failed prior to provider suspend; proceeding with set_suspended"
            );
        }
        connector.set_suspended(resource_id, true).await?;
    } else {
        connector.power_action(resource_id, action).await?;
    }
    Ok(serde_json::json!({"ok": true}))
}

async fn delete_resource(
    job: &Job,
    connectors: &Arc<dyn ConnectorRegistry>,
) -> Result<serde_json::Value, ConnectorError> {
    let connector = get_connector(job, connectors).await?;
    let payload = job
        .request_payload
        .as_ref()
        .ok_or(ConnectorError::BadConfig)?;
    let resource_id = payload["resource_id"]
        .as_str()
        .ok_or(ConnectorError::BadConfig)?;

    connector.delete(resource_id).await?;
    // Subdomain records of the deleted app (set when billing ends a subscription).
    let dns: Vec<(String, Option<String>)> = payload["dns_records"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|r| {
                    let fqdn = r["domain"].as_str()?.to_string();
                    Some((fqdn, r["record_id"].as_str().map(str::to_string)))
                })
                .collect()
        })
        .unwrap_or_default();
    if !dns.is_empty() {
        connector.release_dns_records(&dns).await?;
    }
    Ok(serde_json::json!({"ok": true}))
}

async fn reinstall(
    job: &Job,
    connectors: &Arc<dyn ConnectorRegistry>,
) -> Result<serde_json::Value, ConnectorError> {
    let connector = get_connector(job, connectors).await?;
    let payload = job
        .request_payload
        .as_ref()
        .ok_or(ConnectorError::BadConfig)?;
    let resource_id = payload["resource_id"]
        .as_str()
        .ok_or(ConnectorError::BadConfig)?;
    let params: ReinstallParams = serde_json::from_value(payload["params"].clone())
        .map_err(|e| ConnectorError::Api(e.to_string()))?;

    // The runner encrypts a returned password onto the service and strips it from the job record.
    match connector.reinstall_returning_password(resource_id, &params).await? {
        Some(password) => Ok(serde_json::json!({"ok": true, "root_password": password})),
        None => Ok(serde_json::json!({"ok": true})),
    }
}

async fn modify_task(
    job: &Job,
    connectors: &Arc<dyn ConnectorRegistry>,
) -> Result<serde_json::Value, ConnectorError> {
    let connector = get_connector(job, connectors).await?;
    let payload = job
        .request_payload
        .as_ref()
        .ok_or(ConnectorError::BadConfig)?;
    let resource_id = payload["resource_id"]
        .as_str()
        .or_else(|| payload["provider_resource_id"].as_str())
        .ok_or(ConnectorError::BadConfig)?;

    connector.modify(resource_id, payload).await?;
    Ok(serde_json::json!({"ok": true}))
}
