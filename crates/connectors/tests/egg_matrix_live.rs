//! Live egg compatibility matrix against a real Pelican panel. Never runs in CI:
//!   EGG_MATRIX_URL=https://ocd.vaultscope.de EGG_MATRIX_KEY_FILE=<path> EGG_MATRIX_CASES=<json>
//!   cargo test -p vaultscope-connectors --test egg_matrix_live -- --ignored --nocapture
//! Each case calls the production `OcdEngine::provision` with the same `extra` the storefront
//! order route builds, then checks install, Wings state, console, port, and applied env, and
//! deletes the server afterwards.

use std::time::{Duration, Instant};

use serde_json::{json, Value};
use vaultscope_common::types::ProvisionParams;
use vaultscope_connectors::ocd_engine::OcdEngine;
use vaultscope_connectors::ProvisioningProvider;

const PUBLIC_DEFAULTS: &[&str] = &["Pl3453Ch4n63M3!", "P@55w0rd"];
const NODE_IP: &str = "176.9.0.167";
const TEST_CUSTOMER: &str = "vs-egg-matrix-test";

fn redact(line: &str, secrets: &[String]) -> String {
    let mut out = line.to_string();
    for s in secrets.iter().filter(|s| s.len() >= 6) {
        out = out.replace(s.as_str(), "<redacted>");
    }
    out.chars().take(220).collect()
}

async fn run_case(engine: &OcdEngine, case: &Value) -> Value {
    let label = case["label"].as_str().unwrap_or("?").to_string();
    let mut report = json!({ "label": label, "slug": case["slug"], "egg": case["egg"] });
    let rand = vaultscope_common::crypto::generate_random_secret(6).to_ascii_lowercase();
    let mut extra = json!({
        "customer_id": TEST_CUSTOMER,
        "customer_email": "egg-matrix@vaultscope.de",
        "customer_username": "vseggmatrix",
        "idempotency_key": format!("eggmatrix-{}-{}", label, rand),
        "specs": case["specs"].clone(),
        "config": { "app_slug": case["slug"], "env": case["env"] },
    });
    for k in ["docker_image", "app_category", "pelican_egg_uuid", "pelican_egg_id"] {
        if !case[k].is_null() {
            extra[k] = case[k].clone();
        }
    }
    if case["slug"].as_str().unwrap_or("").is_empty() {
        extra["config"].as_object_mut().unwrap().remove("app_slug");
    }
    let params: ProvisionParams =
        serde_json::from_value(json!({ "name": format!("vs-eggtest-{}", label), "extra": extra }))
            .unwrap();

    let started = Instant::now();
    let res = match engine.provision(&params).await {
        Ok(r) => r,
        Err(e) => {
            report["provision"] = json!(format!("FAILED: {}", redact(&e.to_string(), &[])));
            return report;
        }
    };
    let pw = res.raw_response["password"].as_str().unwrap_or("").to_string();
    let mut secrets = vec![pw.clone()];
    if let Some(m) = case["env"].as_object() {
        for (k, v) in m {
            if k.contains("PASS") || k.contains("SECRET") || k.contains("KEY") {
                if let Some(s) = v.as_str() {
                    secrets.push(s.to_string());
                }
            }
        }
    }
    let Some(sid) = engine.parse_pelican_server_id(&res.resource_id) else {
        report["provision"] = json!(format!("no pelican id in {}", res.resource_id));
        return report;
    };
    report["provision"] = json!("ok");
    report["server_id"] = json!(sid);
    let port = res.raw_response["assigned_port"].as_i64();
    report["port"] = json!(port);

    // 1. Install phase
    let mut install = "timeout".to_string();
    while started.elapsed() < Duration::from_secs(600) {
        match engine.get_server(sid).await {
            Ok(s) => match s.status.as_ref().and_then(|v| v.as_str()) {
                Some("installing") => {}
                Some(other) => {
                    install = other.to_string();
                    break;
                }
                None => {
                    install = "installed".to_string();
                    break;
                }
            },
            Err(e) => {
                install = format!("error: {}", e);
                break;
            }
        }
        tokio::time::sleep(Duration::from_secs(8)).await;
    }
    report["install"] = json!(install);
    report["install_secs"] = json!(started.elapsed().as_secs());

    // 2. Runtime phase: wait for Wings "running", then let the app bind its port
    let mut state = String::from("unknown");
    if install == "installed" {
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(240) {
            state = engine
                .get_wings_server_state(sid)
                .await
                .unwrap_or_else(|e| format!("err:{}", redact(&e.to_string(), &[])));
            if state == "running" {
                break;
            }
            tokio::time::sleep(Duration::from_secs(6)).await;
        }
        if state == "running" {
            tokio::time::sleep(Duration::from_secs(20)).await;
            state = engine.get_wings_server_state(sid).await.unwrap_or(state);
        }
    }
    report["wings_state"] = json!(state);

    // 2b. Restart and make sure it comes back and stays up for 30 s.
    if state == "running" {
        let restarted = engine.wings_power_action(sid, "restart").await.is_ok();
        let t = Instant::now();
        let mut after = String::from("unknown");
        while restarted && t.elapsed() < Duration::from_secs(180) {
            tokio::time::sleep(Duration::from_secs(6)).await;
            after = engine.get_wings_server_state(sid).await.unwrap_or_else(|_| "err".into());
            if after == "running" {
                break;
            }
        }
        if after == "running" {
            tokio::time::sleep(Duration::from_secs(30)).await;
            after = engine.get_wings_server_state(sid).await.unwrap_or_else(|_| "err".into());
        }
        report["after_restart"] = json!(if restarted { after } else { "restart-call-failed".into() });
    }

    // 3. Port reachability (TCP + HTTP)
    if let Some(p) = port {
        let addr = format!("{}:{}", NODE_IP, p);
        let tcp = tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpStream::connect(&addr),
        )
        .await;
        report["tcp_open"] = json!(matches!(tcp, Ok(Ok(_))));
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(format!("http://{}/", addr))
            .send()
            .await;
        report["http"] = match http {
            Ok(r) => json!(r.status().as_u16()),
            Err(_) => json!("no-http"),
        };
    }

    // 4. Applied environment vs what VaultScope asked for
    if let Ok(s) = engine.get_server(sid).await {
        let applied = s.container.get("environment").cloned().unwrap_or(json!({}));
        let applied_obj = applied.as_object().cloned().unwrap_or_default();
        let wanted: Vec<String> = case["env"]
            .as_object()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default();
        let dropped: Vec<&String> = wanted.iter().filter(|k| !applied_obj.contains_key(*k)).collect();
        report["env_dropped"] = json!(dropped);
        let public_default: Vec<&String> = applied_obj
            .iter()
            .filter(|(_, v)| v.as_str().is_some_and(|x| PUBLIC_DEFAULTS.contains(&x)))
            .map(|(k, _)| k)
            .collect();
        report["public_default_secret"] = json!(public_default);
        report["image"] = s.container.get("image").cloned().unwrap_or(Value::Null);
    }

    // 5. Console tail
    if let Ok(lines) = engine.fetch_wings_server_logs(sid).await {
        let tail: Vec<String> = lines
            .iter()
            .rev()
            .take(8)
            .rev()
            .map(|l| redact(l, &secrets))
            .collect();
        report["console_tail"] = json!(tail);
    }

    // 5b. Real login check: the published default must be rejected, the applied password
    //     accepted. Passwords go to the checker through env vars and are never printed.
    if let (Some(kind), Ok(script), Some(p)) = (
        case["auth"].as_str(),
        std::env::var("EGG_MATRIX_AUTHCHECK"),
        port,
    ) {
        if let Ok(s) = engine.get_server(sid).await {
            let env = s.container.get("environment").cloned().unwrap_or(json!({}));
            let (good_key, bad, user) = if kind == "postgres" {
                ("PGPASSWORD", "Pl3453Ch4n63M3!", env["PGUSER"].as_str().unwrap_or("").to_string())
            } else {
                ("SERVER_PASSWORD", "P@55w0rd", String::new())
            };
            let good = env[good_key].as_str().unwrap_or("").to_string();
            let out = std::process::Command::new("python")
                .arg("-I")
                .arg(&script)
                .arg(kind)
                .arg(NODE_IP)
                .arg(p.to_string())
                .arg(&user)
                .env("AUTH_GOOD", &good)
                .env("AUTH_BAD", bad)
                .output();
            report["auth_check"] = match out {
                Ok(o) => json!(String::from_utf8_lossy(&o.stdout).trim().to_string()),
                Err(e) => json!(format!("checker failed: {}", e)),
            };
        }
    }

    // 6. Cleanup
    report["deleted"] = json!(engine.delete_server(sid, true).await.is_ok());
    report
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore]
async fn egg_matrix_live() {
    let url = std::env::var("EGG_MATRIX_URL").expect("EGG_MATRIX_URL");
    let key = std::fs::read_to_string(std::env::var("EGG_MATRIX_KEY_FILE").expect("key file"))
        .unwrap()
        .trim()
        .to_string();
    let cases: Vec<Value> = serde_json::from_str(
        &std::fs::read_to_string(std::env::var("EGG_MATRIX_CASES").expect("cases")).unwrap(),
    )
    .unwrap();
    let out_path = std::env::var("EGG_MATRIX_OUT").expect("out");
    let engine = std::sync::Arc::new(OcdEngine::with_pelican(
        "fsn1".into(),
        "ocd.vaultscope.de".into(),
        url,
        Some(key),
        None,
        1,
        Some(1),
    ));

    let mut results = Vec::new();
    for chunk in cases.chunks(4) {
        let mut set = tokio::task::JoinSet::new();
        for c in chunk.iter().cloned() {
            let e = engine.clone();
            set.spawn(async move { run_case(&e, &c).await });
        }
        while let Some(r) = set.join_next().await {
            let r = r.unwrap_or_else(|e| json!({ "panic": e.to_string() }));
            println!("{}", serde_json::to_string(&r).unwrap());
            results.push(r);
            std::fs::write(&out_path, serde_json::to_string_pretty(&results).unwrap()).unwrap();
        }
    }
    let _ = engine.delete_user_by_external_id(TEST_CUSTOMER).await;
}
