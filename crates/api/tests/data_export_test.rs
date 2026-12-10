mod common;

use uuid::Uuid;

#[tokio::test]
async fn data_export_runs_every_query_and_leaves_secrets_out() {
    let state = common::test_app_state().await;
    let pool = state.db.clone();
    let id = Uuid::now_v7();
    let short = id.simple().to_string();
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, password_hash, totp_secret, auth_version)
         VALUES ($1, $2, $3, 'Export Test', $4, 'active', true, 'HASH-SHOULD-NOT-LEAK', 'TOTP-SHOULD-NOT-LEAK', 1)",
    )
    .bind(id)
    .bind(format!("cust_export_{short}"))
    .bind(format!("u_exp_{}", &short[20..]))
    .bind(format!("export-{}@test.local", &short[20..]))
    .execute(&pool)
    .await
    .unwrap();

    let zip = vaultscope_api::data_export::build_export(&pool, id).await.expect("all export queries run");
    if let Ok(dir) = std::env::var("DATA_EXPORT_TEST_OUT") {
        std::fs::write(format!("{dir}/export.zip"), &zip).unwrap();
    }
    let text = String::from_utf8_lossy(&zip);
    for name in ["README.txt", "account.json", "services.json", "invoices.json", "support_tickets.json", "activity.json"] {
        assert!(text.contains(name), "missing {name}");
    }
    assert!(text.contains("Export Test"));
    assert!(!text.contains("HASH-SHOULD-NOT-LEAK"));
    assert!(!text.contains("TOTP-SHOULD-NOT-LEAK"));
    assert!(!text.contains("password_hash"));

    sqlx::query("DELETE FROM customers WHERE id = $1").bind(id).execute(&pool).await.unwrap();
}
