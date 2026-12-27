//! CAMOS email templates: every seeded template must render completely, and the send path must
//! honour "enabled", fall back to built-in text only where intended, and log each attempt.
//!
//! Tests run as debug builds without `SMTP_HOST`, so nothing leaves the machine: a send attempt
//! is recorded in `email_log` as failed with "SMTP is not configured". That is enough to prove
//! which template (or fallback) was chosen.

mod common;

use uuid::Uuid;
use vaultscope_api::mailer::{self, TemplateOutcome};
use vaultscope_api::state::AppState;
use vaultscope_db::models::EmailTemplate;

async fn insert_template(state: &AppState, name: &str, subject: &str, body: &str, enabled: bool) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO email_templates (name, category, subject, body, variables, enabled)
         VALUES ($1, 'system', $2, $3, '[]', $4) RETURNING id",
    )
    .bind(name)
    .bind(subject)
    .bind(body)
    .bind(enabled)
    .fetch_one(&state.db)
    .await
    .expect("insert template")
}

async fn logged(state: &AppState, recipient: &str) -> Vec<(String, Option<Uuid>)> {
    sqlx::query_as("SELECT subject, template_id FROM email_log WHERE recipient = $1 ORDER BY sent_at")
        .bind(recipient)
        .fetch_all(&state.db)
        .await
        .expect("read email_log")
}

async fn cleanup(state: &AppState, template_name: &str, recipient: &str) {
    let _ = sqlx::query("DELETE FROM email_log WHERE recipient = $1").bind(recipient).execute(&state.db).await;
    let _ = sqlx::query("DELETE FROM email_templates WHERE name = $1").bind(template_name).execute(&state.db).await;
}

#[tokio::test]
async fn every_template_renders_without_unresolved_variables() {
    let state = common::test_app_state().await;
    let templates: Vec<EmailTemplate> = sqlx::query_as("SELECT * FROM email_templates ORDER BY name")
        .fetch_all(&state.db)
        .await
        .unwrap();
    assert!(templates.len() >= 16, "expected the 16 seeded templates, found {}", templates.len());

    let mut vars = mailer::sample_vars(&state, "customer@example.test").await;
    vars.extend(mailer::global_vars(&state).await);

    for template in &templates {
        let subject = mailer::render_template(&template.subject, &vars, false);
        let body = mailer::render_template(&template.body, &vars, true);
        assert!(!subject.contains("{{"), "template \"{}\" subject has an unresolved variable: {subject}", template.name);
        assert!(!body.contains("{{"), "template \"{}\" body has an unresolved variable: {body}", template.name);

        // Every variable the template advertises in CAMOS must be one the API actually supplies.
        for declared in template.variables.as_array().into_iter().flatten().filter_map(|v| v.as_str()) {
            assert!(
                vars.iter().any(|(k, _)| *k == declared),
                "template \"{}\" declares {{{{{declared}}}}} but no email supplies it",
                template.name
            );
        }
    }
}

#[tokio::test]
async fn enabled_template_is_attempted_and_logged_with_its_id() {
    let state = common::test_app_state().await;
    let name = format!("zz-test-{}", Uuid::now_v7());
    let recipient = format!("{}@example.test", Uuid::now_v7());
    let id = insert_template(&state, &name, "Hello {{name}}", "<p>Hi {{name}}</p>", true).await;

    let vars = [("name", "Sam <script>".to_string())];
    let outcome = mailer::send_template_to(&state, &name, std::slice::from_ref(&recipient), &vars).await;
    assert_eq!(outcome, TemplateOutcome::Failed, "SMTP is unconfigured in tests, so delivery fails after rendering");

    let rows = logged(&state, &recipient).await;
    assert_eq!(rows, vec![("Hello Sam <script>".to_string(), Some(id))]);

    cleanup(&state, &name, &recipient).await;
}

#[tokio::test]
async fn disabled_template_sends_nothing_unless_essential() {
    let state = common::test_app_state().await;
    let name = format!("zz-test-{}", Uuid::now_v7());
    let recipient = format!("{}@example.test", Uuid::now_v7());
    insert_template(&state, &name, "Custom subject", "<p>Custom</p>", false).await;
    let fallback = Some(("Built-in subject".to_string(), "Built-in body".to_string()));

    assert_eq!(
        mailer::send_template_to(&state, &name, std::slice::from_ref(&recipient), &[]).await,
        TemplateOutcome::Disabled
    );

    // Switched off in CAMOS: no email at all.
    mailer::notify(&state, &name, std::slice::from_ref(&recipient), &[], fallback.clone(), false).await;
    assert!(logged(&state, &recipient).await.is_empty());

    // Account-critical mail (verification, password reset) still goes out with the built-in text.
    mailer::notify(&state, &name, std::slice::from_ref(&recipient), &[], fallback, true).await;
    assert_eq!(logged(&state, &recipient).await, vec![("Built-in subject".to_string(), None)]);

    cleanup(&state, &name, &recipient).await;
}

#[tokio::test]
async fn missing_template_uses_the_fallback_only_when_there_is_one() {
    let state = common::test_app_state().await;
    let name = format!("zz-missing-{}", Uuid::now_v7());
    let recipient = format!("{}@example.test", Uuid::now_v7());

    assert_eq!(
        mailer::send_template_to(&state, &name, std::slice::from_ref(&recipient), &[]).await,
        TemplateOutcome::Missing
    );

    mailer::notify(&state, &name, std::slice::from_ref(&recipient), &[], None, false).await;
    assert!(logged(&state, &recipient).await.is_empty());

    let fallback = Some(("Built-in subject".to_string(), "Built-in body".to_string()));
    mailer::notify(&state, &name, std::slice::from_ref(&recipient), &[], fallback, false).await;
    assert_eq!(logged(&state, &recipient).await, vec![("Built-in subject".to_string(), None)]);

    cleanup(&state, &name, &recipient).await;
}
