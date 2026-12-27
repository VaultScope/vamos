//! The forum: who may read, write and remove, and that nobody's name or e-mail address gets out.
mod common;

use axum::body::{to_bytes, Body};
use axum::http::{header, Request, StatusCode};
use axum::Router;
use chrono::{Duration, Utc};
use serde_json::{json, Value};
use tower::ServiceExt;
use uuid::Uuid;

use vaultscope_api::auth::{jwt, Audience, Claims};
use vaultscope_api::state::AppState;

fn token(state: &AppState, sub: Uuid, email: &str, admin: bool, jti: Option<String>) -> String {
    jwt::sign(
        &Claims {
            sub,
            email: email.to_string(),
            role: if admin { "admin".into() } else { "customer".into() },
            audience: if admin { Audience::Admin } else { Audience::Storefront },
            iat: Utc::now().timestamp(),
            exp: (Utc::now() + Duration::hours(1)).timestamp(),
            auth_version: Some(1),
            jti,
        },
        &state.config.jwt_secret,
    )
    .unwrap()
}

/// `token` may be empty: a visitor.
async fn send(app: &Router, token: &str, method: &str, uri: &str, body: Option<Value>) -> (StatusCode, Value) {
    let resp = app.clone().oneshot(Request::builder().uri("/api/csrf").body(Body::empty()).unwrap()).await.unwrap();
    let cookie = resp
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok()?.split(';').next().map(str::to_string))
        .collect::<Vec<_>>()
        .join("; ");
    let csrf: Value = serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap();
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::COOKIE, cookie)
        .header("x-csrf-token", csrf["token"].as_str().unwrap())
        .header(header::CONTENT_TYPE, "application/json");
    if !token.is_empty() {
        req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let req = req.body(body.map(|b| Body::from(b.to_string())).unwrap_or_else(Body::empty)).unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = to_bytes(resp.into_body(), 8 << 20).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

struct Person {
    id: Uuid,
    email: String,
    username: String,
    token: String,
}

async fn person(state: &AppState, username: Option<&str>) -> Person {
    let id = Uuid::now_v7();
    let tail = id.simple().to_string()[20..].to_string();
    let (email, username) = (format!("clear.name.{tail}@vs.test"), username.map(|u| format!("{u}_{tail}")).unwrap_or_default());
    sqlx::query(
        "INSERT INTO customers (id, external_id, username, name, email, status, email_verified, auth_version)
         VALUES ($1, $2, $3, 'Clear Name', $4, 'active', true, 1)",
    )
    .bind(id)
    .bind(format!("cust_forum_{tail}"))
    .bind(&username)
    .bind(&email)
    .execute(&state.db)
    .await
    .unwrap();
    let token = token(state, id, &email, false, None);
    Person { id, email, username, token }
}

/// Someone on the staff with exactly these permissions: their id and their token.
async fn staff(state: &AppState, external_id: Option<String>, permissions: &[&str]) -> (Uuid, String) {
    let (role, id) = (Uuid::now_v7(), Uuid::now_v7());
    let tail = id.simple().to_string();
    sqlx::query("INSERT INTO roles (id, name, permissions, mapped_group) VALUES ($1, $2, $3, $2)")
        .bind(role)
        .bind(format!("forum-{tail}"))
        .bind(permissions.iter().map(|p| p.to_string()).collect::<Vec<_>>())
        .execute(&state.db)
        .await
        .unwrap();
    let email = format!("staff_{tail}@vs.test");
    sqlx::query("INSERT INTO staff (id, external_id, username, email, role_id, auth_version) VALUES ($1, $2, $3, $4, $5, 1)")
        .bind(id)
        .bind(external_id.unwrap_or_else(|| format!("ext_{tail}")))
        .bind(format!("mod_{}", &tail[20..]))
        .bind(&email)
        .bind(role)
        .execute(&state.db)
        .await
        .unwrap();
    (id, token(state, id, &email, true, None))
}

fn question(title: &str) -> Value {
    json!({ "category": "storage", "title": title, "body": "It worked yesterday.\nWhat changed?" })
}

const THREADS: &str = "/api/storefront/forum/threads";

#[tokio::test]
async fn people_write_under_their_username_and_nothing_else_of_them_is_public() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (ada, ben) = (person(&state, Some("ada")).await, person(&state, Some("ben")).await);
    let title = format!("Größe der Ablage {}", ada.id.simple());

    // Only in person: no visitor, no API key, and nobody from support.
    assert_eq!(send(&app, "", "POST", THREADS, Some(question(&title))).await.0, StatusCode::UNAUTHORIZED);
    let support = token(&state, ada.id, &ada.email, false, Some(format!("impersonate:{}", Uuid::now_v7())));
    assert_eq!(send(&app, &support, "POST", THREADS, Some(question(&title))).await.0, StatusCode::FORBIDDEN);
    let raw = format!("vs_live_{}", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO customer_api_keys (customer_id, name, key_prefix, key_hash, scopes, channels) VALUES ($1, 'all', $2, $3, ARRAY['full'], ARRAY['api'])",
    )
    .bind(ada.id)
    .bind(&raw[..16])
    .bind(vaultscope_api::auth::hash_api_key(&raw))
    .execute(&state.db)
    .await
    .unwrap();
    assert_eq!(send(&app, &raw, "POST", THREADS, Some(question(&title))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &raw, "GET", THREADS, None).await.0, StatusCode::OK);

    // Without a username there is nothing to write under.
    let nameless = person(&state, None).await;
    let (status, body) = send(&app, &nameless.token, "POST", THREADS, Some(question(&title))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body["error"].as_str().unwrap().contains("username"), "{body}");
    // Nobody passes for the team, but the team may use its name.
    let fake = person(&state, Some("Vault-Scope Support")).await;
    assert_eq!(send(&app, &fake.token, "POST", THREADS, Some(question(&title))).await.0, StatusCode::BAD_REQUEST);

    let (status, made) = send(&app, &ada.token, "POST", THREADS, Some(question(&title))).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    let slug = made["slug"].as_str().unwrap().to_string();
    assert!(slug.starts_with("groesse-der-ablage-"), "{slug}");
    let one = format!("{THREADS}/{slug}");
    let (status, reply) = send(&app, &ben.token, "POST", &format!("{one}/posts"), Some(json!({ "body": "<b>Try</b> `df -h`" }))).await;
    assert_eq!((status, reply["author"]["username"].as_str()), (StatusCode::CREATED, Some(ben.username.as_str())), "{reply}");

    // A visitor reads it all; `mine` is only for the one who wrote it.
    let (_, seen) = send(&app, "", "GET", &one, None).await;
    assert_eq!((seen["replies"].as_i64(), seen["people"].as_i64(), seen["mine"].as_bool()), (Some(1), Some(2), Some(false)), "{seen}");
    assert_eq!(seen["posts"][1]["body"], "<b>Try</b> `df -h`");
    let (_, own) = send(&app, &ada.token, "GET", &one, None).await;
    assert_eq!((own["mine"].as_bool(), own["posts"][0]["mine"].as_bool(), own["posts"][1]["mine"].as_bool()), (Some(true), Some(true), Some(false)));

    let (_, list) = send(&app, "", "GET", &format!("{THREADS}?q={}", ada.id.simple()), None).await;
    assert_eq!((list["total"].as_i64(), list["items"][0]["author"]["username"].as_str()), (Some(1), Some(ada.username.as_str())), "{list}");
    let (_, overview) = send(&app, "", "GET", "/api/storefront/forum", None).await;
    assert_eq!(overview["categories"].as_array().unwrap().len(), 7);
    for answer in [&seen, &own, &list, &overview, &reply, &made] {
        let text = answer.to_string();
        assert!(!text.contains("Clear Name") && !text.contains("clear.name") && !text.contains(&ada.id.to_string()), "{text}");
    }

    // Closing the account leaves the posts, without a name.
    sqlx::query("DELETE FROM customers WHERE id = $1").bind(ben.id).execute(&state.db).await.unwrap();
    let (_, after) = send(&app, "", "GET", &one, None).await;
    assert_eq!(after["posts"][1]["author"], json!({ "username": null, "team": false }), "{after}");
}

#[tokio::test]
async fn people_change_and_remove_what_they_wrote() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (ada, ben) = (person(&state, Some("ada")).await, person(&state, Some("ben")).await);
    let open = |title: &str| question(title);
    let slug = send(&app, &ada.token, "POST", THREADS, Some(open("Where is my data?"))).await.1["slug"].as_str().unwrap().to_string();
    let one = format!("{THREADS}/{slug}");
    let reply = send(&app, &ben.token, "POST", &format!("{one}/posts"), Some(json!({ "body": "In Germany." }))).await.1;
    let seen = send(&app, &ada.token, "GET", &one, None).await.1;
    let post = |id: &Value| format!("/api/storefront/forum/posts/{}", id.as_str().unwrap());
    let (first, second) = (post(&seen["posts"][0]["id"]), post(&reply["id"]));

    assert_eq!(send(&app, &ben.token, "PATCH", &first, Some(json!({ "body": "Mine now" }))).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &ben.token, "DELETE", &first, None).await.0, StatusCode::FORBIDDEN);
    let change = json!({ "body": "Which country is my data in?", "title": "Which country is my data in?" });
    assert_eq!(send(&app, &ada.token, "PATCH", &first, Some(change)).await.0, StatusCode::OK);
    let seen = send(&app, "", "GET", &one, None).await.1;
    assert_eq!(seen["title"], "Which country is my data in?");
    assert!(seen["posts"][0]["edited_at"].is_string() && seen["posts"][1]["edited_at"].is_null(), "{seen}");

    // Only whoever asked says what helped.
    let solution = format!("{one}/solution");
    let choose = |id: &Value| Some(json!({ "post_id": id }));
    assert_eq!(send(&app, &ben.token, "PUT", &solution, choose(&reply["id"])).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &ada.token, "PUT", &solution, choose(&seen["posts"][0]["id"])).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, &ada.token, "PUT", &solution, choose(&reply["id"])).await.0, StatusCode::OK);
    let seen = send(&app, "", "GET", &format!("{one}?post={}", reply["id"].as_str().unwrap()), None).await.1;
    assert_eq!((seen["posts"][1]["solution"].as_bool(), seen["page"].as_i64()), (Some(true), Some(1)), "{seen}");

    // A question others have answered stays; a removed answer is no solution any more.
    assert_eq!(send(&app, &ada.token, "DELETE", &first, None).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &ben.token, "DELETE", &second, None).await.1["thread_removed"], false);
    let seen = send(&app, "", "GET", &one, None).await.1;
    assert_eq!((seen["replies"].as_i64(), seen["solution_post_id"].is_null()), (Some(0), true), "{seen}");
    assert_eq!(send(&app, &ada.token, "DELETE", &first, None).await.1["thread_removed"], true);
    assert_eq!(send(&app, "", "GET", &one, None).await.0, StatusCode::NOT_FOUND);

    // Texts are checked, and there is a limit to how many in a short time.
    for bad in [json!({ "category": "storage", "title": "Hi", "body": "x" }), json!({ "category": "storage", "title": "Long enough", "body": "  " }), json!({ "category": "gossip", "title": "Long enough", "body": "x" })] {
        assert_eq!(send(&app, &ada.token, "POST", THREADS, Some(bad)).await.0, StatusCode::BAD_REQUEST);
    }
    for n in 2..=5 {
        assert_eq!(send(&app, &ada.token, "POST", THREADS, Some(open(&format!("Question number {n}")))).await.0, StatusCode::CREATED);
    }
    let (status, body) = send(&app, &ada.token, "POST", THREADS, Some(open("Question number 6"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn staff_removes_with_a_reason_and_only_with_the_permission() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let (ada, spam) = (person(&state, Some("ada")).await, person(&state, Some("keyshop")).await);
    let (_, other) = staff(&state, None, &["tickets.manage", "customers.view"]).await;
    let (_, moderator) = staff(&state, None, &["forum.moderate"]).await;
    let webhook: Uuid = sqlx::query_scalar(
        "INSERT INTO webhooks (name, kind, url_encrypted, url_hint, events) VALUES ('forum test', 'json', 'x', 'x',
         ARRAY['forum.thread_created','forum.reply_created','forum.thread_solved','forum.post_removed']) RETURNING id",
    )
    .fetch_one(&state.db)
    .await
    .unwrap();

    let title = format!("Which game server {}", ada.id.simple());
    let slug = send(&app, &ada.token, "POST", THREADS, Some(question(&title))).await.1["slug"].as_str().unwrap().to_string();
    let one = format!("{THREADS}/{slug}");
    let ad = send(&app, &spam.token, "POST", &format!("{one}/posts"), Some(json!({ "body": "Buy cheap keys" }))).await.1;
    let ad = ad["id"].as_str().unwrap();

    let admin = "/api/admin/forum";
    let list = format!("{admin}/threads?q={}", ada.id.simple());
    assert_eq!(send(&app, &other, "GET", &list, None).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &ada.token, "GET", &list, None).await.0, StatusCode::FORBIDDEN);
    let (_, found) = send(&app, &moderator, "GET", &list, None).await;
    assert_eq!((found["total"].as_i64(), found["items"][0]["username"].as_str()), (Some(1), Some(ada.username.as_str())), "{found}");
    let thread = found["items"][0]["id"].as_str().unwrap().to_string();

    let remove = format!("{admin}/posts/{ad}/remove");
    let why = Some(json!({ "reason": "Advertising is not allowed." }));
    assert_eq!(send(&app, &other, "POST", &remove, why.clone()).await.0, StatusCode::FORBIDDEN);
    assert_eq!(send(&app, &moderator, "POST", &remove, Some(json!({ "reason": " " }))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(send(&app, &moderator, "POST", &remove, why.clone()).await.0, StatusCode::OK);
    assert_eq!(send(&app, &moderator, "POST", &remove, why.clone()).await.0, StatusCode::NOT_FOUND);
    let public = send(&app, "", "GET", &one, None).await.1;
    assert!(public["replies"] == 0 && !public.to_string().contains("cheap keys"), "{public}");
    // Staff still sees what it said and why it went. So does whoever wrote it, in their activity.
    let detail = send(&app, &moderator, "GET", &format!("{admin}/threads/{thread}"), None).await.1;
    assert_eq!((detail["posts"][1]["body"].as_str(), detail["posts"][1]["removed_reason"].as_str()), (Some("Buy cheap keys"), Some("Advertising is not allowed.")), "{detail}");
    assert!(detail["posts"][1]["removed_by"].as_str().unwrap().starts_with("mod_"));
    let removed = send(&app, &moderator, "GET", &format!("{list}&state=removed"), None).await.1;
    assert_eq!(removed["total"], 1);

    assert_eq!(send(&app, &moderator, "POST", &format!("{admin}/posts/{ad}/restore"), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, "", "GET", &one, None).await.1["replies"], 1);
    // What people take down themselves stays down.
    assert_eq!(send(&app, &spam.token, "DELETE", &format!("/api/storefront/forum/posts/{ad}"), None).await.0, StatusCode::OK);
    assert_eq!(send(&app, &moderator, "POST", &format!("{admin}/posts/{ad}/restore"), None).await.0, StatusCode::FORBIDDEN);

    // Closed: readable, but nobody writes in it.
    let update = format!("{admin}/threads/{thread}");
    assert_eq!(send(&app, &moderator, "PATCH", &update, Some(json!({ "locked": true, "category": "feedback" }))).await.0, StatusCode::OK);
    let public = send(&app, "", "GET", &one, None).await.1;
    assert_eq!((public["locked"].as_bool(), public["category"].as_str()), (Some(true), Some("feedback")));
    assert_eq!(send(&app, &ada.token, "POST", &format!("{one}/posts"), Some(json!({ "body": "Hello?" }))).await.0, StatusCode::BAD_REQUEST);

    assert_eq!(send(&app, &moderator, "POST", &format!("{update}/remove"), why).await.0, StatusCode::OK);
    assert_eq!(send(&app, "", "GET", &one, None).await.0, StatusCode::NOT_FOUND);

    // Webhooks: the username is in there, name, e-mail address and account are not.
    let mut sent: Vec<(String, Value)> = Vec::new();
    for _ in 0..40 {
        // Other tests write as well; the title says which are from here.
        sent = sqlx::query_as("SELECT event, payload FROM webhook_deliveries WHERE webhook_id = $1 AND payload::text LIKE $2")
            .bind(webhook)
            .bind(format!("%{}%", ada.id.simple()))
            .fetch_all(&state.db)
            .await
            .unwrap();
        if sent.len() >= 4 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    sqlx::query("DELETE FROM webhooks WHERE id = $1").bind(webhook).execute(&state.db).await.unwrap();
    let of = |event: &str| sent.iter().filter(|s| s.0 == event && s.1.to_string().contains(ada.username.as_str())).count();
    assert!(of("forum.thread_created") == 1 && of("forum.post_removed") == 1, "{sent:?}");
    let all = format!("{sent:?}");
    assert!(all.contains("keyshop") && !all.contains("Clear Name") && !all.contains("clear.name"), "{all}");
}

#[tokio::test]
async fn the_team_is_marked_and_old_removed_posts_are_deleted() {
    let state = common::test_app_state().await;
    let app = vaultscope_api::routes::build_router(state.clone());
    let member = person(&state, Some("vaultscope_nico")).await;
    staff(&state, Some(format!("customer_{}", member.id)), &[]).await;
    let slug = send(&app, &member.token, "POST", THREADS, Some(question("Maintenance on Sunday"))).await.1["slug"].as_str().unwrap().to_string();
    let one = format!("{THREADS}/{slug}");
    assert_eq!(send(&app, "", "GET", &one, None).await.1["posts"][0]["author"]["team"], true);

    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM forum_threads WHERE slug = $1").bind(&slug).fetch_one(&state.db).await.unwrap()
    };
    for (days, left) in [(89, 1), (91, 0)] {
        sqlx::query("UPDATE forum_threads SET deleted_at = now() - make_interval(days => $2) WHERE slug = $1")
            .bind(&slug)
            .bind(days)
            .execute(&state.db)
            .await
            .unwrap();
        vaultscope_api::forum::purge(&state.db).await.unwrap();
        assert_eq!(count().await, left, "{days} days");
    }
}
