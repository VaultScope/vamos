mod common;

use uuid::Uuid;
use vaultscope_api::outbound_webhooks::queue_blog_published;

async fn deliveries(pool: &sqlx::PgPool, webhook_id: Uuid) -> Vec<serde_json::Value> {
    sqlx::query_scalar("SELECT payload FROM webhook_deliveries WHERE webhook_id = $1 AND event = 'blog.published' ORDER BY created_at")
        .bind(webhook_id)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn blog_post_is_announced_once() {
    let pool = common::setup_test_db().await;
    let base = "https://vaultscope.test";

    let role_id = Uuid::now_v7();
    sqlx::query("INSERT INTO roles (id, name, permissions, mapped_group) VALUES ($1, $2, ARRAY['blog.write']::text[], $3)")
        .bind(role_id)
        .bind(format!("blog-{}", role_id.simple()))
        .bind(format!("grp-blog-{}", role_id.simple()))
        .execute(&pool)
        .await
        .unwrap();
    let staff_id = Uuid::now_v7();
    sqlx::query("INSERT INTO staff (id, external_id, username, first_name, last_name, email, role_id, auth_version) VALUES ($1, $2, $3, 'Jane', 'Writer', $4, $5, 1)")
        .bind(staff_id)
        .bind(staff_id.to_string())
        .bind(format!("w_{}", staff_id.simple()))
        .bind(format!("w_{}@vs.test", staff_id.simple()))
        .bind(role_id)
        .execute(&pool)
        .await
        .unwrap();
    let webhook_id: Uuid = sqlx::query_scalar(
        "INSERT INTO webhooks (name, kind, url_encrypted, url_hint, events) VALUES ('blog test', 'discord', 'x', 'x', ARRAY['blog.published']) RETURNING id",
    )
    .fetch_one(&pool)
    .await
    .unwrap();

    let slug = format!("hello-{}", staff_id.simple());
    let post_id: Uuid = sqlx::query_scalar(
        "INSERT INTO blog_posts (title, slug, excerpt, image_url, content, author_id, status, tags)
         VALUES ('Hello', $1, 'An excerpt', '/uploads/blog/a.webp', 'Body', $2, 'draft', ARRAY['News']) RETURNING id",
    )
    .bind(&slug)
    .bind(staff_id)
    .fetch_one(&pool)
    .await
    .unwrap();

    // Drafts are never announced.
    queue_blog_published(&pool, base, post_id).await;
    assert!(deliveries(&pool, webhook_id).await.is_empty());

    // First publish: one delivery with the public link, picture and author.
    sqlx::query("UPDATE blog_posts SET status = 'published', published_at = now() WHERE id = $1").bind(post_id).execute(&pool).await.unwrap();
    queue_blog_published(&pool, base, post_id).await;
    let sent = deliveries(&pool, webhook_id).await;
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["title"], "Hello");
    assert_eq!(sent[0]["public_url"], format!("{base}/blog/{slug}"));
    assert_eq!(sent[0]["image_url"], format!("{base}/uploads/blog/a.webp"));
    assert_eq!(sent[0]["admin_path"], format!("/blog/{post_id}"));
    assert!(sent[0]["fields"].to_string().contains("Jane Writer"));

    // Saving again, and unpublishing then republishing, do not announce it again.
    queue_blog_published(&pool, base, post_id).await;
    sqlx::query("UPDATE blog_posts SET status = 'draft', published_at = NULL WHERE id = $1").bind(post_id).execute(&pool).await.unwrap();
    sqlx::query("UPDATE blog_posts SET status = 'published', published_at = now() WHERE id = $1").bind(post_id).execute(&pool).await.unwrap();
    queue_blog_published(&pool, base, post_id).await;
    assert_eq!(deliveries(&pool, webhook_id).await.len(), 1);

    sqlx::query("DELETE FROM webhooks WHERE id = $1").bind(webhook_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM blog_posts WHERE id = $1").bind(post_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM staff WHERE id = $1").bind(staff_id).execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM roles WHERE id = $1").bind(role_id).execute(&pool).await.unwrap();
}
