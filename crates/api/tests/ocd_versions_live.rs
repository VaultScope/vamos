//! Asks the real, public sources for versions. By hand, because it needs the internet:
//! `cargo test -p vaultscope-api --test ocd_versions_live -- --ignored --nocapture`

mod common;

use std::collections::BTreeSet;

use vaultscope_api::{ocd_images, ocd_versions};

#[tokio::test]
#[ignore = "needs the internet"]
async fn every_public_source_answers_with_a_version() {
    let state = common::test_app_state().await;
    let runtimes = ["nodejs_26", "nodejs_24", "nodejs_22", "python_3.14", "java_21", "java_25", "bun_latest", "dart_stable", "elixir_latest", "rust_latest"];
    let databases = ["postgres_16", "mariadb_11.4", "redis_7"];
    let mut images: BTreeSet<String> = runtimes.iter().map(|t| format!("ghcr.io/pelican-eggs/yolks:{t}")).collect();
    images.extend(databases.iter().chain(&runtimes[..3]).map(|t| format!("ghcr.io/parkervcp/yolks:{t}")));
    images.insert("ghcr.io/nodvard/deck-pelican:latest".into());

    sqlx::query("DELETE FROM ocd_image_builds").execute(&state.db).await.unwrap();
    let (_, releases) = tokio::join!(ocd_images::refresh(&state.db, &images), ocd_versions::refresh_latest_releases(&state.db));
    assert_eq!(ocd_images::refresh(&state.db, &images).await, 0, "a known build is not stored again");

    let known = ocd_images::known(&state.db).await;
    for image in &images {
        let builds = known.get(image).unwrap_or_else(|| panic!("no build of {image}"));
        println!("{image}: {}", builds.iter().map(|b| format!("{} ({})", b.name(), b.built_at.date_naive())).collect::<Vec<_>>().join(", "));
        // Dart's image does not say which version is inside.
        assert!(builds[0].version.is_some() || image.contains("dart"), "{image} names no version");
    }
    assert!(known["ghcr.io/nodvard/deck-pelican:latest"].len() > 3, "earlier releases are known too");
    let mut latest: Vec<_> = ocd_versions::latest_releases(&state.db).await.into_iter().collect();
    latest.sort();
    println!("{releases} releases: {latest:?}");
    for game in ["game-rust", "game-palworld", "game-satisfactory", "game-minecraft-paper", "game-minecraft-purpur", "game-minecraft-vanilla", "game-minecraft-fabric", "game-minecraft-forge"] {
        assert!(latest.iter().any(|(slug, _)| slug == game), "no version of {game}");
    }
}
