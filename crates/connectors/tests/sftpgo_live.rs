//! Against a real file server on this computer. Skipped without `SFTPGO_TEST_URL` (and `SFTPGO_TEST_LOGIN`, `user:password`).
use chrono::{Duration, Utc};
use reqwest::Method;
use vaultscope_common::types::ProvisionParams;
use vaultscope_connectors::{sftpgo::SftpGo, ConnectorError, ProvisioningProvider};

#[tokio::test]
async fn files_are_listed_shared_and_read_in_parts() {
    let (Ok(url), Ok(login)) = (std::env::var("SFTPGO_TEST_URL"), std::env::var("SFTPGO_TEST_LOGIN")) else { return };
    let (name, pass) = login.split_once(':').unwrap();
    let api = SftpGo::new(url.clone(), name.into(), pass.into());
    let params: ProvisionParams = serde_json::from_value(serde_json::json!({
        "service_id": "00000000-0000-0000-0000-000000000001", "name": "t", "target": "t", "location": "", "image": "", "extra": {}
    }))
    .unwrap();
    let made = api.provision(&params).await.unwrap();
    let user = made.resource_id.as_str();
    let password = made.raw_response["password"].as_str().unwrap();

    // The customer uploads a file with their own login.
    let http = reqwest::Client::new();
    let answer: serde_json::Value = http.get(format!("{url}/api/v2/user/token")).basic_auth(user, Some(password)).send().await.unwrap().json().await.unwrap();
    let up = http
        .post(format!("{url}/api/v2/user/files/upload?path=%2Fclips%2Fa%20%C3%A4.mp4&mkdir_parents=true"))
        .bearer_auth(answer["access_token"].as_str().unwrap())
        .header("content-type", "video/mp4")
        .body("0123456789")
        .send()
        .await
        .unwrap();
    assert!(up.status().is_success(), "{}", up.text().await.unwrap());

    let top = api.list(user, "/").await.unwrap();
    assert_eq!((top.len(), top[0].name.as_str(), top[0].folder), (1, "clips", true));
    assert_eq!(api.list(user, "/clips").await.unwrap()[0].size, 10);
    assert!(matches!(api.list(user, "/none").await, Err(ConnectorError::NotFound(_))));
    assert!(matches!(api.share(user, "/clips/none.mp4", None).await, Err(ConnectorError::NotFound(_))));

    let (share, entry) = api.share(user, "/clips/a ä.mp4", None).await.unwrap();
    assert!(!entry.folder);
    let part = api.open_share(&share, false, Method::GET, Some("bytes=2-4")).await.unwrap();
    assert_eq!((part.status().as_u16(), part.headers()["content-type"].to_str().unwrap()), (206, "video/mp4"));
    assert_eq!(part.text().await.unwrap(), "234");
    assert_eq!(api.open_share(&share, false, Method::GET, Some("bytes=99-")).await.unwrap().status(), 416);
    assert_eq!(api.open_share(&share, false, Method::HEAD, None).await.unwrap().headers()["content-length"], "10");

    let (folder, entry) = api.share(user, "/clips", Some(Utc::now() + Duration::seconds(2))).await.unwrap();
    assert!(entry.folder);
    assert!(api.open_share(&folder, true, Method::GET, None).await.unwrap().bytes().await.unwrap().starts_with(b"PK"));
    tokio::time::sleep(std::time::Duration::from_millis(2500)).await;
    assert!(matches!(api.open_share(&folder, true, Method::GET, None).await, Err(ConnectorError::NotFound(_))));

    api.unshare(user, &share).await.unwrap();
    api.unshare(user, &share).await.unwrap();
    assert!(matches!(api.open_share(&share, false, Method::GET, None).await, Err(ConnectorError::NotFound(_))));

    // From one server into the storage, without a stop here.
    let from = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", from.local_addr().unwrap());
    let big = axum::Router::new().route("/b", axum::routing::get(|| async { vec![7u8; 5_000_000] }));
    tokio::spawn(async move { axum::serve(from, big).await.unwrap() });
    api.fetch_into(user, "/backups/notes ä/1.tar.gz", &format!("{address}/b")).await.unwrap();
    assert_eq!(api.list(user, "/backups/notes ä").await.unwrap()[0].size, 5_000_000);
    assert!(api.fetch_into(user, "/backups/2.tar.gz", &format!("{address}/none")).await.is_err());
    assert_eq!(api.storage(user).await.unwrap().used_bytes, 5_000_010);
    api.remove_file(user, "/backups/notes ä/1.tar.gz").await.unwrap();
    api.remove_file(user, "/backups/notes ä/1.tar.gz").await.unwrap();
    assert!(api.list(user, "/backups/notes ä").await.unwrap().is_empty());

    // Stopped: nobody gets at the files, and the settings of the user are kept.
    api.delete(user).await.unwrap();
}
