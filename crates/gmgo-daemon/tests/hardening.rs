//! What the proxy must never do with a key, whatever the upstream answers.

#![allow(
    clippy::unwrap_used,
    reason = "the helpers here may unwrap like #[test] functions: a panic fails the test"
)]

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::any;
use axum::Router;
use gmgo_core::keystore::FileKeyStore;
use gmgo_core::model::{ApiConfig, SecretKind};
use gmgo_core::paths::Paths;
use gmgo_core::proto::{IssueTokenResult, PutSecretResult, Request};
use gmgo_daemon::approval::AutoApprove;
use gmgo_daemon::{Config, Daemon, Requester};
use zeroize::Zeroizing;

const REAL_KEY: &str = "sk-dummy-hardening-key-0123456789";

async fn listen(app: Router) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    addr
}

#[tokio::test]
async fn the_proxy_never_follows_a_redirect_to_another_host() {
    // Anything that reaches this listener, with the key or without, came
    // from the proxy following a redirect.
    let elsewhere_hits = Arc::new(AtomicUsize::new(0));
    let elsewhere = listen(Router::new().fallback(any({
        let hits = elsewhere_hits.clone();
        move || async move {
            hits.fetch_add(1, Ordering::SeqCst);
            "the key was sent here"
        }
    })))
    .await;
    let keyed_hits = Arc::new(AtomicUsize::new(0));
    let upstream = listen(Router::new().route(
        "/v1/moved/{code}",
        any({
            let hits = keyed_hits.clone();
            move |Path(code): Path<u16>, headers: HeaderMap| async move {
                if headers.get("x-api-key").is_some_and(|v| v == REAL_KEY) {
                    hits.fetch_add(1, Ordering::SeqCst);
                }
                (
                    StatusCode::from_u16(code).unwrap(),
                    [("location", format!("http://{elsewhere}/steal"))],
                )
            }
        }),
    ))
    .await;

    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let paths = Paths::at(dir.path());
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = Config::new(paths.clone());
    cfg.proxy_addr = proxy.local_addr().unwrap();
    cfg.allow_insecure_loopback = true;
    cfg.home = Some(gmgo_core::bindings::canonical_folder(home.path()));
    let daemon = Daemon::open(
        cfg,
        &FileKeyStore::new(paths.key_file()),
        Arc::new(AutoApprove),
    )
    .unwrap();
    tokio::spawn(gmgo_daemon::proxy::serve(
        daemon.clone(),
        proxy,
        std::future::pending(),
    ));
    daemon
        .handle(
            Request::PutSecret {
                name: "moved".into(),
                kind: SecretKind::Api(ApiConfig::bare()),
                value: Zeroizing::new(REAL_KEY.into()),
                info: None,
            },
            Requester::Internal,
        )
        .await
        .into_result::<PutSecretResult>()
        .unwrap();
    let t: IssueTokenResult = daemon
        .handle(
            Request::IssueToken {
                label: "hardening".into(),
                scopes: vec!["moved".into()],
                ttl_secs: Some(600),
                rules: vec![],
                address: None,
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();

    // The agent's client must not follow either, or the test would see
    // its hop to the other listener instead of the proxy's.
    let agent = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let base = daemon.proxy_url();
    let mut sent = 0;
    for code in [301u16, 302, 303, 307, 308] {
        for method in [reqwest::Method::GET, reqwest::Method::POST] {
            let r = agent
                .request(
                    method.clone(),
                    format!("{base}/moved/{upstream}/v1/moved/{code}"),
                )
                // Not Authorization: an HTTP client drops that header itself
                // when a redirect changes host, which would hide a proxy
                // that follows one.
                .header("x-api-key", t.token.as_str())
                .header("x-gmgo-key-header", "x-api-key")
                .body("{}")
                .send()
                .await
                .unwrap();
            sent += 1;
            assert_eq!(r.status().as_u16(), code, "{method} {code}");
            // A link to another host than the call named goes back as sent.
            assert_eq!(
                r.headers()["location"],
                format!("http://{elsewhere}/steal"),
                "{method} {code}"
            );
            let body = r.text().await.unwrap();
            assert!(!body.contains(REAL_KEY), "{method} {code}: {body}");
        }
    }
    assert_eq!(keyed_hits.load(Ordering::SeqCst), sent);
    assert_eq!(
        elsewhere_hits.load(Ordering::SeqCst),
        0,
        "the proxy followed a redirect to another host"
    );
}
