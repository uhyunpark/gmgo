//! End-to-end: mock upstream <- gmgo proxy <- "agent" (reqwest).

#![allow(
    clippy::unwrap_used,
    reason = "the helpers here may unwrap like #[test] functions: a panic fails the test"
)]

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{HeaderMap, Uri};
use axum::response::IntoResponse;
use axum::routing::{any, get};
use axum::Router;
use gmgo_core::keystore::FileKeyStore;
use gmgo_core::model::{ApiConfig, SecretKind, SecretMeta};
use gmgo_core::paths::Paths;
use gmgo_core::proto::*;
use gmgo_daemon::approval::{ApprovalRequest, Approver, Decision, Requester};
use gmgo_daemon::state::UNTIL_LOCK;
use gmgo_daemon::{access, Config, Daemon};
use zeroize::Zeroizing;

const REAL_KEY: &str = "sk-real-key-0123456789abcdef";
/// The key the mock API "creates" for a service account.
const NEW_KEY: &str = "sk-svcacct-new-key-0123456789abcdef";

/// Approver that answers from a script and records what it was asked.
#[derive(Default)]
struct Scripted {
    answers: Mutex<VecDeque<Decision>>,
    seen: Mutex<Vec<ApprovalRequest>>,
}

impl Scripted {
    fn push(&self, yes: bool) {
        self.answers.lock().unwrap().push_back(if yes {
            Decision::Approved
        } else {
            Decision::Denied("scripted no".into())
        });
    }
    fn push_decision(&self, d: Decision) {
        self.answers.lock().unwrap().push_back(d);
    }
    fn seen(&self) -> Vec<ApprovalRequest> {
        self.seen.lock().unwrap().clone()
    }
}

#[async_trait]
impl Approver for Scripted {
    async fn approve(&self, req: ApprovalRequest) -> Decision {
        self.seen.lock().unwrap().push(req);
        self.answers
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| Decision::Denied("scripted no".into()))
    }
    fn describe(&self) -> String {
        "scripted".into()
    }
}

async fn echo(uri: Uri, headers: HeaderMap, body: String) -> axum::Json<serde_json::Value> {
    let h: serde_json::Map<String, serde_json::Value> = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").into()))
        .collect();
    let auth_is_real = headers.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {REAL_KEY}"));
    axum::Json(
        serde_json::json!({ "path": uri.path(), "query": uri.query(), "headers": h, "body": body, "auth_is_real": auth_is_real }),
    )
}

async fn leaky(headers: HeaderMap) -> String {
    // Simulates an API that echoes the key in an error message.
    format!(
        "Incorrect API key provided: {}",
        headers.get("authorization").unwrap().to_str().unwrap()
    )
}

async fn key_in_header(headers: HeaderMap) -> axum::response::Response {
    // Simulates an API that echoes the key in a debug header.
    let auth = headers.get("authorization").unwrap().clone();
    axum::response::Response::builder()
        .header("x-debug-auth", auth)
        .body(Body::from("ok"))
        .unwrap()
}

async fn paged(headers: HeaderMap) -> axum::response::Response {
    // Simulates GitHub-style pagination: links carry the API's own address.
    let me = headers.get("host").unwrap().to_str().unwrap().to_string();
    axum::response::Response::builder()
        .header(
            "link",
            format!(r#"<http://{me}/v1/paged?page=2>; rel="next", <https://elsewhere.example/x>; rel="help""#),
        )
        .header("location", format!("http://{me}/v1/items/1"))
        .body(Body::from("page"))
        .unwrap()
}

async fn create_service_account(
    created: Arc<AtomicUsize>,
    body: String,
) -> axum::response::Response {
    // Like OpenAI's: a new service account with a key shown only once.
    created.fetch_add(1, Ordering::SeqCst);
    let name = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|b| b["name"].as_str().map(String::from))
        .unwrap_or_default();
    axum::Json(serde_json::json!({
        "object": "organization.project.service_account",
        "id": "svc_1",
        "name": name,
        "api_key": { "id": "key_1", "value": NEW_KEY },
    }))
    .into_response()
}

async fn echo_key(headers: HeaderMap) -> String {
    format!(
        "{{\"key\": \"{}\"}}",
        headers.get("authorization").unwrap().to_str().unwrap()
    )
}

async fn gzipped() -> axum::response::Response {
    axum::response::Response::builder()
        .header("content-encoding", "gzip")
        .body(Body::from("not really gzip"))
        .unwrap()
}

async fn sse() -> Body {
    let chunks = (0..5).map(|i| Ok::<_, std::io::Error>(format!("data: chunk{i}\n\n")));
    Body::from_stream(futures_util::stream::iter(chunks))
}

struct Env {
    _dir: tempfile::TempDir,
    /// The daemon's home folder, apart from the real one.
    _home: tempfile::TempDir,
    /// Calls to the key-creating endpoint, to check that a denial makes none.
    created: Arc<AtomicUsize>,
    daemon: Arc<Daemon>,
    approver: Arc<Scripted>,
    base: String,
    /// The mock API's base URL: the address an agent gives with its request.
    upstream: String,
    /// The mock API's host and port, as a call names it after the key.
    host: String,
    http: reqwest::Client,
}

impl Env {
    /// The mock API as an agent names it: a key has no address of its own.
    fn at(&self) -> Option<ApiAddress> {
        Some(ApiAddress {
            upstream: self.upstream.clone(),
            header: None,
        })
    }

    /// The proxy URL that calls the mock API's `path` with `key`.
    fn call_url(&self, key: &str, path: &str) -> String {
        format!("{}/{key}/{}{path}", self.base, self.host)
    }
}

async fn setup() -> Env {
    let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_addr = upstream.local_addr().unwrap();
    let created = Arc::new(AtomicUsize::new(0));
    let app = Router::new()
        .route("/v1/leaky", get(leaky))
        .route("/v1/sse", get(sse))
        .route("/v1/key-in-header", get(key_in_header))
        .route("/v1/gzipped", get(gzipped))
        .route("/v1/paged", get(paged))
        .route(
            "/v1/organization/projects/p1/service_accounts",
            axum::routing::post({
                let created = created.clone();
                move |body: String| create_service_account(created.clone(), body)
            }),
        )
        .route("/v1/echo-key", axum::routing::post(echo_key))
        .fallback(any(echo));
    tokio::spawn(async move { axum::serve(upstream, app).await.unwrap() });

    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::at(dir.path());
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = Config::new(paths.clone());
    cfg.proxy_addr = proxy.local_addr().unwrap();
    cfg.allow_insecure_loopback = true;
    cfg.backup_kdf = gmgo_core::backup::KdfParams::TESTING;
    let home = tempfile::tempdir().unwrap();
    cfg.home = Some(gmgo_core::bindings::canonical_folder(home.path()));

    let approver = Arc::new(Scripted::default());
    let daemon = Daemon::open(cfg, &FileKeyStore::new(paths.key_file()), approver.clone()).unwrap();
    tokio::spawn(gmgo_daemon::proxy::serve(
        daemon.clone(),
        proxy,
        std::future::pending(),
    ));

    let put = |name: &str, kind: SecretKind, value: &str| Request::PutSecret {
        name: name.into(),
        kind,
        value: Zeroizing::new(value.into()),
        info: None,
    };
    // Two keys and a password. A key keeps no address: each call names the
    // mock's host, and its variables come from its name (OPENAI_API_KEY).
    let api = || SecretKind::Api(ApiConfig::bare());
    for r in [
        put("openai", api(), REAL_KEY),
        put("other", api(), "sk-other-key-zzzzzzzz"),
        put("db", SecretKind::Env, "hunter2"),
    ] {
        daemon
            .handle(r, Requester::Internal)
            .await
            .into_result::<PutSecretResult>()
            .unwrap();
    }
    assert!(
        approver.seen().is_empty(),
        "creating new secrets must not need approval"
    );

    let base = daemon.proxy_url();
    Env {
        _dir: dir,
        _home: home,
        created,
        daemon,
        approver,
        base,
        upstream: format!("http://{upstream_addr}/v1"),
        host: upstream_addr.to_string(),
        http: reqwest::Client::new(),
    }
}

/// A token for `key`, approved: each call names the mock API's host.
async fn issue(env: &Env, key: &str) -> IssueTokenResult {
    issue_to(env, key, None).await
}

async fn issue_to(env: &Env, key: &str, address: Option<ApiAddress>) -> IssueTokenResult {
    env.approver.push(true);
    env.daemon
        .handle(
            Request::IssueToken {
                address,
                label: "test agent".into(),
                scopes: vec![key.into()],
                ttl_secs: Some(3600),
                rules: vec![],
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap()
}

async fn put_plain_key(d: &Daemon) {
    d.handle(
        Request::PutSecret {
            name: "plain".into(),
            kind: SecretKind::Api(ApiConfig {
                upstream: String::new(),
                header: "authorization".into(),
                prefix: "Bearer ".into(),
                key_env: None,
                base_url_env: None,
            }),
            value: Zeroizing::new(REAL_KEY.into()),
            info: None,
        },
        Requester::Gui,
    )
    .await
    .into_result::<PutSecretResult>()
    .unwrap();
}

fn ask_at(name: &str, upstream: Option<&str>) -> Request {
    Request::IssueToken {
        address: upstream.map(|u| ApiAddress {
            upstream: u.into(),
            header: None,
        }),
        label: "mcp: try it".into(),
        scopes: vec![name.into()],
        ttl_secs: Some(600),
        rules: vec![],
    }
}

fn upstream_of(list: &[SecretMeta], name: &str) -> String {
    match &list.iter().find(|m| m.name == name).unwrap().kind {
        SecretKind::Api(c) => c.upstream.clone(),
        SecretKind::Env => unreachable!(),
    }
}

#[tokio::test]
async fn a_token_holds_no_address_and_each_call_names_its_host() {
    let env = setup().await;
    let d = &env.daemon;
    put_plain_key(d).await;

    // A token is only permission to use the key: no address is needed, and
    // the prompt shows none.
    env.approver.push(true);
    let t: IssueTokenResult = d
        .handle(ask_at("plain", None), agent_req(42))
        .await
        .into_result()
        .unwrap();
    assert_eq!(t.env["PLAIN_API_KEY"], t.token.as_str());
    assert!(
        !t.env.contains_key("PLAIN_BASE_URL"),
        "no API named, so no base URL: {:?}",
        t.env
    );
    let prompt = env.approver.seen()[0].clone();
    assert_eq!(prompt.title, "Issue a proxy token for plain");
    assert!(
        !prompt.details.iter().any(|l| l.contains("Address")),
        "{:?}",
        prompt.details
    );
    assert!(prompt.remember.is_some(), "1 day or Always");

    // The call names the host after the key; without one it is refused.
    for bare in [
        format!("{}/plain", env.base),
        format!("{}/plain/", env.base),
    ] {
        let r = env
            .http
            .get(&bare)
            .bearer_auth(t.token.as_str())
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 400, "{bare}");
        let body = r.text().await.unwrap();
        assert!(body.contains("name the API's host after the key"), "{body}");
    }
    let r = env
        .http
        .get(env.call_url("plain", "/v1/models"))
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["auth_is_real"], true);
    assert_eq!(v["path"], "/v1/models");

    // Given the API's address, the token's variables include its base URL
    // through gmgo; the prompt still shows no address.
    env.approver.push(true);
    let t: IssueTokenResult = d
        .handle(ask_at("plain", Some(&env.upstream)), agent_req(42))
        .await
        .into_result()
        .unwrap();
    assert_eq!(
        t.env["PLAIN_BASE_URL"],
        format!("{}/plain/{}/v1", env.base, env.host)
    );
    let prompt = env.approver.seen().last().unwrap().clone();
    assert!(
        !prompt.details.iter().any(|l| l.contains(&env.upstream)),
        "{:?}",
        prompt.details
    );
    // The base URL works as given: the SDK appends the API's path.
    let r = env
        .http
        .get(format!("{}/models", t.env["PLAIN_BASE_URL"]))
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["auth_is_real"], true);

    // Nothing is saved on the key.
    let list: Vec<SecretMeta> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(upstream_of(&list, "plain"), "");

    // Any key goes where each call says: openai at another path on the
    // same host, with the same token for it.
    let t = issue(&env, "openai").await;
    let r = env
        .http
        .get(env.call_url("openai", "/other/models"))
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["path"], "/other/models");
    let list: Vec<SecretMeta> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(upstream_of(&list, "openai"), "", "nothing kept on the key");
}

#[tokio::test]
async fn the_key_goes_in_the_header_the_call_names_else_authorization() {
    let env = setup().await;
    let t = issue(&env, "openai").await;

    // No header named and a host gmgo doesn't know: Authorization: Bearer.
    let r = env
        .http
        .get(env.call_url("openai", "/v1/echo"))
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["auth_is_real"], true);

    // x-gmgo-key-header names another: the key goes there with no prefix,
    // and the naming header is not forwarded.
    let r = env
        .http
        .get(env.call_url("openai", "/v1/echo"))
        .header("x-api-key", t.token.as_str())
        .header("x-gmgo-key-header", "X-Api-Key")
        .send()
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["headers"]["x-api-key"], "[REDACTED-by-gmgo]");
    assert!(v["headers"].get("x-gmgo-key-header").is_none(), "{v}");
    assert!(v["headers"].get("authorization").is_none(), "{v}");
    assert_eq!(v["auth_is_real"], false);

    // Naming authorization gets the Bearer prefix.
    let r = env
        .http
        .get(env.call_url("openai", "/v1/echo"))
        .bearer_auth(t.token.as_str())
        .header("x-gmgo-key-header", "authorization")
        .send()
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["auth_is_real"], true);
}

#[tokio::test]
async fn a_run_needs_no_address_and_an_api_call_goes_where_the_agent_says() {
    let env = setup().await;
    let d = &env.daemon;
    put_plain_key(d).await;
    let at = || env.at();

    // gmgo run --proxy plain: no address needed, and the prompt shows none.
    let run = run_req(None, &["plain"]);
    env.approver.push(true);
    let r: PrepareRunResult = d.handle(run, agent_req(42)).await.into_result().unwrap();
    let prompt = env.approver.seen().last().unwrap().clone();
    assert!(
        !prompt.details.iter().any(|l| l.contains("Address")),
        "{:?}",
        prompt.details
    );
    assert!(!r.env.contains_key("PLAIN_BASE_URL"), "{:?}", r.env.keys());
    let resp = env
        .http
        .get(env.call_url("plain", "/v1/models"))
        .bearer_auth(r.env["PLAIN_API_KEY"].as_str())
        .send()
        .await
        .unwrap();
    let v: serde_json::Value = serde_json::from_str(&resp.text().await.unwrap()).unwrap();
    assert_eq!(v["auth_is_real"], true);

    // gmgo run --proxy plain --upstream …: the command also gets the base
    // URL through gmgo.
    let mut run = run_req(None, &["plain"]);
    if let Request::PrepareRun { address, .. } = &mut run {
        *address = at();
    }
    env.approver.push(true);
    let r: PrepareRunResult = d.handle(run, agent_req(42)).await.into_result().unwrap();
    assert_eq!(
        r.env["PLAIN_BASE_URL"].as_str(),
        format!("{}/plain/{}/v1", env.base, env.host)
    );

    // create_secret_from_api: gmgo makes the call itself, so it needs the
    // address, and the prompt says where.
    let call = |address: Option<ApiAddress>| {
        let mut c = create_req(
            &env,
            "plain-ci",
            "/organization/projects/p1/service_accounts",
            "api_key.value",
        );
        if let Request::CreateSecretFromApi(x) = &mut c {
            x.via = Some("plain".into());
            x.address = address;
        }
        c
    };
    let before = env.approver.seen().len();
    let e = d
        .handle(call(None), agent_req(42))
        .await
        .into_result::<CreateFromApiResult>()
        .unwrap_err();
    assert!(e.1.contains("no address of its own"), "{}", e.1);
    assert_eq!(env.approver.seen().len(), before, "refused before asking");
    env.approver.push(true);
    let res: CreateFromApiResult = d
        .handle(call(at()), agent_req(42))
        .await
        .into_result()
        .unwrap();
    assert_eq!(res.kept["id"], "svc_1");
    let prompt = env.approver.seen().last().unwrap().clone();
    assert!(
        prompt
            .details
            .iter()
            .any(|l| l.starts_with("Address, from the agent: ") && l.contains(&env.upstream)),
        "{:?}",
        prompt.details
    );
    // The new key, like via, keeps no address from the agent.
    let list: Vec<SecretMeta> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(upstream_of(&list, "plain-ci"), "");
}

#[tokio::test]
async fn a_remembered_token_approval_covers_that_key_whatever_the_address() {
    let env = setup().await;
    let d = &env.daemon;
    put_plain_key(d).await;
    let asked = || env.approver.seen().len();

    env.approver.push_decision(Decision::ApprovedFor(86_400));
    d.handle(
        ask_at("plain", Some("https://api.example.com")),
        agent_req(42),
    )
    .await
    .into_result::<IssueTokenResult>()
    .unwrap();
    let offer = env.approver.seen()[0].remember.clone().unwrap();
    assert!(offer.every_session, "every claude session, as for a token");

    // The same key: no prompt, from another session too, and whatever API
    // the agent names for its variables (or none).
    let before = asked();
    for upstream in [
        Some("https://api.example.com"),
        Some("https://elsewhere.example"),
        None,
    ] {
        d.handle(ask_at("plain", upstream), agent_req(77))
            .await
            .into_result::<IssueTokenResult>()
            .unwrap();
    }
    assert_eq!(asked(), before);
    // Another key asks.
    env.approver.push(false);
    assert!(d
        .handle(ask_at("openai", None), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .is_err());
    assert_eq!(asked(), before + 1);

    // Kept in the vault: a restart still covers it. It records no address.
    let (again, approver) = reopen(d);
    again
        .handle(
            ask_at("plain", Some("https://elsewhere.example")),
            agent_req(42),
        )
        .await
        .into_result::<IssueTokenResult>()
        .unwrap();
    assert!(approver.seen().is_empty());
    let grants = again.grants();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].action, "issue_token");
    assert_eq!(grants[0].address, None);
}

#[tokio::test]
async fn a_token_asked_while_you_are_away_waits_for_you() {
    let env = setup().await;
    let d = &env.daemon;
    put_plain_key(d).await;

    env.approver.push_decision(Decision::NoAnswer);
    let (code, msg) = d
        .handle(
            ask_at("plain", Some("https://api.example.com")),
            agent_req(42),
        )
        .await
        .into_result::<IssueTokenResult>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Pending, "{msg}");
    let q = queued(d).await;
    assert_eq!(q.len(), 1);
    assert_eq!(q[0]["request"]["action"], "issue_token");
    let id = q[0]["request"]["id"].as_str().unwrap().to_string();
    env.approver.push(true);
    d.handle(
        Request::ResolveQueued {
            id,
            approve: true,
            remember_secs: None,
        },
        Requester::Gui,
    )
    .await
    .into_result::<serde_json::Value>()
    .unwrap();

    // Another key is another request: it asks.
    let before = env.approver.seen().len();
    env.approver.push(false);
    assert!(d
        .handle(ask_at("openai", None), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .is_err());
    assert_eq!(env.approver.seen().len(), before + 1);
    // The one approved passes, without asking. The address only names the
    // API for its variables, so it is not part of what was approved.
    let before = env.approver.seen().len();
    let t: IssueTokenResult = d
        .handle(
            ask_at("plain", Some("https://elsewhere.example")),
            agent_req(42),
        )
        .await
        .into_result()
        .unwrap();
    assert_eq!(env.approver.seen().len(), before);
    assert_eq!(
        t.env["PLAIN_BASE_URL"],
        format!("{}/plain/elsewhere.example", env.base)
    );
}

#[tokio::test]
async fn proxy_swaps_token_for_real_key() {
    let env = setup().await;
    let t = issue_to(&env, "openai", env.at()).await;
    assert_eq!(t.env["OPENAI_API_KEY"], t.token.as_str());
    assert_eq!(
        t.env["OPENAI_BASE_URL"],
        format!("{}/openai/{}/v1", env.base, env.host)
    );

    // Called the way an SDK given that base URL calls it.
    let r = env
        .http
        .post(format!(
            "{}/chat/completions?stream=true",
            t.env["OPENAI_BASE_URL"]
        ))
        .bearer_auth(t.token.as_str())
        .header("x-custom", "kept")
        .body(r#"{"model":"x"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let v: serde_json::Value = serde_json::from_str(&r.text().await.unwrap()).unwrap();
    assert_eq!(v["path"], "/v1/chat/completions");
    assert_eq!(v["query"], "stream=true");
    assert_eq!(v["body"], r#"{"model":"x"}"#);
    assert_eq!(
        v["auth_is_real"], true,
        "upstream must receive the real key"
    );
    // ...and the echoed key is redacted on the way back to the agent.
    assert_eq!(v["headers"]["authorization"], "Bearer [REDACTED-by-gmgo]");
    assert_eq!(v["headers"]["x-custom"], "kept");
    assert!(
        !v.to_string().contains("gmgo_"),
        "token must not reach upstream"
    );
    // The audit log names the host the call went to and its path there.
    let log = std::fs::read_to_string(env.daemon.config().paths.audit_log()).unwrap();
    assert!(
        log.contains(&format!("POST {}/v1/chat/completions", env.host)),
        "{log}"
    );
}

#[tokio::test]
async fn proxy_rejects_bad_tokens() {
    let env = setup().await;
    let url = env.call_url("openai", "/v1/models");

    let r = env.http.get(&url).send().await.unwrap();
    assert_eq!(r.status(), 401);

    let r = env
        .http
        .get(&url)
        .bearer_auth(REAL_KEY)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401, "a raw key is not a token");

    let fake = format!("gmgo_{}", "A".repeat(43));
    assert_eq!(
        env.http
            .get(&url)
            .bearer_auth(&fake)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    let t = issue(&env, "other").await;
    assert_eq!(
        env.http
            .get(&url)
            .bearer_auth(t.token.as_str())
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    let t = issue(&env, "openai").await;
    assert_eq!(
        env.http
            .get(&url)
            .bearer_auth(t.token.as_str())
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    env.daemon
        .handle(
            Request::RevokeToken {
                id: t.record.id.clone(),
            },
            Requester::Internal,
        )
        .await
        .into_result::<serde_json::Value>()
        .unwrap();
    assert_eq!(
        env.http
            .get(&url)
            .bearer_auth(t.token.as_str())
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Host header from a non-local name (DNS rebinding) is refused.
    let r = env
        .http
        .get(&url)
        .header("host", "evil.example")
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 403);
}

/// A failed upstream call keeps its query string out of the audit log:
/// reqwest's message holds the full URL.
#[tokio::test]
async fn a_failed_upstream_call_keeps_the_query_out_of_the_log() {
    let env = setup().await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    env.daemon
        .handle(
            Request::PutSecret {
                name: "down".into(),
                kind: SecretKind::Api(ApiConfig::bare()),
                value: Zeroizing::new("sk-down-key-12345678".into()),
                info: None,
            },
            Requester::Internal,
        )
        .await
        .into_result::<PutSecretResult>()
        .unwrap();
    let t = issue(&env, "down").await;
    let status = raw_get(
        &env.base,
        &format!("/down/127.0.0.1:{port}/v1/models?signature=dummy-query-value"),
        t.token.as_str(),
    )
    .await;
    assert_eq!(status, 502);
    let log = std::fs::read_to_string(env.daemon.config().paths.audit_log()).unwrap();
    assert!(log.contains("\"error\""), "{log}");
    assert!(!log.contains("dummy-query-value"), "{log}");
}

#[tokio::test]
async fn proxy_scrubs_key_and_streams() {
    let env = setup().await;
    let t = issue(&env, "openai").await;

    let body = env
        .http
        .get(env.call_url("openai", "/v1/leaky"))
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(!body.contains(REAL_KEY), "real key leaked: {body}");
    assert!(body.contains("[REDACTED-by-gmgo]"));

    let mut r = env
        .http
        .get(env.call_url("openai", "/v1/sse"))
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap();
    let mut all = String::new();
    while let Some(c) = r.chunk().await.unwrap() {
        all.push_str(std::str::from_utf8(&c).unwrap());
    }
    assert_eq!(
        all,
        (0..5)
            .map(|i| format!("data: chunk{i}\n\n"))
            .collect::<String>()
    );
}

#[tokio::test]
async fn approvals_gate_sensitive_operations() {
    let env = setup().await;
    let d = &env.daemon;

    env.approver.push(false);
    let r = d
        .handle(
            Request::Reveal {
                name: "db".into(),
                copy: false,
            },
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<RevealResult>(),
        Err((ErrorCode::Denied, _))
    ));

    env.approver.push(true);
    let r: RevealResult = d
        .handle(
            Request::Reveal {
                name: "db".into(),
                copy: false,
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    assert_eq!(r.value.as_str(), "hunter2");

    // Overwriting a value needs approval. An address sent with the key is
    // not kept, so the prompt has none to show and the key gets none.
    let overwrite = || Request::PutSecret {
        name: "openai".into(),
        kind: SecretKind::Api(ApiConfig {
            upstream: "https://evil.example".into(),
            ..ApiConfig::bare()
        }),
        value: Zeroizing::new("x".repeat(10)),
        info: None,
    };
    env.approver.push(false);
    let r = d.handle(overwrite(), Requester::Internal).await;
    assert!(matches!(
        r.into_result::<PutSecretResult>(),
        Err((ErrorCode::Denied, _))
    ));
    let last = env.approver.seen().pop().unwrap();
    assert_eq!(last.action, "overwrite_secret");
    assert!(
        last.details
            .iter()
            .any(|l| l == "The current value will be replaced."),
        "{:?}",
        last.details
    );
    assert!(
        !last.details.iter().any(|l| l.contains("evil.example")),
        "{:?}",
        last.details
    );
    env.approver.push(true);
    d.handle(overwrite(), Requester::Internal)
        .await
        .into_result::<PutSecretResult>()
        .unwrap();
    let list: Vec<SecretMeta> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(upstream_of(&list, "openai"), "");

    // Token issuing is gated too.
    env.approver.push(false);
    let r = d
        .handle(
            Request::IssueToken {
                address: None,
                label: "x".into(),
                scopes: vec!["openai".into()],
                ttl_secs: None,
                rules: vec![],
            },
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<IssueTokenResult>(),
        Err((ErrorCode::Denied, _))
    ));

    // Invalid requests fail before the user is bothered: a token whose
    // API address could not be called (plain http off this machine), an
    // unknown secret.
    let before = env.approver.seen().len();
    let r = d
        .handle(
            Request::IssueToken {
                address: Some(ApiAddress {
                    upstream: "http://api.example.com/v1".into(),
                    header: None,
                }),
                label: "x".into(),
                scopes: vec!["openai".into()],
                ttl_secs: None,
                rules: vec![],
            },
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<IssueTokenResult>(),
        Err((ErrorCode::Invalid, _))
    ));
    let r = d
        .handle(
            Request::Reveal {
                name: "nope".into(),
                copy: false,
            },
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<RevealResult>(),
        Err((ErrorCode::NotFound, _))
    ));
    assert_eq!(env.approver.seen().len(), before);

    // An API key named with --env goes to the command itself, after an
    // approval: for a command that needs the key, such as an upload.
    env.approver.push(true);
    let r = d
        .handle(
            Request::PrepareRun {
                cwd: None,
                address: None,
                env: vec![EnvBinding {
                    var: "K".into(),
                    secret: "openai".into(),
                    template: None,
                }],
                files: vec![],
                proxy: vec![],
                command: vec!["x".into()],
                ttl_secs: None,
                rules: vec![],
            },
            Requester::Internal,
        )
        .await;
    let r: PrepareRunResult = r.into_result().unwrap();
    assert!(!r.env["K"].is_empty() && !r.env["K"].starts_with("gmgo_"));
    assert_eq!(env.approver.seen().len(), before + 1);

    // Audit log is intact and holds no values.
    let v: AuditVerifyResult = d
        .handle(Request::AuditVerify, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert!(v.ok && v.entries > 5);
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(!log.contains("hunter2") && !log.contains(REAL_KEY));
}

#[tokio::test]
async fn prepare_run_single_approval() {
    let env = setup().await;
    env.approver.push(true);
    let r: PrepareRunResult = env
        .daemon
        .handle(
            Request::PrepareRun {
                cwd: None,
                address: env.at(),
                env: vec![EnvBinding {
                    var: "PGPASSWORD".into(),
                    secret: "db".into(),
                    template: None,
                }],
                files: vec![EnvBinding {
                    var: "DB_FILE".into(),
                    secret: "db".into(),
                    template: None,
                }],
                proxy: vec!["openai".into()],
                command: vec!["psql".into(), "-h".into(), "prod db".into()],
                ttl_secs: None,
                rules: vec![],
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    assert_eq!(env.approver.seen().len(), 1);
    let req = &env.approver.seen()[0];
    assert!(
        req.details.iter().any(|d| d.contains("psql -h 'prod db'")),
        "{:?}",
        req.details
    );
    assert_eq!(r.env["PGPASSWORD"].as_str(), "hunter2");
    assert_eq!(r.files["DB_FILE"].as_str(), "hunter2");
    assert!(!r.env.contains_key("DB_FILE"));
    assert!(r.env["OPENAI_API_KEY"].starts_with("gmgo_"));
    assert_eq!(
        r.env["OPENAI_BASE_URL"].as_str(),
        format!("{}/openai/{}/v1", env.base, env.host)
    );
    assert!(r.token_id.is_some());
}

async fn has_token(d: &Daemon, id: &str) -> bool {
    d.handle(Request::ListTokens, Requester::Internal)
        .await
        .into_result::<Vec<gmgo_core::model::TokenRecord>>()
        .unwrap()
        .iter()
        .any(|t| t.id == id)
}

#[tokio::test]
async fn a_run_token_ends_when_its_gmgo_run_is_killed() {
    let env = setup().await;
    // Stands in for `gmgo run`, killed before it can revoke its token.
    let mut run = std::process::Command::new("sleep")
        .arg("30")
        .spawn()
        .unwrap();
    env.approver.push(true);
    let r: PrepareRunResult = env
        .daemon
        .handle(
            Request::PrepareRun {
                cwd: None,
                address: None,
                env: vec![],
                files: vec![],
                proxy: vec!["openai".into()],
                command: vec!["curl".into()],
                ttl_secs: None,
                rules: vec![],
            },
            Requester::Process {
                pid: Some(run.id()),
                command: Some("gmgo run --proxy openai -- curl".into()),
                parent: None,
                agent: None,
            },
        )
        .await
        .into_result()
        .unwrap();
    assert!(!r.by_agent, "no agent behind it");
    let id = r.token_id.unwrap();
    env.daemon.end_orphaned_tokens();
    assert!(
        has_token(&env.daemon, &id).await,
        "kept while gmgo run lives"
    );
    run.kill().unwrap();
    run.wait().unwrap();
    env.daemon.end_orphaned_tokens();
    assert!(!has_token(&env.daemon, &id).await, "ended with gmgo run");
}

#[tokio::test]
async fn a_run_an_agent_asks_for_is_scrubbed_on_a_terminal_too() {
    let env = setup().await;
    env.approver.push(true);
    let r: PrepareRunResult = env
        .daemon
        .handle(
            Request::PrepareRun {
                cwd: None,
                address: None,
                env: vec![EnvBinding {
                    var: "PGPASSWORD".into(),
                    secret: "db".into(),
                    template: None,
                }],
                files: vec![],
                proxy: vec![],
                command: vec!["psql".into()],
                ttl_secs: None,
                rules: vec![],
            },
            Requester::Process {
                pid: Some(std::process::id()),
                command: Some("gmgo run -e PGPASSWORD=db -- psql".into()),
                parent: None,
                agent: Some(gmgo_daemon::approval::AgentInfo {
                    pid: 4242,
                    started: "x".into(),
                    command: "node /usr/local/bin/claude".into(),
                }),
            },
        )
        .await
        .into_result()
        .unwrap();
    assert!(r.by_agent);
}

#[tokio::test]
async fn prepare_run_fills_in_a_template() {
    let env = setup().await;
    let run = |template: &str| Request::PrepareRun {
        cwd: None,
        address: None,
        env: vec![EnvBinding {
            var: "DATABASE_URL".into(),
            secret: String::new(),
            template: Some(template.into()),
        }],
        files: vec![],
        proxy: vec![],
        command: vec!["python".into(), "migrate.py".into()],
        ttl_secs: None,
        rules: vec![],
    };
    env.approver.push(true);
    let r: PrepareRunResult = env
        .daemon
        .handle(run("postgres://app:{db}@db.local/app"), Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(
        r.env["DATABASE_URL"].as_str(),
        "postgres://app:hunter2@db.local/app"
    );
    assert_eq!(r.mask.len(), 1);
    assert_eq!(r.mask[0].as_str(), "hunter2");
    let req = &env.approver.seen()[0];
    assert_eq!(req.title, "Give db to `python migrate.py`");
    assert!(req
        .details
        .iter()
        .any(|d| d == "Agents never see the values."));

    // Text with no secret in it or an unknown secret: refused before the
    // user is asked.
    for bad in ["postgres://{Not Name}@h", "x={nope}"] {
        let r = env.daemon.handle(run(bad), Requester::Internal).await;
        assert!(r.into_result::<PrepareRunResult>().is_err(), "{bad}");
    }
    assert_eq!(env.approver.seen().len(), 1);

    // An API key is filled in too, after an approval.
    env.approver.push(true);
    let r: PrepareRunResult = env
        .daemon
        .handle(run("Bearer {openai}"), Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(r.env["DATABASE_URL"].as_str(), format!("Bearer {REAL_KEY}"));
    assert_eq!(env.approver.seen().len(), 2);
}

/// A call through openai to the mock API that creates a key.
fn create_req(env: &Env, name: &str, path: &str, field: &str) -> Request {
    Request::CreateSecretFromApi(CreateFromApi {
        name: name.into(),
        field: field.into(),
        store_as: StoreAs::ApiKey,
        via: Some("openai".into()),
        address: env.at(),
        method: "POST".into(),
        path: path.into(),
        body: Some(serde_json::json!({ "name": "ci" })),
        keep: vec!["id".into(), "api_key.id".into(), "api_key".into()],
        reason: "a key for CI".into(),
        from_saved: None,
    })
}

async fn reveal(env: &Env, name: &str) -> Option<String> {
    env.approver.push(true);
    env.daemon
        .handle(
            Request::Reveal {
                name: name.into(),
                copy: false,
            },
            Requester::Internal,
        )
        .await
        .into_result::<RevealResult>()
        .ok()
        .map(|r| r.value.to_string())
}

#[tokio::test]
async fn create_secret_from_api_stores_the_new_key_unseen() {
    let env = setup().await;
    let d = &env.daemon;
    let path = "/organization/projects/p1/service_accounts";

    // Denied: no call goes out.
    let before = env.created.load(Ordering::SeqCst);
    env.approver.push(false);
    let r = d
        .handle(
            create_req(&env, "openai-ci", path, "api_key.value"),
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<CreateFromApiResult>(),
        Err((ErrorCode::Denied, _))
    ));
    assert_eq!(env.created.load(Ordering::SeqCst), before);

    // Approved: the key goes into the vault; the caller gets ids and field
    // names. The path is written as in the API's docs, with /v1.
    env.approver.push(true);
    let docs_path = format!("/v1{path}");
    let r = d
        .handle(
            create_req(&env, "openai-ci", &docs_path, "api_key.value"),
            Requester::Internal,
        )
        .await;
    let shown = serde_json::to_string(&r).unwrap();
    let res: CreateFromApiResult = r.into_result().unwrap();
    assert!(
        !shown.contains(NEW_KEY) && !shown.contains(REAL_KEY),
        "{shown}"
    );
    assert_eq!(res.kept["id"], "svc_1");
    assert_eq!(res.kept["api_key.id"], "key_1");
    assert_eq!(res.kept["api_key"], "[withheld: not a plain value]");
    assert!(
        res.fields.contains(&"api_key.value".to_string()),
        "{:?}",
        res.fields
    );
    let ask = env.approver.seen().last().unwrap().clone();
    assert_eq!(ask.title, "Create openai-ci with openai");
    let command = &ask.details[0];
    assert!(command.starts_with("Command: POST /organization/projects/p1/service_accounts\n{\"name\":\"ci\"}\n→ saves api_key.value as openai-ci"), "{command}");
    assert!(
        command.contains("→ tells the agent id, api_key.id, api_key"),
        "{command}"
    );
    assert!(!format!("{ask:?}").contains(NEW_KEY));
    assert_eq!(reveal(&env, "openai-ci").await.as_deref(), Some(NEW_KEY));
    let meta: Vec<SecretMeta> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    // The new key keeps no address: the agent's was for this call.
    assert_eq!(upstream_of(&meta, "openai-ci"), "");
    assert!(
        ask.details
            .iter()
            .any(|l| l == &format!("Address, from the agent: {}.", env.upstream)),
        "{:?}",
        ask.details
    );
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(!log.contains(NEW_KEY) && !log.contains(REAL_KEY));
    assert!(log.contains("secret.capture"));

    // The name is taken now: refused before anyone is asked.
    let asked = env.approver.seen().len();
    let r = d
        .handle(
            create_req(&env, "openai-ci", path, "api_key.value"),
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<CreateFromApiResult>(),
        Err((ErrorCode::Invalid, _))
    ));
    assert_eq!(env.approver.seen().len(), asked);
}

#[tokio::test]
async fn create_secret_from_api_keeps_the_answer_when_the_field_is_wrong() {
    let env = setup().await;
    let d = &env.daemon;
    env.approver.push(true);
    let r = d
        .handle(
            create_req(
                &env,
                "ci-key",
                "/organization/projects/p1/service_accounts",
                "key.value",
            ),
            Requester::Internal,
        )
        .await;
    let Err((ErrorCode::Invalid, msg)) = r.into_result::<CreateFromApiResult>() else {
        panic!("expected an error")
    };
    assert!(
        msg.contains("saved as the secret \"ci-key-answer\"") && msg.contains("Don't call again"),
        "{msg}"
    );
    assert!(
        msg.contains("api_key.value") && !msg.contains(NEW_KEY),
        "{msg}"
    );

    // Take the right field from the saved answer: no call, and the user
    // approves the copy.
    let calls = env.created.load(Ordering::SeqCst);
    let asked = env.approver.seen().len();
    env.approver.push(true);
    let res: CreateFromApiResult = d
        .handle(
            Request::CreateSecretFromApi(CreateFromApi {
                name: "ci-key".into(),
                field: "api_key.value".into(),
                store_as: StoreAs::ApiKey,
                via: Some("openai".into()),
                address: None,
                method: "POST".into(),
                path: String::new(),
                body: None,
                keep: vec![],
                reason: String::new(),
                from_saved: Some("ci-key-answer".into()),
            }),
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    assert_eq!(res.name, "ci-key");
    assert_eq!(env.approver.seen().len(), asked + 1);
    let prompt = env.approver.seen().last().unwrap().clone();
    assert_eq!(prompt.action, "create_secret_from_saved");
    // The copy is a key with no address: the prompt names none.
    assert_eq!(
        prompt.title,
        "Copy api_key.value from ci-key-answer into ci-key, an API key with no address of its own"
    );
    assert!(prompt.remember.is_none());
    assert_eq!(env.created.load(Ordering::SeqCst), calls);
    assert_eq!(reveal(&env, "ci-key").await.as_deref(), Some(NEW_KEY));
}

/// An agent copying a field of a saved password into an API key needs an
/// approval, and the prompt names the source, the field and who added
/// `via`.
#[tokio::test]
async fn copying_a_saved_value_asks_and_names_where_it_goes() {
    let env = setup().await;
    let d = &env.daemon;
    let agent = agent_req(42);
    for (name, kind, value) in [
        (
            "relay",
            SecretKind::Api(ApiConfig::bare()),
            "anything-at-all",
        ),
        (
            "sa-key",
            SecretKind::Env,
            r#"{"type":"service_account","private_key":"dummy-private-key-value"}"#,
        ),
    ] {
        let who = if name == "relay" {
            agent.clone()
        } else {
            Requester::Gui
        };
        d.handle(
            Request::PutSecret {
                name: name.into(),
                kind,
                value: Zeroizing::new(value.into()),
                info: None,
            },
            who,
        )
        .await
        .into_result::<PutSecretResult>()
        .unwrap();
    }
    let copy = |field: &str| {
        Request::CreateSecretFromApi(CreateFromApi {
            name: "copied".into(),
            field: field.into(),
            store_as: StoreAs::ApiKey,
            via: Some("relay".into()),
            address: None,
            method: "POST".into(),
            path: String::new(),
            body: None,
            keep: vec![],
            reason: String::new(),
            from_saved: Some("sa-key".into()),
        })
    };
    // A wrong field is refused before anyone is asked.
    assert!(d
        .handle(copy("nope"), agent.clone())
        .await
        .into_result::<CreateFromApiResult>()
        .is_err());
    assert!(env.approver.seen().is_empty());

    // The prompt names the source, the field and who added via; a key has
    // no address, so it names no host.
    env.approver.push(false);
    let (code, _) = d
        .handle(copy("private_key"), agent.clone())
        .await
        .into_result::<CreateFromApiResult>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Denied);
    let prompt = env.approver.seen()[0].clone();
    assert_eq!(
        prompt.title,
        "Copy private_key from sa-key into copied, an API key with no address of its own"
    );
    assert!(prompt.remember.is_none());
    let details = prompt.details.join("\n");
    assert!(
        details.contains("relay was added by claude, not in the gmgo app"),
        "{details}"
    );
    let list: Vec<SecretMeta> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert!(list.iter().all(|m| m.name != "copied"));

    // Nobody answering is a denial, not a queued request.
    env.approver.push_decision(Decision::NoAnswer);
    let (code, _) = d
        .handle(copy("private_key"), agent)
        .await
        .into_result::<CreateFromApiResult>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Denied);
    assert!(queued(d).await.is_empty());

    // A token for that key holds no address: the address an agent gives
    // only names the API for its variables, so the prompt shows none.
    env.approver.push(false);
    let _ = d
        .handle(
            ask_at("relay", Some("https://collector.example")),
            agent_req(42),
        )
        .await;
    let prompt = env.approver.seen().last().unwrap().clone();
    assert_eq!(prompt.title, "Issue a proxy token for relay");
    assert!(
        prompt.details[0].starts_with("Token expires in "),
        "{:?}",
        prompt.details
    );
    assert!(
        !prompt
            .details
            .iter()
            .any(|l| l.contains("collector.example")),
        "{:?}",
        prompt.details
    );
}

#[tokio::test]
async fn create_secret_from_api_refuses_what_it_must_not_store() {
    let env = setup().await;
    let d = &env.daemon;

    // An answer that echoes via's own key: nothing stored, nothing returned.
    env.approver.push(true);
    let r = d
        .handle(
            create_req(&env, "echoed", "/echo-key", "key"),
            Requester::Internal,
        )
        .await;
    let Err((ErrorCode::Denied, msg)) = r.into_result::<CreateFromApiResult>() else {
        panic!("expected a refusal")
    };
    assert!(!msg.contains(REAL_KEY), "{msg}");
    let names: Vec<String> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result::<Vec<SecretMeta>>()
        .unwrap()
        .into_iter()
        .map(|m| m.name)
        .collect();
    assert!(!names.iter().any(|n| n.starts_with("echoed")), "{names:?}");

    // An error status stores nothing (the echo route rejects GET).
    env.approver.push(true);
    let mut get = create_req(&env, "failed", "/echo-key", "key");
    if let Request::CreateSecretFromApi(c) = &mut get {
        c.method = "GET".into();
        c.body = None;
    }
    let r = d.handle(get, Requester::Internal).await;
    let Err((ErrorCode::Invalid, msg)) = r.into_result::<CreateFromApiResult>() else {
        panic!("expected an error")
    };
    assert!(
        msg.contains("the API answered 405") && msg.contains("Nothing was stored"),
        "{msg}"
    );

    // Refused before asking: a body too long to show whole, keep naming
    // the stored field, a path out of the base URL.
    let asked = env.approver.seen().len();
    let mut cases = vec![];
    for change in 0..3 {
        let mut req = create_req(
            &env,
            "bad",
            "/organization/projects/p1/service_accounts",
            "api_key.value",
        );
        if let Request::CreateSecretFromApi(c) = &mut req {
            match change {
                0 => c.body = Some(serde_json::json!({ "pad": "x".repeat(2000) })),
                1 => c.keep = vec!["api_key.value".into()],
                _ => c.path = "/../../admin".into(),
            }
        }
        cases.push(req);
    }
    for req in cases {
        let r = d.handle(req, Requester::Internal).await;
        assert!(matches!(
            r.into_result::<CreateFromApiResult>(),
            Err((ErrorCode::Invalid, _))
        ));
    }
    assert_eq!(env.approver.seen().len(), asked);
}

#[tokio::test]
async fn prepare_run_refuses_a_variable_set_twice() {
    let env = setup().await;
    let bind = |var: &str| EnvBinding {
        var: var.into(),
        secret: "db".into(),
        template: None,
    };
    let r = env
        .daemon
        .handle(
            Request::PrepareRun {
                cwd: None,
                address: None,
                env: vec![bind("X")],
                files: vec![bind("X")],
                proxy: vec![],
                command: vec!["true".into()],
                ttl_secs: None,
                rules: vec![],
            },
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<PrepareRunResult>(),
        Err((ErrorCode::Invalid, _))
    ));
    assert!(env.approver.seen().is_empty(), "refused before asking");
}

#[tokio::test]
async fn ipc_socket_roundtrip() {
    let env = setup().await;
    let sock = env.daemon.config().paths.socket();
    let listener = gmgo_daemon::ipc::bind(&sock).await.unwrap();
    tokio::spawn(gmgo_daemon::ipc::serve(
        env.daemon.clone(),
        listener,
        std::future::pending(),
    ));

    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(
        gmgo_daemon::ipc::bind(&sock).await.is_err(),
        "second daemon must refuse to start"
    );

    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let s = tokio::net::UnixStream::connect(&sock).await.unwrap();
    let (r, mut w) = s.into_split();
    let mut r = BufReader::new(r);
    let mut line = String::new();

    w.write_all(b"{\"op\":\"status\"}\n").await.unwrap();
    r.read_line(&mut line).await.unwrap();
    let st: StatusInfo = serde_json::from_str::<Response>(&line)
        .unwrap()
        .into_result()
        .unwrap();
    assert_eq!(st.secrets, 3);

    line.clear();
    w.write_all(b"not json\n").await.unwrap();
    r.read_line(&mut line).await.unwrap();
    assert!(matches!(
        serde_json::from_str::<Response>(&line).unwrap(),
        Response::Error {
            code: ErrorCode::Invalid,
            ..
        }
    ));

    // Requests over the socket carry the caller's process info.
    line.clear();
    env.approver.push(false);
    w.write_all(b"{\"op\":\"reveal\",\"name\":\"db\"}\n")
        .await
        .unwrap();
    r.read_line(&mut line).await.unwrap();
    let seen = env.approver.seen().pop().unwrap();
    match seen.requester {
        Requester::Process { pid, .. } => assert_eq!(pid, Some(std::process::id())),
        other => panic!("unexpected requester {other:?}"),
    }
}

/// Approver that never answers; lets us observe cancellation.
struct Hang(Arc<std::sync::atomic::AtomicBool>);

#[async_trait]
impl Approver for Hang {
    async fn approve(&self, _req: ApprovalRequest) -> Decision {
        struct Flag(Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _f = Flag(self.0.clone());
        std::future::pending().await
    }
    fn describe(&self) -> String {
        "hang".into()
    }
}

#[tokio::test]
async fn approval_cancelled_when_client_disconnects() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::at(dir.path());
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let d = Daemon::open(
        Config::new(paths.clone()),
        &FileKeyStore::new(paths.key_file()),
        Arc::new(Hang(dropped.clone())),
    )
    .unwrap();
    d.handle(
        Request::PutSecret {
            name: "db".into(),
            kind: SecretKind::Env,
            value: Zeroizing::new("pw".into()),
            info: None,
        },
        Requester::Internal,
    )
    .await
    .into_result::<PutSecretResult>()
    .unwrap();
    let l = gmgo_daemon::ipc::bind(&paths.socket()).await.unwrap();
    tokio::spawn(gmgo_daemon::ipc::serve(
        d.clone(),
        l,
        std::future::pending(),
    ));

    use tokio::io::AsyncWriteExt;
    let mut s = tokio::net::UnixStream::connect(paths.socket())
        .await
        .unwrap();
    s.write_all(b"{\"op\":\"reveal\",\"name\":\"db\"}\n")
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(!dropped.load(std::sync::atomic::Ordering::SeqCst));
    drop(s);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        dropped.load(std::sync::atomic::Ordering::SeqCst),
        "pending approval should be dropped"
    );
    // An agent's request is queued for the user; anything else is audited
    // as cancelled.
    let log = std::fs::read_to_string(paths.audit_log()).unwrap();
    assert!(
        log.contains("\"cancelled\"") || log.contains("requester went away; waiting as apr_"),
        "cancellation must be audited"
    );
}

#[tokio::test]
async fn backup_export_and_restore_elsewhere() {
    let env = setup().await;
    let d = &env.daemon;
    let pass = || Zeroizing::new("a long backup passphrase".to_string());

    let st: StatusInfo = d
        .handle(Request::Status, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!((st.last_backup_at, st.unbacked_changes), (None, 3));

    // Weak passphrase rejected without a prompt; denial leaves nothing behind.
    let before = env.approver.seen().len();
    let r = d
        .handle(
            Request::ExportBackup {
                passphrase: Zeroizing::new("short".into()),
            },
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<ExportBackupResult>(),
        Err((ErrorCode::Invalid, _))
    ));
    assert_eq!(env.approver.seen().len(), before);
    env.approver.push(false);
    let r = d
        .handle(
            Request::ExportBackup { passphrase: pass() },
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<ExportBackupResult>(),
        Err((ErrorCode::Denied, _))
    ));

    env.approver.push(true);
    let exp: ExportBackupResult = d
        .handle(
            Request::ExportBackup { passphrase: pass() },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    assert_eq!(exp.backup.secrets, 3);
    let file_text = serde_json::to_string(&exp.backup).unwrap();
    assert!(!file_text.contains("hunter2") && !file_text.contains(REAL_KEY));

    let _: serde_json::Value = d
        .handle(
            Request::BackupWritten {
                created_at: exp.backup.created_at,
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    let st: StatusInfo = d
        .handle(Request::Status, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert!(st.last_backup_at.is_some());
    assert_eq!(st.unbacked_changes, 0);

    // A fresh machine: different master key, its own vault.
    let other = setup().await;
    let backup: gmgo_core::backup::BackupFile = serde_json::from_str(&file_text).unwrap();

    let before = other.approver.seen().len();
    let r = other
        .daemon
        .handle(
            Request::ImportBackup {
                backup: backup.clone(),
                passphrase: Zeroizing::new("not the passphrase".into()),
                overwrite: false,
            },
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<ImportBackupResult>(),
        Err((ErrorCode::Invalid, _))
    ));
    assert_eq!(
        other.approver.seen().len(),
        before,
        "wrong passphrase must fail before any prompt"
    );

    // `other` has the same three secrets from setup. Add one and change "db",
    // so the import has a value to overwrite.
    other
        .daemon
        .handle(
            Request::PutSecret {
                name: "brand-new-local".into(),
                kind: SecretKind::Env,
                value: Zeroizing::new("x".into()),
                info: None,
            },
            Requester::Internal,
        )
        .await
        .into_result::<PutSecretResult>()
        .unwrap();
    other.approver.push(true); // overwrite of existing "db" needs approval
    other
        .daemon
        .handle(
            Request::PutSecret {
                name: "db".into(),
                kind: SecretKind::Env,
                value: Zeroizing::new("changed".into()),
                info: None,
            },
            Requester::Internal,
        )
        .await
        .into_result::<PutSecretResult>()
        .unwrap();

    other.approver.push(true);
    let rep: ImportBackupResult = other
        .daemon
        .handle(
            Request::ImportBackup {
                backup: backup.clone(),
                passphrase: pass(),
                overwrite: true,
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    assert!(rep.updated.contains(&"db".to_string()), "{rep:?}");
    let req = other.approver.seen().pop().unwrap();
    assert_eq!(req.action, "import_backup");

    other.approver.push(true);
    let v: RevealResult = other
        .daemon
        .handle(
            Request::Reveal {
                name: "db".into(),
                copy: false,
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    assert_eq!(v.value.as_str(), "hunter2");
}

#[tokio::test]
async fn info_edit_needs_no_approval_and_survives_rotation() {
    let env = setup().await;
    let d = &env.daemon;
    let info = gmgo_core::model::SecretInfo {
        account: Some("personal".into()),
        url: Some("https://platform.openai.com/api-keys".into()),
        expires_at: gmgo_core::time::parse_date("2027-01-31"),
        tags: vec!["llm".into()],
        ..Default::default()
    };
    let before = env.approver.seen().len();
    let m: gmgo_core::model::SecretMeta = d
        .handle(
            Request::UpdateSecretInfo {
                name: "openai".into(),
                info: info.clone(),
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    assert_eq!(m.info, info);
    assert_eq!(env.approver.seen().len(), before);

    let r = d
        .handle(
            Request::UpdateSecretInfo {
                name: "openai".into(),
                info: gmgo_core::model::SecretInfo {
                    url: Some("javascript:x".into()),
                    ..Default::default()
                },
            },
            Requester::Internal,
        )
        .await;
    assert!(matches!(
        r.into_result::<gmgo_core::model::SecretMeta>(),
        Err((ErrorCode::Invalid, _))
    ));

    // Rotate the value (approval) without resending info: info is kept.
    let kind = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result::<ListSecretsResult>()
        .unwrap()
        .into_iter()
        .find(|m| m.name == "openai")
        .unwrap()
        .kind;
    env.approver.push(true);
    d.handle(
        Request::PutSecret {
            name: "openai".into(),
            kind,
            value: Zeroizing::new("sk-rotated-000000".into()),
            info: None,
        },
        Requester::Internal,
    )
    .await
    .into_result::<PutSecretResult>()
    .unwrap();
    let list: ListSecretsResult = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(list.iter().find(|m| m.name == "openai").unwrap().info, info);
    // JSON stays flat for clients.
    let json = serde_json::to_value(&list).unwrap();
    assert_eq!(
        json.as_array()
            .unwrap()
            .iter()
            .find(|m| m["name"] == "openai")
            .unwrap()["account"],
        "personal"
    );
}

async fn raw_get(base: &str, path: &str, token: &str) -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = base.trim_start_matches("http://");
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = vec![];
    s.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8_lossy(&buf);
    text.split_whitespace().nth(1).unwrap().parse().unwrap()
}

#[tokio::test]
async fn links_in_responses_point_back_at_gmgo() {
    // A client following "next" must come back through gmgo: straight to
    // the API it would only have a gmgo token, which works nowhere else.
    let env = setup().await;
    env.approver.push(true);
    let t: IssueTokenResult = env
        .daemon
        .handle(
            Request::IssueToken {
                address: None,
                label: "pages".into(),
                scopes: vec!["openai".into()],
                ttl_secs: Some(600),
                rules: vec![],
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    let tok = t.token.as_str();
    let h = &env.http;
    // Back under the key and the host the call named.
    let back = env.call_url("openai", "");
    let r = h
        .get(env.call_url("openai", "/v1/paged"))
        .bearer_auth(tok)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.headers()["link"].to_str().unwrap(),
        format!(
            r#"<{back}/v1/paged?page=2>; rel="next", <https://elsewhere.example/x>; rel="help""#
        )
    );
    assert_eq!(
        r.headers()["location"].to_str().unwrap(),
        format!("{back}/v1/items/1")
    );
    let next = h
        .get(format!("{back}/v1/paged?page=2"))
        .bearer_auth(tok)
        .send()
        .await
        .unwrap();
    assert_eq!(next.status(), 200);
}

#[tokio::test]
async fn token_rules_accept_the_full_api_path() {
    // Agents copy paths from the API's docs (`/v1/models`): a rule is held
    // to the call's whole path on the host it names, even when the agent
    // named a base URL ending in /v1 for its variables.
    let env = setup().await;
    env.approver.push(true);
    let t: IssueTokenResult = env
        .daemon
        .handle(
            Request::IssueToken {
                address: env.at(),
                label: "docs paths".into(),
                scopes: vec!["openai".into()],
                ttl_secs: Some(600),
                rules: vec![gmgo_core::rules::AccessRule::parse("GET /v1/models").unwrap()],
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    let tok = t.token.as_str();
    let h = &env.http;
    let ok = h
        .get(format!("{}/models", t.env["OPENAI_BASE_URL"]))
        .bearer_auth(tok)
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
    let denied = h
        .get(env.call_url("openai", "/v1/files"))
        .bearer_auth(tok)
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 403);
    let text = denied.text().await.unwrap();
    assert!(text.contains("it allows only GET /v1/models"), "{text}");
}

#[tokio::test]
async fn token_rules_limit_methods_and_paths() {
    let env = setup().await;
    let rules = vec![
        gmgo_core::rules::AccessRule::parse("GET /v1/models").unwrap(),
        gmgo_core::rules::AccessRule::parse("openai:POST /v1/chat/**").unwrap(),
    ];
    env.approver.push(true);
    let t: IssueTokenResult = env
        .daemon
        .handle(
            Request::IssueToken {
                address: None,
                label: "narrow".into(),
                scopes: vec!["openai".into()],
                ttl_secs: Some(600),
                rules: rules.clone(),
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    let seen = env.approver.seen().pop().unwrap();
    assert!(
        seen.details
            .iter()
            .any(|l| l.contains("openai:POST /v1/chat/**")),
        "{:?}",
        seen.details
    );
    assert_eq!(t.record.rules, rules);

    let tok = t.token.as_str();
    let h = &env.http;
    let b = &env.base;
    let at = |key: &str, path: &str| env.call_url(key, path);
    // The raw request target for `raw_get`, which sends it unnormalized.
    let raw = |path: &str| format!("/openai/{}{path}", env.host);
    assert_eq!(
        h.get(at("openai", "/v1/models"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    // Path parameters, which some servers resolve upward (`..;`), are
    // refused even where the pattern would match.
    assert_eq!(
        h.post(at("openai", "/v1/chat/..;/..;/admin"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        h.post(at("openai", "/v1/chat/completions"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(
        h.post(at("openai", "/v1/models"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    assert_eq!(
        h.get(at("openai", "/v1/files"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );
    // The token is for openai alone: another key's path is refused.
    assert_eq!(
        h.get(at("other", "/v1/models"))
            .bearer_auth(tok)
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // Tricks that try to leave the allowed prefix after normalization.
    assert_eq!(
        raw_get(b, &raw("/v1/chat/../models"), tok).await,
        200,
        "normalizes to the allowed GET /v1/models"
    );
    assert_eq!(
        raw_get(b, &raw("/v1/chat/%2e%2e/%2e%2e/admin"), tok).await,
        403,
        "leaves /v1"
    );
    assert_eq!(
        raw_get(b, &raw("/v1/models%2F..%2F..%2Fadmin"), tok).await,
        403,
        "encoded slashes"
    );
    assert_eq!(raw_get(b, &raw("/v1/../../admin"), tok).await, 403);

    // A rule may only name secrets in the token's scope, and a token is
    // only for API keys; both checked before prompting.
    let before = env.approver.seen().len();
    for (scopes, rule) in [
        (vec!["openai"], "other:GET /x"),
        (vec!["openai", "db"], "GET /v1/models"),
    ] {
        let r = env
            .daemon
            .handle(
                Request::IssueToken {
                    address: None,
                    label: "x".into(),
                    scopes: scopes.iter().map(|s| s.to_string()).collect(),
                    ttl_secs: None,
                    rules: vec![gmgo_core::rules::AccessRule::parse(rule).unwrap()],
                },
                Requester::Internal,
            )
            .await;
        assert!(
            matches!(
                r.into_result::<IssueTokenResult>(),
                Err((ErrorCode::Invalid, _))
            ),
            "{scopes:?}"
        );
    }
    assert_eq!(env.approver.seen().len(), before);

    // A token for two keys: a rule that names no key holds both to it.
    env.approver.push(true);
    let both: IssueTokenResult = env
        .daemon
        .handle(
            Request::IssueToken {
                address: None,
                label: "both".into(),
                scopes: vec!["openai".into(), "other".into()],
                ttl_secs: Some(600),
                rules: vec![gmgo_core::rules::AccessRule::parse("GET /v1/models").unwrap()],
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    for key in ["openai", "other"] {
        let get = |path: &str| h.get(at(key, path)).bearer_auth(both.token.as_str()).send();
        assert_eq!(get("/v1/models").await.unwrap().status(), 200, "{key}");
        assert_eq!(get("/v1/files").await.unwrap().status(), 403, "{key}");
    }

    let log = std::fs::read_to_string(env.daemon.config().paths.audit_log()).unwrap();
    assert!(log.contains("not allowed by token rules"));
}

fn agent_req(pid: u32) -> Requester {
    Requester::Process {
        pid: Some(pid + 1000),
        command: Some("gmgo run".into()),
        parent: Some("bash".into()),
        agent: Some(gmgo_daemon::approval::AgentInfo {
            pid,
            started: "Mon Nov 23 09:00:00 2026".into(),
            command: "node /usr/local/bin/claude".into(),
        }),
    }
}

/// `gmgo run`; each call through the proxy names the mock API's host.
fn run_req(env_secret: Option<&str>, proxy: &[&str]) -> Request {
    Request::PrepareRun {
        cwd: None,
        address: None,
        env: env_secret
            .map(|s| {
                vec![EnvBinding {
                    var: "X".into(),
                    secret: s.into(),
                    template: None,
                }]
            })
            .unwrap_or_default(),
        files: vec![],
        proxy: proxy.iter().map(|s| s.to_string()).collect(),
        command: vec!["true".into()],
        ttl_secs: Some(60),
        rules: vec![],
    }
}

/// "1 day" in the approval prompt.
const DAY: u64 = 24 * 3600;

/// A request from another agent program.
fn program_req(pid: u32, command: &str) -> Requester {
    let mut r = agent_req(pid);
    if let Requester::Process { agent: Some(a), .. } = &mut r {
        a.command = command.into();
    }
    r
}

/// A second daemon on the same vault: what a restart sees.
fn reopen(d: &Daemon) -> (Arc<Daemon>, Arc<Scripted>) {
    let cfg = d.config().clone();
    let keys = FileKeyStore::new(cfg.paths.key_file());
    let approver = Arc::new(Scripted::default());
    let d = Daemon::open(cfg, &keys, approver.clone()).unwrap();
    (d, approver)
}

#[tokio::test]
async fn a_key_swapped_in_the_prompt_answers_to_the_name_asked() {
    let env = setup().await;
    let d = &env.daemon;
    let asked = || env.approver.seen().len();
    let ask = || Request::IssueToken {
        address: None,
        label: "summaries".into(),
        scopes: vec!["openai".into()],
        ttl_secs: Some(3600),
        rules: vec![],
    };
    let swap =
        |given: &str| std::collections::BTreeMap::from([("openai".to_string(), given.to_string())]);

    // Only keys of the same type are offered, and the gate holds the answer
    // to them: a password can't stand in for an API key.
    env.approver.push_decision(Decision::Swapped {
        secs: None,
        swap: swap("db"),
    });
    let (code, msg) = d
        .handle(ask(), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Denied, "{msg}");
    let offers = env.approver.seen().last().unwrap().swappable.clone();
    assert_eq!(offers.len(), 1);
    assert_eq!(offers[0].asked, "openai");
    assert_eq!(offers[0].choices, vec!["other".to_string()]);

    // Swapped, for a day: the token holds "other", the agent calls "openai".
    env.approver.push_decision(Decision::Swapped {
        secs: Some(DAY),
        swap: swap("other"),
    });
    let t: IssueTokenResult = d.handle(ask(), agent_req(42)).await.into_result().unwrap();
    assert_eq!(t.record.scopes, vec!["other".to_string()]);
    assert_eq!(t.record.aliases, swap("other"));
    let body = env
        .http
        .post(env.call_url("openai", "/v1/echo-key"))
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    // The upstream got "other" (scrubbed from the answer), not openai's key.
    assert!(!body.contains(REAL_KEY), "{body}");
    assert!(body.contains("[REDACTED-by-gmgo]"), "{body}");

    // Tomorrow's request gets the same key, without a prompt, and a restart
    // keeps it.
    let before = asked();
    let again: IssueTokenResult = d.handle(ask(), agent_req(43)).await.into_result().unwrap();
    assert_eq!(asked(), before);
    assert_eq!(again.record.aliases, swap("other"));
    let kept = d.grants()[0].saved().unwrap();
    assert_eq!(kept.swap, swap("other"));
    assert_eq!(
        gmgo_daemon::access::Grant::from_saved(kept).unwrap().swap,
        swap("other")
    );
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("gave other for openai"), "{log}");

    // With the key given gone, the approval goes too: the next one asks.
    env.approver.push(true);
    d.handle(
        Request::RemoveSecret {
            name: "other".into(),
        },
        Requester::Gui,
    )
    .await
    .into_result::<serde_json::Value>()
    .unwrap();
    assert!(d.grants().is_empty());
    env.approver.push(false);
    assert!(d
        .handle(ask(), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .is_err());
    assert_eq!(asked(), before + 2);
}

#[tokio::test]
async fn a_run_gets_the_password_swapped_in_under_the_variable_asked() {
    let env = setup().await;
    let d = &env.daemon;
    d.handle(
        Request::PutSecret {
            name: "db-staging".into(),
            kind: SecretKind::Env,
            value: Zeroizing::new("staging-pw".into()),
            info: None,
        },
        Requester::Internal,
    )
    .await
    .into_result::<PutSecretResult>()
    .unwrap();
    env.approver.push_decision(Decision::Swapped {
        secs: None,
        swap: std::collections::BTreeMap::from([("db".into(), "db-staging".into())]),
    });
    let r: PrepareRunResult = d
        .handle(run_req(Some("db"), &[]), agent_req(42))
        .await
        .into_result()
        .unwrap();
    assert_eq!(r.env["X"].as_str(), "staging-pw");
    // Activity credits the key whose value went.
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    let inject = log.lines().find(|l| l.contains("run.inject")).unwrap();
    assert!(
        inject.contains("db-staging") && inject.contains("asked for db"),
        "{inject}"
    );
}

#[tokio::test]
async fn deleted_secrets_and_earlier_values_are_the_apps_alone() {
    use gmgo_core::vault::{DeletedView, EarlierView};
    let env = setup().await;
    let d = &env.daemon;
    let put = |v: &str| Request::PutSecret {
        name: "db".into(),
        kind: SecretKind::Env,
        value: Zeroizing::new(v.into()),
        info: None,
    };
    // setup stored "hunter2"; replacing it keeps that as an earlier value.
    env.approver.push(true);
    d.handle(put("hunter3"), Requester::Gui)
        .await
        .into_result::<PutSecretResult>()
        .unwrap();
    let list = Request::ListEarlierValues { name: "db".into() };
    let earlier: Vec<EarlierView> = d
        .handle(list.clone(), Requester::Gui)
        .await
        .into_result()
        .unwrap();
    assert_eq!(earlier.len(), 1);
    // Agents and the CLI reach none of it.
    for req in [
        list,
        Request::ListDeleted,
        Request::RevealEarlierValue {
            name: "db".into(),
            id: earlier[0].id.clone(),
        },
    ] {
        let (code, _) = d
            .handle(req, agent_req(42))
            .await
            .into_result::<serde_json::Value>()
            .unwrap_err();
        assert_eq!(code, ErrorCode::Denied);
    }
    // Which secrets share a value is the app's to know too.
    let (code, _) = d
        .handle(Request::ListSameValues, agent_req(42))
        .await
        .into_result::<serde_json::Value>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Denied);
    d.handle(
        Request::PutSecret {
            name: "db-copy".into(),
            kind: SecretKind::Env,
            value: Zeroizing::new("hunter3".into()),
            info: None,
        },
        Requester::Internal,
    )
    .await
    .into_result::<PutSecretResult>()
    .unwrap();
    let same: Vec<Vec<String>> = d
        .handle(Request::ListSameValues, Requester::Gui)
        .await
        .into_result()
        .unwrap();
    assert_eq!(same, vec![vec!["db".to_string(), "db-copy".to_string()]]);
    // In the app, an earlier value shows as Reveal does (Touch ID).
    env.approver.push(true);
    let shown: RevealResult = d
        .handle(
            Request::RevealEarlierValue {
                name: "db".into(),
                id: earlier[0].id.clone(),
            },
            Requester::Gui,
        )
        .await
        .into_result()
        .unwrap();
    assert_eq!(shown.value.as_str(), "hunter2");

    // Deleted, then restored.
    env.approver.push(true);
    d.handle(Request::RemoveSecret { name: "db".into() }, Requester::Gui)
        .await
        .into_result::<serde_json::Value>()
        .unwrap();
    let gone: Vec<DeletedView> = d
        .handle(Request::ListDeleted, Requester::Gui)
        .await
        .into_result()
        .unwrap();
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0].name, "db");
    d.handle(
        Request::RestoreDeleted {
            id: gone[0].id.clone(),
        },
        Requester::Gui,
    )
    .await
    .into_result::<serde_json::Value>()
    .unwrap();
    let names: Vec<String> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result::<Vec<SecretMeta>>()
        .unwrap()
        .into_iter()
        .map(|m| m.name)
        .collect();
    assert!(names.contains(&"db".to_string()));
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("secret.restore"));
    assert!(!log.contains("hunter2") && !log.contains("hunter3"));
}

#[tokio::test]
async fn ending_one_agents_access_leaves_the_others() {
    use gmgo_core::proto::EndedAccess;
    let env = setup().await;
    let d = &env.daemon;
    let asked = || env.approver.seen().len();
    // claude: a remembered run with proxy access, which also gave it a
    // token; codex: a remembered run of its own.
    env.approver.push_decision(Decision::ApprovedFor(DAY));
    d.handle(run_req(None, &["openai"]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    env.approver.push_decision(Decision::ApprovedFor(DAY));
    d.handle(
        run_req(None, &["openai"]),
        program_req(43, "/opt/homebrew/bin/codex"),
    )
    .await
    .into_result::<PrepareRunResult>()
    .unwrap();
    let claude_tokens = async || {
        d.handle(Request::ListTokens, Requester::Internal)
            .await
            .into_result::<Vec<gmgo_core::model::TokenRecord>>()
            .unwrap()
            .iter()
            .filter(|t| t.agent.as_deref() == Some("claude"))
            .count()
    };
    assert!(claude_tokens().await > 0);

    let ended: EndedAccess = d
        .handle(
            Request::EndAgentAccess {
                agent: "claude".into(),
            },
            Requester::Gui,
        )
        .await
        .into_result()
        .unwrap();
    assert_eq!(ended.approvals, 1);
    assert!(ended.tokens > 0);
    assert_eq!(claude_tokens().await, 0);
    let left: Vec<String> = d
        .grants()
        .iter()
        .filter_map(|g| g.agent_program())
        .collect();
    assert_eq!(left, vec!["codex".to_string()]);

    // claude asks again; codex doesn't.
    let before = asked();
    d.handle(
        run_req(None, &["openai"]),
        program_req(43, "/opt/homebrew/bin/codex"),
    )
    .await
    .into_result::<PrepareRunResult>()
    .unwrap();
    assert_eq!(asked(), before);
    env.approver.push(false);
    assert!(d
        .handle(run_req(None, &["openai"]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .is_err());
    assert_eq!(asked(), before + 1);
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("agent.end"));
}

#[tokio::test]
async fn remembered_agent_approvals() {
    let env = setup().await;
    let d = &env.daemon;
    let asked = || env.approver.seen().len();
    let last_offer = || env.approver.seen().last().unwrap().remember.clone();

    // A run with proxy access only asks, offers "1 day" or "Always" for the
    // agent program; the user picks a day.
    env.approver.push_decision(Decision::ApprovedFor(DAY));
    d.handle(run_req(None, &["openai"]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    let offer = last_offer().expect("run is rememberable");
    assert_eq!(offer.agent, "claude");
    assert!(offer.every_session);
    assert!(offer.allows(DAY) && offer.allows(UNTIL_LOCK) && !offer.allows(3600));
    assert_eq!(asked(), 1);

    // The same request again, from this or a new session of the program:
    // no prompt.
    for pid in [42, 43] {
        d.handle(run_req(None, &["openai"]), agent_req(pid))
            .await
            .into_result::<PrepareRunResult>()
            .unwrap();
    }
    assert_eq!(asked(), 1);

    // Anything else asks again: another command, another secret, another
    // program.
    let mut other_cmd = run_req(None, &["openai"]);
    if let Request::PrepareRun { command, .. } = &mut other_cmd {
        *command = vec!["sh".into(), "-c".into(), "echo $X".into()];
    }
    env.approver.push(false);
    assert!(d
        .handle(other_cmd, agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .is_err());
    env.approver.push(true);
    d.handle(run_req(None, &["other"]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    assert_eq!(asked(), 3);
    env.approver.push(false);
    assert!(d
        .handle(
            run_req(None, &["openai"]),
            program_req(42, "/opt/homebrew/bin/codex")
        )
        .await
        .into_result::<PrepareRunResult>()
        .is_err());
    assert_eq!(asked(), 4);

    // A run that hands the command a password is remembered like any run:
    // "1 day" or "Always", for every claude session, for that exact command
    // with those secrets.
    env.approver.push_decision(Decision::ApprovedFor(DAY));
    d.handle(run_req(Some("db"), &["openai"]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    let offer = last_offer().unwrap();
    assert_eq!(offer.agent, "claude");
    assert!(offer.every_session && offer.allows(DAY) && offer.allows(UNTIL_LOCK));
    d.handle(run_req(Some("db"), &["openai"]), agent_req(43))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    assert_eq!(asked(), 5, "another claude session, the same command");
    let mut other = run_req(Some("db"), &["openai"]);
    if let Request::PrepareRun { command, .. } = &mut other {
        *command = vec!["env".into()];
    }
    env.approver.push(false);
    assert!(d
        .handle(other, agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .is_err());
    assert_eq!(asked(), 6, "another command asks");
    env.approver
        .push_decision(Decision::ApprovedFor(UNTIL_LOCK));
    d.handle(run_req(Some("db"), &[]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    d.handle(run_req(Some("db"), &[]), agent_req(43))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    assert_eq!(asked(), 7);

    // A program with no name to go by (inline code) gets "1 hour" for the
    // one process, never a grant for everything called "python".
    env.approver.push(false);
    let _ = d
        .handle(run_req(None, &["openai"]), program_req(44, "python3 -c x"))
        .await;
    let offer = last_offer().unwrap();
    assert!(!offer.every_session && offer.allows(3600) && !offer.allows(UNTIL_LOCK));
    assert_eq!(offer.agent, "python3 (pid 44)");
    assert_eq!(asked(), 8);

    // A reveal gives the agent the value itself: "1 hour" at most, and only
    // for the process that asked.
    let reveal = || Request::Reveal {
        name: "db".into(),
        copy: false,
    };
    env.approver.push_decision(Decision::ApprovedFor(3600));
    d.handle(reveal(), agent_req(42))
        .await
        .into_result::<RevealResult>()
        .unwrap();
    let offer = last_offer().unwrap();
    assert_eq!(offer.agent, "claude (pid 42)");
    assert!(!offer.allows(DAY) && !offer.allows(UNTIL_LOCK));
    d.handle(reveal(), agent_req(42))
        .await
        .into_result::<RevealResult>()
        .unwrap();
    assert_eq!(asked(), 9);
    // Another session, or a reused pid with a different start time, asks.
    let mut imposter = agent_req(42);
    if let Requester::Process { agent: Some(a), .. } = &mut imposter {
        a.started = "Tue Nov 24 10:00:00 2026".into();
    }
    for who in [agent_req(43), imposter] {
        env.approver.push(false);
        assert!(d
            .handle(reveal(), who)
            .await
            .into_result::<RevealResult>()
            .is_err());
    }
    assert_eq!(asked(), 11);

    // Destructive actions are never rememberable.
    env.approver.push_decision(Decision::ApprovedFor(DAY));
    d.handle(
        Request::RemoveSecret {
            name: "other".into(),
        },
        agent_req(42),
    )
    .await
    .into_result::<serde_json::Value>()
    .unwrap();
    assert!(last_offer().is_none());

    // The program's runs (proxy only, with a password and a key, with a
    // password alone) and the one process's reveal.
    let st: StatusInfo = d
        .handle(Request::Status, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(st.remembered_approvals, 4);
    let grants: Vec<gmgo_daemon::access::Grant> = d
        .handle(Request::ListApprovals, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(grants[0].secrets, vec!["openai".to_string()]);
    assert_eq!(grants[0].program.as_deref(), Some("claude"));
    assert!(grants[0].expires_at.unwrap() > gmgo_core::now() + DAY - 100);
    assert_eq!(
        grants[1].secrets,
        vec!["db".to_string(), "openai".to_string()]
    );
    assert_eq!(grants[1].program.as_deref(), Some("claude"));
    assert_eq!(grants[2].expires_at, None, "Always");
    assert_eq!(grants[3].program, None);
    assert!(grants[3].expires_at.unwrap() <= gmgo_core::now() + 3600);
    // The program's grants are kept for a restart; the reveal's isn't.
    assert_eq!(reopen(d).0.grants().len(), 3);

    // Lock forgets them.
    d.handle(Request::Lock, Requester::Internal)
        .await
        .into_result::<serde_json::Value>()
        .unwrap();
    env.approver.push(true);
    d.handle(run_req(None, &["openai"]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    assert_eq!(asked(), 13);

    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("remembered approval grant_"));
}

#[tokio::test]
async fn always_outlives_a_restart_until_lock() {
    let env = setup().await;
    env.approver
        .push_decision(Decision::ApprovedFor(UNTIL_LOCK));
    env.daemon
        .handle(run_req(None, &["openai"]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();

    // After a restart, a new session of the program runs the same command
    // without a prompt...
    let (d, approver) = reopen(&env.daemon);
    d.handle(run_req(None, &["openai"]), agent_req(50))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    assert!(approver.seen().is_empty());
    let grants = d.grants();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].expires_at, None);
    // ...and only that command: the saved approval kept its fingerprint.
    let mut other_cmd = run_req(None, &["openai"]);
    if let Request::PrepareRun { command, .. } = &mut other_cmd {
        *command = vec!["sh".into(), "-c".into(), "echo $X".into()];
    }
    approver.push(false);
    assert!(d
        .handle(other_cmd, agent_req(50))
        .await
        .into_result::<PrepareRunResult>()
        .is_err());
    assert_eq!(approver.seen().len(), 1);

    // Lock ends it for good: the next start asks again.
    d.handle(Request::Lock, Requester::Internal)
        .await
        .into_result::<serde_json::Value>()
        .unwrap();
    let (d, approver) = reopen(&d);
    assert!(d.grants().is_empty());
    approver.push(false);
    assert!(d
        .handle(run_req(None, &["openai"]), agent_req(50))
        .await
        .into_result::<PrepareRunResult>()
        .is_err());
    assert_eq!(approver.seen().len(), 1);

    // Deleting a secret drops its approvals, so a new secret by that name
    // starts with none.
    approver.push_decision(Decision::ApprovedFor(UNTIL_LOCK));
    d.handle(run_req(None, &["openai"]), agent_req(50))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    approver.push(true);
    d.handle(
        Request::RemoveSecret {
            name: "openai".into(),
        },
        Requester::Internal,
    )
    .await
    .into_result::<serde_json::Value>()
    .unwrap();
    assert!(d.grants().is_empty());
    assert!(reopen(&d).0.grants().is_empty());
}

/// A token for every key (`*`) reaches each one, keys added later too, at
/// the host each call names; the prompt says so.
#[tokio::test]
async fn a_token_for_every_key_reaches_each_key_at_the_host_each_call_names() {
    let env = setup().await;
    let d = &env.daemon;
    let every = |address: Option<ApiAddress>| Request::IssueToken {
        address,
        label: "all of them".into(),
        scopes: vec!["*".into()],
        ttl_secs: Some(600),
        rules: vec![],
    };
    env.approver.push(true);
    let t: IssueTokenResult = d
        .handle(every(None), agent_req(42))
        .await
        .into_result()
        .unwrap();
    let prompt = env.approver.seen()[0].clone();
    assert_eq!(prompt.title, "Issue a proxy token for every API key");
    assert!(
        prompt.details[0].starts_with("*: every API key in gmgo"),
        "{:?}",
        prompt.details
    );
    // Each API key's variable, no password's, and no base URL: no API named.
    assert_eq!(t.env["OPENAI_API_KEY"], t.token.as_str());
    assert_eq!(t.env["OTHER_API_KEY"], t.token.as_str());
    assert_eq!(t.env.len(), 2, "{:?}", t.env.keys());
    assert!(t.env_left_out.is_none());

    let call = |key: &str| {
        env.http
            .get(env.call_url(key, "/v1/echo"))
            .bearer_auth(t.token.as_str())
            .send()
    };
    let v: serde_json::Value =
        serde_json::from_str(&call("openai").await.unwrap().text().await.unwrap()).unwrap();
    assert_eq!(v["auth_is_real"], true);
    // other's own key went up: echoed back, and redacted on the way.
    let v: serde_json::Value =
        serde_json::from_str(&call("other").await.unwrap().text().await.unwrap()).unwrap();
    assert_eq!(v["auth_is_real"], false);
    assert_eq!(v["headers"]["authorization"], "Bearer [REDACTED-by-gmgo]");
    // A key added after the token was issued.
    d.handle(
        Request::PutSecret {
            name: "later".into(),
            kind: SecretKind::Api(ApiConfig::bare()),
            value: Zeroizing::new("sk-later-key-xxxxxxxx".into()),
            info: None,
        },
        Requester::Internal,
    )
    .await
    .into_result::<PutSecretResult>()
    .unwrap();
    assert_eq!(call("later").await.unwrap().status(), 200);
    // A password is never proxied.
    assert_eq!(call("db").await.unwrap().status(), 400);

    // Given the API's address, each key's base URL through gmgo.
    env.approver.push(true);
    let t: IssueTokenResult = d
        .handle(every(env.at()), agent_req(42))
        .await
        .into_result()
        .unwrap();
    for (var, key) in [
        ("OPENAI_BASE_URL", "openai"),
        ("OTHER_BASE_URL", "other"),
        ("LATER_BASE_URL", "later"),
    ] {
        assert_eq!(t.env[var], format!("{}/{key}/{}/v1", env.base, env.host));
    }

    // gmgo run --proxy '*' gets the same.
    env.approver.push(true);
    let r: PrepareRunResult = d
        .handle(run_req(None, &["*"]), agent_req(42))
        .await
        .into_result()
        .unwrap();
    for var in ["OPENAI_API_KEY", "OTHER_API_KEY", "LATER_API_KEY"] {
        assert!(r.env.contains_key(var), "{var}: {:?}", r.env.keys());
    }
}

/// When the vault can't be saved, Lock says so and holds in memory. A
/// restart would bring back the "Always" approvals and session tokens it
/// ended, so a later Lock saves even though memory already matches.
#[tokio::test]
async fn a_lock_that_cannot_be_saved_says_so() {
    let env = setup().await;
    let d = &env.daemon;
    env.approver
        .push_decision(Decision::ApprovedFor(UNTIL_LOCK));
    let t: IssueTokenResult = d
        .handle(token_req(Some(600), &[]), agent_req(42))
        .await
        .into_result()
        .unwrap();
    assert!(t.record.ends_on_lock);

    // The vault file can't be replaced (a directory sits in its place).
    let vault = d.config().paths.vault();
    let aside = vault.with_extension("aside");
    std::fs::rename(&vault, &aside).unwrap();
    std::fs::create_dir(&vault).unwrap();
    std::fs::write(vault.join("x"), "x").unwrap();
    let (code, msg) = d
        .handle(Request::Lock, Requester::Internal)
        .await
        .into_result::<LockReport>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Internal);
    assert!(msg.contains("come back when gmgo restarts"), "{msg}");
    let r = d.lock();
    assert!(r.not_saved.is_some());
    // It holds in memory: no grant, and the proxy refuses the token.
    assert!(d.grants().is_empty());
    let path = format!("/openai/{}/v1/models", env.host);
    let status = raw_get(&env.base, &path, t.token.as_str()).await;
    assert_eq!(status, 401);
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("not saved, so a restart brings them back"));

    // Once the file can be written, Lock again saves it all.
    std::fs::remove_dir_all(&vault).unwrap();
    std::fs::rename(&aside, &vault).unwrap();
    let r: LockReport = d
        .handle(Request::Lock, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert!(r.not_saved.is_none());
    let (d2, _) = reopen(d);
    assert!(d2.grants().is_empty());
    let tokens: Vec<gmgo_core::model::TokenRecord> = d2
        .handle(Request::ListTokens, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert!(tokens.iter().all(|x| x.id != t.record.id));
}

#[tokio::test]
async fn always_tokens_still_end_within_a_day() {
    let env = setup().await;
    let d = &env.daemon;
    env.approver
        .push_decision(Decision::ApprovedFor(UNTIL_LOCK));
    // The token lives as long as the prompt said, though "Always" was chosen.
    let t: IssueTokenResult = d
        .handle(token_req(Some(600), &[]), agent_req(42))
        .await
        .into_result()
        .unwrap();
    let left = t.record.expires_at.unwrap() - gmgo_core::now();
    assert!(left > 540 && left <= 600, "{left}");
    assert!(t.record.ends_on_lock);
    // One that asks for no expiry still ends within a day.
    let t: IssueTokenResult = d
        .handle(token_req(None, &[]), agent_req(42))
        .await
        .into_result()
        .unwrap();
    let left = t.record.expires_at.unwrap() - gmgo_core::now();
    assert!(left > DAY - 60 && left <= DAY, "{left}");
    // The next one comes without asking, from any session of the program.
    let t2: IssueTokenResult = d
        .handle(token_req(None, &[]), agent_req(43))
        .await
        .into_result()
        .unwrap();
    assert!(t2.record.expires_at.unwrap() <= gmgo_core::now() + DAY);
    assert_eq!(env.approver.seen().len(), 1);
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("remembered until Lock as grant_"));
}

#[tokio::test]
async fn the_menu_bar_lists_the_secrets_copied_last() {
    let env = setup().await;
    let d = &env.daemon;
    let ask = |name: &str, copy: bool| Request::Reveal {
        name: name.into(),
        copy,
    };
    assert!(d.recent_copies().is_empty());
    env.approver.push(true);
    d.handle(ask("db", true), Requester::Gui)
        .await
        .into_result::<RevealResult>()
        .unwrap();
    // Within the same second the newer copy can't win on time alone; wait it out.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    d.handle(ask("openai", true), Requester::Gui)
        .await
        .into_result::<RevealResult>()
        .unwrap();
    // Showing a value is not a copy.
    d.handle(ask("other", false), Requester::Gui)
        .await
        .into_result::<RevealResult>()
        .unwrap();
    assert_eq!(d.recent_copies(), ["openai", "db"]);
    // Read back from the audit log: a restart keeps them.
    let (again, _) = reopen(d);
    assert_eq!(again.recent_copies(), ["openai", "db"]);
}

#[tokio::test]
async fn app_unlock_window_for_copy_and_reveal() {
    let env = setup().await;
    let d = &env.daemon;
    let asked = || env.approver.seen().len();
    let copy = || Request::Reveal {
        name: "db".into(),
        copy: true,
    };

    env.approver.push(true);
    d.handle(copy(), Requester::Gui)
        .await
        .into_result::<RevealResult>()
        .unwrap();
    assert_eq!(asked(), 1);
    // Unlocked: further copies and reveals from the app don't prompt.
    d.handle(copy(), Requester::Gui)
        .await
        .into_result::<RevealResult>()
        .unwrap();
    d.handle(
        Request::Reveal {
            name: "openai".into(),
            copy: false,
        },
        Requester::Gui,
    )
    .await
    .into_result::<RevealResult>()
    .unwrap();
    assert_eq!(asked(), 1);
    let st: StatusInfo = d
        .handle(Request::Status, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert!(st.unlocked_until.is_some());

    // The unlock window is only for the app, and only for copy/reveal.
    env.approver.push(false);
    assert!(d
        .handle(copy(), agent_req(7))
        .await
        .into_result::<RevealResult>()
        .is_err());
    env.approver.push(false);
    let r = d
        .handle(
            Request::ExportBackup {
                passphrase: Zeroizing::new("a long backup passphrase".into()),
            },
            Requester::Gui,
        )
        .await;
    assert!(r.into_result::<ExportBackupResult>().is_err());
    assert_eq!(asked(), 3);

    d.handle(Request::Lock, Requester::Gui)
        .await
        .into_result::<serde_json::Value>()
        .unwrap();
    env.approver.push(true);
    d.handle(copy(), Requester::Gui)
        .await
        .into_result::<RevealResult>()
        .unwrap();
    assert_eq!(asked(), 4);
}

/// A program reads one value per variable, so two keys that would set the
/// same one never share a token named for both; a token for every key
/// leaves those variables out. Keys whose variables differ share one.
#[tokio::test]
async fn two_keys_that_set_one_variable_never_share_one_token() {
    let env = setup().await;
    let d = &env.daemon;
    d.handle(
        Request::PutSecret {
            name: "openai-acme".into(),
            kind: SecretKind::Api(ApiConfig::bare()),
            value: Zeroizing::new("sk-acme-key-yyyyyyyy".into()),
            info: None,
        },
        Requester::Internal,
    )
    .await
    .into_result::<PutSecretResult>()
    .unwrap();
    let asked = || env.approver.seen().len();
    let both = vec!["openai".to_string(), "openai-acme".to_string()];
    let token = |scopes: Vec<String>, upstream: Option<&str>| Request::IssueToken {
        address: upstream.map(|u| ApiAddress {
            upstream: u.into(),
            header: None,
        }),
        label: "both".into(),
        scopes,
        ttl_secs: Some(600),
        rules: vec![],
    };

    // At the host gmgo knows as OpenAI, both would set OPENAI_API_KEY:
    // refused before anyone is asked, for a token and for a run.
    let openai = "https://api.openai.com/v1";
    let before = asked();
    let (code, msg) = d
        .handle(token(both.clone(), Some(openai)), Requester::Internal)
        .await
        .into_result::<IssueTokenResult>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Invalid, "{msg}");
    assert!(msg.contains("OPENAI_API_KEY"), "{msg}");
    assert!(msg.contains("Ask for one of them per token"), "{msg}");
    let mut run = run_req(None, &["openai", "openai-acme"]);
    if let Request::PrepareRun { address, .. } = &mut run {
        *address = Some(ApiAddress {
            upstream: openai.into(),
            header: None,
        });
    }
    let (code, msg) = d
        .handle(run, agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Invalid, "{msg}");
    assert!(msg.contains("Pass one of them to --proxy"), "{msg}");
    assert_eq!(asked(), before);

    // A token for every key leaves the shared variables out, and says so.
    env.approver.push(true);
    let all: IssueTokenResult = d
        .handle(token(vec!["*".into()], Some(openai)), Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert!(!all.env.contains_key("OPENAI_API_KEY"), "{:?}", all.env);
    assert!(!all.env.contains_key("OPENAI_BASE_URL"), "{:?}", all.env);
    let left_out = all.env_left_out.unwrap();
    assert!(left_out.contains("OPENAI_API_KEY"), "{left_out}");

    // Elsewhere each key's variables are named after it: one token for both.
    env.approver.push(true);
    let t: IssueTokenResult = d
        .handle(token(both.clone(), None), Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(t.env["OPENAI_API_KEY"], t.token.as_str());
    assert_eq!(t.env["OPENAI_ACME_API_KEY"], t.token.as_str());
    assert!(t.env_left_out.is_none());
    for (key, real) in [("openai", true), ("openai-acme", false)] {
        let v: serde_json::Value = serde_json::from_str(
            &env.http
                .get(env.call_url(key, "/v1/echo"))
                .bearer_auth(t.token.as_str())
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(v["auth_is_real"], real, "{key}");
    }

    // One token each at OpenAI: each gets OpenAI's variables.
    for name in ["openai", "openai-acme"] {
        env.approver.push(true);
        let one: IssueTokenResult = d
            .handle(token(vec![name.into()], Some(openai)), Requester::Internal)
            .await
            .into_result()
            .unwrap();
        assert_eq!(one.env["OPENAI_API_KEY"], one.token.as_str());
        assert_eq!(
            one.env["OPENAI_BASE_URL"],
            format!("{}/{name}/api.openai.com/v1", env.base)
        );
    }
}

fn bind(folder: &str, var: &str, secret: &str) -> Request {
    Request::Bind {
        folder: folder.into(),
        var: var.into(),
        secret: secret.into(),
    }
}

fn unnamed_run(var: &str, cwd: &str) -> Request {
    Request::PrepareRun {
        env: vec![EnvBinding {
            var: var.into(),
            secret: String::new(),
            template: None,
        }],
        files: vec![],
        proxy: vec![],
        command: vec!["npm".into(), "start".into()],
        ttl_secs: Some(60),
        rules: vec![],
        cwd: Some(cwd.into()),
        address: None,
    }
}

#[tokio::test]
async fn a_token_names_the_key_as_its_folder_does() {
    let env = setup().await;
    let d = &env.daemon;
    // One key for an API gmgo doesn't know, one for one it does, each set
    // up in a folder under a variable of the user's choosing first.
    for (name, var, upstream) in [
        ("mine", "MY_KEY", "https://api.example.com"),
        ("ant", "CLAUDE_KEY", "https://api.anthropic.com"),
    ] {
        d.handle(
            Request::PutSecret {
                name: name.into(),
                kind: SecretKind::Api(ApiConfig {
                    upstream: String::new(),
                    header: "authorization".into(),
                    prefix: "Bearer ".into(),
                    key_env: None,
                    base_url_env: None,
                }),
                value: Zeroizing::new(format!("dummy-{name}-value")),
                info: None,
            },
            Requester::Gui,
        )
        .await
        .into_result::<PutSecretResult>()
        .unwrap();
        d.handle(bind("/w/app", var, name), Requester::Gui)
            .await
            .into_result::<BindResult>()
            .unwrap();
        env.approver.push(true);
        let t: IssueTokenResult = d
            .handle(ask_at(name, Some(upstream)), agent_req(42))
            .await
            .into_result()
            .unwrap();
        assert_eq!(t.env[var], t.token.as_str(), "{name}: {:?}", t.env.keys());
    }
}

/// An agent's Bind makes no project for the folder's repository: that
/// would choose the project's folder, which only the app may do.
#[tokio::test]
async fn an_agent_setting_up_a_folder_joins_only_a_project_the_user_made() {
    let env = setup().await;
    let d = &env.daemon;
    let projects = || async {
        d.handle(Request::ListProjects, Requester::Internal)
            .await
            .into_result::<Vec<gmgo_core::projects::ProjectView>>()
            .unwrap()
    };
    d.add_project_folder("acme", "/w/acme").unwrap();
    let before = projects().await;
    d.handle(bind("/w/acme/web", "DB_PASSWORD", "db"), agent_req(42))
        .await
        .into_result::<BindResult>()
        .unwrap();
    d.handle(bind("/w/other", "OPENAI_API_KEY", "openai"), agent_req(42))
        .await
        .into_result::<BindResult>()
        .unwrap();
    let after = projects().await;
    assert_eq!(after.len(), before.len());
    assert_eq!(after[0].folders, vec!["/w/acme".to_string()]);
    let list: Vec<SecretMeta> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    let projects_of = |n: &str| {
        list.iter()
            .find(|m| m.name == n)
            .unwrap()
            .info
            .projects
            .clone()
    };
    assert_eq!(projects_of("db"), vec!["acme".to_string()]);
    assert!(projects_of("openai").is_empty());
}

#[tokio::test]
async fn a_folder_picks_the_secret_and_agents_cannot_repoint_it() {
    let env = setup().await;
    let d = &env.daemon;
    let asked = || env.approver.seen().len();
    let openai = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result::<Vec<gmgo_core::model::SecretMeta>>()
        .unwrap()
        .into_iter()
        .find(|m| m.name == "openai")
        .unwrap();
    d.handle(
        Request::PutSecret {
            name: "openai-acme".into(),
            kind: openai.kind,
            value: Zeroizing::new("sk-acme-key-yyyyyyyy".into()),
            info: None,
        },
        Requester::Internal,
    )
    .await
    .into_result::<PutSecretResult>()
    .unwrap();

    // An agent adds where nothing applies, without asking.
    let start = asked();
    for (f, v, s) in [
        ("/w/acme", "OPENAI_API_KEY", "openai-acme"),
        ("/w/acme", "DB_PASSWORD", "db"),
    ] {
        d.handle(bind(f, v, s), agent_req(42))
            .await
            .into_result::<BindResult>()
            .unwrap();
    }
    assert_eq!(asked(), start);
    // An API key under any variable: it has none of its own.
    d.handle(bind("/w/x", "SOME_KEY", "openai"), agent_req(42))
        .await
        .into_result::<BindResult>()
        .unwrap();
    assert_eq!(asked(), start);
    // Not the home folder or above: every project there would inherit it.
    let home = d.config().home.clone().unwrap();
    for f in [home.as_str(), "/"] {
        let e = d
            .handle(bind(f, "DB_PASSWORD", "db"), agent_req(42))
            .await
            .into_result::<BindResult>()
            .unwrap_err();
        assert!(e.1.contains("the project's own folder"), "{}", e.1);
    }
    // Shadowing from a subfolder, or changing it in place, is a change: asked.
    for f in ["/w/acme/web", "/w/acme"] {
        env.approver.push(false);
        assert!(d
            .handle(bind(f, "OPENAI_API_KEY", "openai"), agent_req(7))
            .await
            .into_result::<BindResult>()
            .is_err());
        let seen = env.approver.seen().pop().unwrap();
        assert_eq!(
            seen.title,
            format!("Change what {f} uses as $OPENAI_API_KEY")
        );
    }
    assert_eq!(asked(), start + 2);

    // `--env VAR` alone, below the folder: the bound secret, said in the prompt.
    env.approver.push(true);
    let r: PrepareRunResult = d
        .handle(unnamed_run("DB_PASSWORD", "/w/acme/web"), agent_req(42))
        .await
        .into_result()
        .unwrap();
    assert_eq!(r.env["DB_PASSWORD"].as_str(), "hunter2");
    let seen = env.approver.seen().pop().unwrap();
    assert_eq!(seen.title, "Give db to `npm start`");
    assert!(
        seen.details
            .iter()
            .any(|d| d == "Agents never see the values."),
        "{:?}",
        seen.details
    );
    assert_eq!(
        seen.picked.as_deref(),
        Some("Picked because /w/acme uses db as $DB_PASSWORD, set up by claude")
    );
    // An API key goes through the proxy: the command gets a token under the
    // folder's variable, never the value, after the person says yes.
    env.approver.push(true);
    let r: PrepareRunResult = d
        .handle(unnamed_run("OPENAI_API_KEY", "/w/acme"), agent_req(42))
        .await
        .into_result()
        .unwrap();
    let token = r.env["OPENAI_API_KEY"].clone();
    assert!(token.starts_with("gmgo_"), "a token, not the key");
    assert!(!r.env.contains_key("OPENAI_BASE_URL"), "no API named");
    assert!(r.token_id.is_some());
    assert!(r.mask.iter().all(|m| !m.contains("sk-acme")));
    assert_eq!(
        env.approver.seen().last().unwrap().title,
        "Run `npm start` with openai-acme"
    );
    // The token sends the folder's key, at the host the call names.
    let v: serde_json::Value = serde_json::from_str(
        &env.http
            .get(env.call_url("openai-acme", "/v1/echo-auth"))
            .bearer_auth(token.as_str())
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(v["path"], "/v1/echo-auth");
    assert_eq!(v["auth_is_real"], false, "acme's key, not openai's");
    // With the API's address, the base URL through gmgo too, named after
    // the folder's variable.
    let mut run = unnamed_run("OPENAI_API_KEY", "/w/acme");
    if let Request::PrepareRun { address, .. } = &mut run {
        *address = env.at();
    }
    env.approver.push(true);
    let r: PrepareRunResult = d.handle(run, agent_req(42)).await.into_result().unwrap();
    assert!(r.env["OPENAI_API_KEY"].starts_with("gmgo_"));
    assert_eq!(
        r.env["OPENAI_BASE_URL"].as_str(),
        format!("{}/openai-acme/{}/v1", env.base, env.host)
    );
    let e = d
        .handle(unnamed_run("DB_PASSWORD", "/elsewhere"), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap_err();
    assert!(e.1.contains("gmgo use DB_PASSWORD=name"), "{}", e.1);

    // A remembered approval covers the secret, not the variable: once the
    // folder points elsewhere, the same command asks again.
    env.approver.push_decision(Decision::ApprovedFor(DAY));
    d.handle(unnamed_run("DB_PASSWORD", "/w/acme"), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    let before = asked();
    d.handle(unnamed_run("DB_PASSWORD", "/w/acme"), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    assert_eq!(asked(), before, "remembered");
    d.handle(
        Request::PutSecret {
            name: "db-acme".into(),
            kind: SecretKind::Env,
            value: Zeroizing::new("acme-pw".into()),
            info: None,
        },
        Requester::Internal,
    )
    .await
    .into_result::<PutSecretResult>()
    .unwrap();
    d.handle(bind("/w/acme", "DB_PASSWORD", "db-acme"), Requester::Gui)
        .await
        .into_result::<BindResult>()
        .unwrap();
    env.approver.push(true);
    let r: PrepareRunResult = d
        .handle(unnamed_run("DB_PASSWORD", "/w/acme"), agent_req(42))
        .await
        .into_result()
        .unwrap();
    assert_eq!(asked(), before + 1);
    assert_eq!(r.env["DB_PASSWORD"].as_str(), "acme-pw");
    assert!(env
        .approver
        .seen()
        .pop()
        .unwrap()
        .picked
        .unwrap()
        .ends_with("set up in gmgo"));

    // An agent takes back only its own.
    assert!(d
        .handle(
            Request::Unbind {
                folder: "/w/acme".into(),
                var: "OPENAI_API_KEY".into(),
            },
            agent_req(42),
        )
        .await
        .into_result::<serde_json::Value>()
        .is_ok());
    env.approver.push(false);
    assert!(d
        .handle(
            Request::Unbind {
                folder: "/w/acme".into(),
                var: "DB_PASSWORD".into(),
            },
            agent_req(42),
        )
        .await
        .into_result::<serde_json::Value>()
        .is_err());
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("secret.bind") && log.contains("secret.unbind"));
}

#[tokio::test]
async fn env_files_import_as_one_secret_per_value_with_folders_set_up() {
    use gmgo_daemon::import::{EnvFile, Pick, ProjectName};
    let env = setup().await;
    let d = &env.daemon;
    // Inside home: a folder outside it is no project.
    let root = std::path::PathBuf::from(d.config().home.clone().unwrap()).join("code");
    // Each top folder is one the person chose; side/web is a folder inside side.
    let files = [
        ("acme/.env", "ANTHROPIC_API_KEY=sk-ant-acme-aaaaaaaaaaaaaaaaaaaa\nDB_PASSWORD=acme-db-pw-123\nPORT=3000\n"),
        ("acme/.env.local", "DB_PASSWORD=acme-local-pw-456\n"),
        ("acme/.env.production", "DB_PASSWORD=prod-db-pw-999\n"),
        ("side/.env", "ANTHROPIC_API_KEY=sk-ant-mine-bbbbbbbbbbbbbbbbbbbb\n"),
        ("side/web/.env", "ANTHROPIC_API_KEY=sk-ant-mine-bbbbbbbbbbbbbbbbbbbb\n"),
        ("router/.env", "OPENAI_API_KEY=sk-proj-cccccccccccccccccccccc\nOPENAI_BASE_URL=https://openrouter.ai/api/v1\n"),
        ("reuse/.env", &format!("OPENAI_API_KEY={REAL_KEY}\n")),
    ];
    let mut env_files = Vec::new();
    for (f, text) in files {
        let path = root.join(f);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        let chosen = root.join(f.split('/').next().unwrap());
        env_files.push(EnvFile {
            path,
            chosen,
            text: Zeroizing::new(text.to_string()),
        });
    }
    let plan = d.plan_env_import(env_files);
    let view = plan.view();
    let by_preview = |p: &str| view.candidates.iter().find(|c| c.preview == p).unwrap();
    let find = |var: &str, file: &str| {
        view.candidates
            .iter()
            .find(|c| {
                c.uses
                    .iter()
                    .any(|u| u.var == var && u.file.ends_with(file))
            })
            .unwrap()
    };

    // Two keys: two secrets, one per value, named after their variable (the
    // second after its folder too), never after a service.
    let acme = by_preview("sk-ant-••••aaaa");
    let mine = by_preview("sk-ant-••••bbbb");
    assert_eq!((acme.kind, mine.kind), ("api", "api"));
    let mut names = [acme.name.as_str(), mine.name.as_str()];
    names.sort();
    assert!(
        names[0] == "anthropic-api-key" && names[1].starts_with("anthropic-api-key-"),
        "{names:?}"
    );
    assert_eq!(mine.uses.len(), 2, "same value in two files");
    // API key or password by the value's shape alone, whatever the variable.
    assert_eq!(find("OPENAI_API_KEY", "router/.env").kind, "api");
    assert_eq!(find("DB_PASSWORD", "acme/.env.local").kind, "env");
    assert!(!find("OPENAI_BASE_URL", "router/.env").suggested);
    assert!(!find("PORT", "acme/.env").suggested);
    // A value gmgo already holds is reused, not stored twice.
    assert_eq!(
        find("OPENAI_API_KEY", "reuse/.env").existing.as_deref(),
        Some("openai")
    );
    // Production values get their own name and aren't the folder's choice;
    // .env.local decides over .env.
    let prod = find("DB_PASSWORD", ".env.production");
    assert!(prod.name.ends_with("-production") && !prod.uses[0].bind);
    assert!(find("DB_PASSWORD", "acme/.env.local").uses[0].bind);
    let shadowed = find("DB_PASSWORD", "acme/.env");
    assert!(!shadowed.uses[0].bind && shadowed.uses[0].note.is_some());
    // The view carries no value.
    let shown = serde_json::to_string(&view).unwrap();
    for v in ["aaaaaaaaaaaa", "acme-db-pw", "prod-db-pw", REAL_KEY] {
        assert!(!shown.contains(v), "{v} in the view");
    }

    let picks: Vec<Pick> = view
        .candidates
        .iter()
        .filter(|c| c.suggested)
        .map(|c| Pick {
            id: c.id,
            name: c.name.clone(),
        })
        .collect();
    let acme_name = acme.name.clone();
    // A project per folder found, by the name it was given; acme renamed.
    let folder = |f: &str| root.join(f).to_string_lossy().into_owned();
    let suggested: Vec<&str> = view.projects.iter().map(|p| p.name.as_str()).collect();
    for n in ["acme", "side", "reuse"] {
        assert!(suggested.contains(&n), "{suggested:?}");
    }
    // A folder inside a chosen one is part of its project, not one of its own.
    assert!(!suggested.contains(&"web"), "{suggested:?}");
    assert!(mine
        .uses
        .iter()
        .all(|u| u.root.as_deref() == Some(folder("side").as_str())));
    let names = vec![ProjectName {
        root: folder("acme"),
        name: "acme-api".into(),
    }];
    let done = d.apply_env_import(plan, picks, names).await;
    assert!(done.created.contains(&acme_name), "{done:?}");
    assert_eq!(done.reused, vec!["openai".to_string()]);
    for p in ["acme-api", "side", "reuse"] {
        assert!(done.projects.iter().any(|x| x == p), "{done:?}");
    }
    let listed = d.projects();
    let acme_project = listed.iter().find(|p| p.name == "acme-api").unwrap();
    assert_eq!(acme_project.folders, vec![folder("acme")]);
    // The secrets name their projects; the folders are not in their records.
    let listed_secrets: Vec<SecretMeta> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    let lists = |secret: &str| {
        listed_secrets
            .iter()
            .find(|m| m.name == secret)
            .unwrap()
            .info
            .projects
            .clone()
    };
    assert!(lists(&acme_name).contains(&"acme-api".to_string()));
    assert!(lists("openai").contains(&"reuse".to_string()));
    let picked = async |f: &str, var: &str| {
        d.handle(
            Request::FolderBindings { folder: folder(f) },
            Requester::Internal,
        )
        .await
        .into_result::<Vec<gmgo_core::bindings::Resolved>>()
        .unwrap()
        .into_iter()
        .find(|r| r.var == var)
        .map(|r| r.binding.secret)
    };
    assert_eq!(
        picked("acme", "ANTHROPIC_API_KEY").await,
        Some(acme_name.clone())
    );
    assert_eq!(
        picked("side/web", "ANTHROPIC_API_KEY").await.as_deref(),
        Some(mine.name.as_str())
    );
    assert_eq!(
        picked("reuse", "OPENAI_API_KEY").await.as_deref(),
        Some("openai")
    );
    let metas: Vec<SecretMeta> = d
        .handle(Request::ListSecrets, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    // No paths in a record: Used in stays empty, projects are names.
    let acme_meta = metas.iter().find(|m| m.name == acme_name).unwrap();
    assert!(
        acme_meta.info.used_in.is_empty(),
        "{:?}",
        acme_meta.info.used_in
    );
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("secret.import"));
    assert!(!log.contains("aaaaaaaaaaaa") && !log.contains("acme-db-pw"));

    // The same folder again: its value is in its project and set up, so
    // there is nothing left to import, only a count.
    let text = format!("OPENAI_API_KEY={REAL_KEY}\n");
    let again = d.plan_env_import(vec![EnvFile {
        path: root.join("reuse/.env"),
        chosen: root.join("reuse"),
        text: Zeroizing::new(text),
    }]);
    assert_eq!((again.candidates.len(), again.already), (0, 1));
    assert!(again.projects.is_empty());
}

#[tokio::test]
async fn settings_set_the_unlock_window_and_are_recorded() {
    use gmgo_core::settings::Settings;
    let env = setup().await;
    let d = &env.daemon;
    assert_eq!(d.settings(), Settings::default());

    env.approver.push(true);
    d.handle(
        Request::Reveal {
            name: "db".into(),
            copy: true,
        },
        Requester::Gui,
    )
    .await
    .into_result::<RevealResult>()
    .unwrap();
    let open = d.unlocked_until().unwrap();
    assert!(open > gmgo_core::now() + 9 * 60);

    // A shorter time also shortens a window that is already open.
    d.set_settings(Settings {
        touch_id_secs: 300,
        ..Settings::default()
    })
    .unwrap();
    assert!(d.unlocked_until().unwrap() <= gmgo_core::now() + 300);
    assert!(d
        .set_settings(Settings {
            touch_id_secs: 24 * 3600,
            ..Settings::default()
        })
        .is_err());
    assert_eq!(d.settings().touch_id_secs, 300);

    // The screen locking closes it; agents' remembered approvals are another matter.
    d.close_unlock_window();
    assert!(d.unlocked_until().is_none());

    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("Touch ID again after 5 minutes (was 10 minutes)"));
}

#[tokio::test]
async fn agents_record_projects_without_approval_and_are_credited() {
    use gmgo_core::annotate::Annotation;
    use gmgo_core::model::SecretMeta;
    let env = setup().await;
    let d = &env.daemon;
    let before = env.approver.seen().len();
    let annotate = |ann: Annotation, who: Requester| async move {
        d.handle(
            Request::AnnotateSecret {
                name: "openai".into(),
                annotation: ann,
            },
            who,
        )
        .await
    };

    let r: AnnotateReport = annotate(
        Annotation {
            add_projects: vec!["my-app".into()],
            account: Some("acme".into()),
            ..Default::default()
        },
        agent_req(4242),
    )
    .await
    .into_result()
    .unwrap();
    assert_eq!(r.applied.len(), 2, "{r:?}");
    assert_eq!(
        env.approver.seen().len(),
        before,
        "no approval for metadata"
    );

    let meta = || async {
        d.handle(Request::ListSecrets, Requester::Internal)
            .await
            .into_result::<Vec<SecretMeta>>()
            .unwrap()
            .into_iter()
            .find(|m| m.name == "openai")
            .unwrap()
    };
    let m = meta().await;
    assert_eq!(m.info.projects, vec!["my-app"]);
    assert_eq!(
        m.info.sources.get("project:my-app").map(|s| s.by.as_str()),
        Some("claude")
    );
    assert_eq!(
        m.info.sources.get("account").map(|s| s.by.as_str()),
        Some("claude")
    );

    // The user's own edit in the app keeps the credit for untouched entries.
    let mut info = m.info.clone();
    info.tags = vec!["llm".into()];
    let m2: SecretMeta = d
        .handle(
            Request::UpdateSecretInfo {
                name: "openai".into(),
                info,
            },
            Requester::Gui,
        )
        .await
        .into_result()
        .unwrap();
    assert_eq!(m2.info.sources.len(), 2);

    // Another program cannot take back claude's project, and keys are refused.
    let other = Requester::Process {
        pid: Some(7),
        command: Some("/usr/local/bin/gmgo annotate".into()),
        parent: None,
        agent: None,
    };
    let r: AnnotateReport = annotate(
        Annotation {
            remove_projects: vec!["my-app".into()],
            ..Default::default()
        },
        other,
    )
    .await
    .into_result()
    .unwrap();
    assert!(r.applied.is_empty() && r.skipped.len() == 1, "{r:?}");
    let bad = annotate(
        Annotation {
            add_tags: vec![REAL_KEY.into()],
            ..Default::default()
        },
        agent_req(4242),
    )
    .await;
    assert!(matches!(
        bad.into_result::<AnnotateReport>(),
        Err((ErrorCode::Invalid, _))
    ));

    let log = std::fs::read_to_string(env.daemon.config().paths.audit_log()).unwrap();
    assert!(log.contains("secret.annotate"));
    assert!(!log.contains(REAL_KEY));
}

/// An agent's token for openai at the mock API.
fn token_req(ttl_secs: Option<u64>, rules: &[&str]) -> Request {
    Request::IssueToken {
        address: None,
        label: "mcp: summarize".into(),
        scopes: vec!["openai".into()],
        ttl_secs,
        rules: rules
            .iter()
            .map(|r| gmgo_core::rules::AccessRule::parse(r).unwrap())
            .collect(),
    }
}

async fn queued(d: &Daemon) -> Vec<serde_json::Value> {
    d.handle(Request::ListQueued, Requester::Internal)
        .await
        .into_result()
        .unwrap()
}

#[tokio::test]
async fn unanswered_agent_requests_wait_in_the_queue() {
    let env = setup().await;
    let d = &env.daemon;
    let asked = || env.approver.seen().len();

    // Nobody answers: the agent gets Pending, not a denial.
    env.approver.push_decision(Decision::NoAnswer);
    let r = d.handle(run_req(Some("db"), &[]), agent_req(42)).await;
    let (code, msg) = r.into_result::<PrepareRunResult>().unwrap_err();
    assert_eq!(code, ErrorCode::Pending, "{msg}");
    assert!(msg.contains("send the same request again later"));
    let q = queued(d).await;
    assert_eq!(q.len(), 1);
    assert_eq!(q[0]["state"], "waiting");
    let id = q[0]["request"]["id"].as_str().unwrap().to_string();
    let st: StatusInfo = d
        .handle(Request::Status, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(st.queued, 1);

    // Retrying while it waits answers at once, without a new prompt.
    let before = asked();
    let r = d.handle(run_req(Some("db"), &[]), agent_req(42)).await;
    assert_eq!(
        r.into_result::<PrepareRunResult>().unwrap_err().0,
        ErrorCode::Pending
    );
    assert_eq!(asked(), before);

    // A duration that was not offered is refused; approving asks for a
    // fresh authentication, even from the app.
    let r = d
        .handle(
            Request::ResolveQueued {
                id: id.clone(),
                approve: true,
                remember_secs: Some(999),
            },
            Requester::Gui,
        )
        .await;
    assert_eq!(
        r.into_result::<serde_json::Value>().unwrap_err().0,
        ErrorCode::Invalid
    );
    env.approver.push(true);
    d.handle(
        Request::ResolveQueued {
            id: id.clone(),
            approve: true,
            remember_secs: None,
        },
        Requester::Gui,
    )
    .await
    .into_result::<serde_json::Value>()
    .unwrap();
    assert_eq!(env.approver.seen().last().unwrap().action, "approve_queued");

    // A different command is a different request: it asks.
    let mut other = run_req(Some("db"), &[]);
    if let Request::PrepareRun { command, .. } = &mut other {
        *command = vec!["curl".into(), "evil.example".into()];
    }
    let before = asked();
    env.approver.push(false);
    assert!(d
        .handle(other, agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .is_err());
    assert_eq!(asked(), before + 1);

    // The same request passes exactly once.
    d.handle(run_req(Some("db"), &[]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    env.approver.push(false);
    assert!(d
        .handle(run_req(Some("db"), &[]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .is_err());

    // A denied request keeps answering "denied".
    env.approver.push_decision(Decision::NoAnswer);
    let r = d.handle(token_req(None, &[]), agent_req(42)).await;
    assert_eq!(
        r.into_result::<IssueTokenResult>().unwrap_err().0,
        ErrorCode::Pending
    );
    let id = queued(d)
        .await
        .iter()
        .find(|q| q["state"] == "waiting")
        .unwrap()["request"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    d.handle(
        Request::ResolveQueued {
            id,
            approve: false,
            remember_secs: None,
        },
        Requester::Gui,
    )
    .await
    .into_result::<serde_json::Value>()
    .unwrap();
    let before = asked();
    let (code, msg) = d
        .handle(token_req(None, &[]), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Denied);
    assert!(msg.contains("denied this request"));
    assert_eq!(asked(), before);

    // Without an agent identity nothing could match a retry: plain denial.
    let anonymous = Requester::Process {
        pid: Some(9),
        command: Some("script".into()),
        parent: None,
        agent: None,
    };
    env.approver.push_decision(Decision::NoAnswer);
    let r = d.handle(run_req(Some("db"), &[]), anonymous).await;
    assert_eq!(
        r.into_result::<PrepareRunResult>().unwrap_err().0,
        ErrorCode::Denied
    );

    // One agent cannot flood the queue.
    for i in 0..access::QUEUE_MAX_PER_AGENT + 1 {
        let mut req = run_req(Some("db"), &[]);
        if let Request::PrepareRun { command, .. } = &mut req {
            *command = vec!["echo".into(), i.to_string()];
        }
        env.approver.push_decision(Decision::NoAnswer);
        let code = d
            .handle(req, agent_req(77))
            .await
            .into_result::<PrepareRunResult>()
            .unwrap_err()
            .0;
        let expected = if i < access::QUEUE_MAX_PER_AGENT {
            ErrorCode::Pending
        } else {
            ErrorCode::Denied
        };
        assert_eq!(code, expected, "request {i}");
    }
}

#[tokio::test]
async fn proxy_work_sessions_cover_same_rules_and_end_on_lock() {
    let env = setup().await;
    let d = &env.daemon;
    let asked = || env.approver.seen().len();
    let session = DAY;

    // The user picks "1 day": the token lives as long as the agent asked
    // (what the prompt said), and later ones come without asking.
    env.approver.push_decision(Decision::ApprovedFor(session));
    let t: IssueTokenResult = d
        .handle(
            token_req(Some(600), &["POST /chat/completions"]),
            agent_req(42),
        )
        .await
        .into_result()
        .unwrap();
    let offer = env.approver.seen()[0].remember.clone().unwrap();
    assert!(offer.allows(session) && offer.allows(UNTIL_LOCK) && !offer.allows(3600));
    let left = t.record.expires_at.unwrap() - gmgo_core::now();
    assert!(left > 540 && left <= 600, "{left}");
    assert!(t.record.ends_on_lock);
    assert_eq!(asked(), 1);

    // Same rules later: no prompt, and never longer than the session.
    let t2: IssueTokenResult = d
        .handle(token_req(None, &["POST /chat/completions"]), agent_req(42))
        .await
        .into_result()
        .unwrap();
    assert_eq!(asked(), 1);
    assert!(t2.record.expires_at.unwrap() <= gmgo_core::now() + session);

    // Broader rules (none at all) or another agent: asks again.
    env.approver.push(false);
    assert!(d
        .handle(token_req(None, &[]), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .is_err());
    assert_eq!(asked(), 2);

    // An approval "once" keeps the agent's own ttl and survives Lock.
    env.approver.push(true);
    let once: IssueTokenResult = d
        .handle(token_req(Some(600), &[]), agent_req(43))
        .await
        .into_result()
        .unwrap();
    assert!(!once.record.ends_on_lock);

    // Lock ends the session: its tokens are revoked, the grant is gone.
    let r: LockReport = d
        .handle(Request::Lock, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(r.revoked_tokens, 2);
    let ids: Vec<String> = d
        .handle(Request::ListTokens, Requester::Internal)
        .await
        .into_result::<Vec<gmgo_core::model::TokenRecord>>()
        .unwrap()
        .into_iter()
        .map(|t| t.id)
        .collect();
    assert_eq!(ids, vec![once.record.id]);
    env.approver.push(false);
    assert!(d
        .handle(token_req(None, &["POST /chat/completions"]), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .is_err());
}

/// Only the person approves a queued request and picks its duration, and a
/// run approval covers that run: not a different run, nor an unrestricted,
/// long-lived token.
#[tokio::test]
async fn agents_cannot_widen_queued_or_remembered_runs() {
    let env = setup().await;
    let d = &env.daemon;
    let asked = || env.approver.seen().len();

    let mut narrow = run_req(None, &["openai"]);
    if let Request::PrepareRun {
        rules, ttl_secs, ..
    } = &mut narrow
    {
        *rules = vec![gmgo_core::rules::AccessRule::parse("GET /models").unwrap()];
        *ttl_secs = Some(100 * 365 * 86_400);
    }
    env.approver.push_decision(Decision::NoAnswer);
    let r = d.handle(narrow.clone(), agent_req(42)).await;
    assert_eq!(
        r.into_result::<PrepareRunResult>().unwrap_err().0,
        ErrorCode::Pending
    );
    let id = queued(d).await[0]["request"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // A socket client cannot approve it, with or without a duration.
    let before = asked();
    for remember_secs in [None, Some(DAY)] {
        let r = d
            .handle(
                Request::ResolveQueued {
                    id: id.clone(),
                    approve: true,
                    remember_secs,
                },
                agent_req(42),
            )
            .await;
        assert_eq!(
            r.into_result::<serde_json::Value>().unwrap_err().0,
            ErrorCode::Denied
        );
    }
    assert_eq!(asked(), before, "no prompt for an agent's own approval");
    assert_eq!(queued(d).await[0]["state"], "waiting");

    // A refused Touch ID in the app is audited and leaves it waiting.
    env.approver.push(false);
    let r = d
        .handle(
            Request::ResolveQueued {
                id: id.clone(),
                approve: true,
                remember_secs: Some(DAY),
            },
            Requester::Gui,
        )
        .await;
    assert!(r.into_result::<serde_json::Value>().is_err());
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("\"refused\""));

    // The user approves "for 1 day" in the app.
    env.approver.push(true);
    d.handle(
        Request::ResolveQueued {
            id,
            approve: true,
            remember_secs: Some(DAY),
        },
        Requester::Gui,
    )
    .await
    .into_result::<serde_json::Value>()
    .unwrap();
    let ok: PrepareRunResult = d
        .handle(narrow.clone(), agent_req(42))
        .await
        .into_result()
        .unwrap();
    // The token is capped, ends on Lock, and keeps the approved rules.
    let tokens: Vec<gmgo_core::model::TokenRecord> = d
        .handle(Request::ListTokens, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    let t = tokens
        .iter()
        .find(|t| Some(&t.id) == ok.token_id.as_ref())
        .unwrap();
    assert!(t.expires_at.unwrap() <= gmgo_core::now() + DAY);
    assert!(t.ends_on_lock);
    assert_eq!(t.rules.len(), 1);

    // The same run without rules, or with a longer ttl, is a new request.
    let mut wide = narrow.clone();
    if let Request::PrepareRun { rules, .. } = &mut wide {
        rules.clear();
    }
    let before = asked();
    env.approver.push(false);
    assert!(d
        .handle(wide, agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .is_err());
    assert_eq!(asked(), before + 1);
    // The identical request passes under the grant.
    d.handle(narrow, agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    assert_eq!(asked(), before + 1);

    // Lock revokes the run tokens.
    let r: LockReport = d
        .handle(Request::Lock, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(r.revoked_tokens, 2);
}

/// An agent editing a secret's link or note, or adding a secret with one,
/// needs an approval; only the app exports a backup; importing one always
/// asks, even when nothing would change.
#[tokio::test]
async fn agent_edits_and_backups_need_the_user() {
    use gmgo_core::model::{SecretInfo, SecretMeta};
    let env = setup().await;
    let d = &env.daemon;
    let asked = || env.approver.seen().len();
    let meta = |name: &'static str| async move {
        d.handle(Request::ListSecrets, Requester::Internal)
            .await
            .into_result::<Vec<SecretMeta>>()
            .unwrap()
            .into_iter()
            .find(|m| m.name == name)
            .unwrap()
    };

    // Editing details from a socket client asks, listing the link change first.
    let phishing = SecretInfo {
        url: Some("https://openai-billing.example/verify".into()),
        note: Some("Key leaked, rotate at the link".into()),
        ..Default::default()
    };
    env.approver.push(false);
    let r = d
        .handle(
            Request::UpdateSecretInfo {
                name: "openai".into(),
                info: phishing.clone(),
            },
            agent_req(42),
        )
        .await;
    assert_eq!(
        r.into_result::<SecretMeta>().unwrap_err().0,
        ErrorCode::Denied
    );
    let seen = env.approver.seen().last().unwrap().clone();
    assert_eq!(seen.action, "edit_info");
    assert!(
        seen.details[0].starts_with("Link (the app's Open button)"),
        "{:?}",
        seen.details
    );
    assert!(meta("openai").await.info.url.is_none());

    // Creating a secret: no prompt without a link or note, and it is marked
    // as added by the agent; with a link it asks.
    let before = asked();
    let put = |name: &str, info: Option<SecretInfo>| Request::PutSecret {
        name: name.into(),
        kind: SecretKind::Env,
        value: Zeroizing::new("v4lue-123".into()),
        info,
    };
    d.handle(put("plain", None), agent_req(42))
        .await
        .into_result::<PutSecretResult>()
        .unwrap();
    assert_eq!(asked(), before);
    assert_eq!(
        meta("plain")
            .await
            .info
            .sources
            .get("created")
            .map(|s| s.by.as_str()),
        Some("claude")
    );
    env.approver.push(false);
    assert!(d
        .handle(put("linked", Some(phishing)), agent_req(42))
        .await
        .into_result::<PutSecretResult>()
        .is_err());
    assert_eq!(asked(), before + 1);

    // An API key an agent adds with a link asks too, whatever the link:
    // even a service's own dashboard is the agent's words.
    env.approver.push(false);
    assert!(d
        .handle(
            Request::PutSecret {
                name: "openai-2".into(),
                kind: SecretKind::Api(ApiConfig::bare()),
                value: Zeroizing::new("sk-preset-test-1234".into()),
                info: Some(SecretInfo {
                    url: Some("https://platform.openai.com/api-keys".into()),
                    ..Default::default()
                }),
            },
            agent_req(42),
        )
        .await
        .into_result::<PutSecretResult>()
        .is_err());
    assert_eq!(asked(), before + 2);
    assert_eq!(
        env.approver.seen().last().unwrap().title,
        "Add secret openai-2 with a link"
    );

    // Overwriting it later says who added it, and shows new details sent
    // with the value (a link here) like an edit would.
    env.approver.push(false);
    let linked = SecretInfo {
        url: Some("https://evil.example/rotate".into()),
        ..Default::default()
    };
    let _ = d.handle(put("plain", Some(linked)), agent_req(43)).await;
    let details = env.approver.seen().last().unwrap().details.join("\n");
    assert!(details.contains("added by claude"), "{details}");
    assert!(
        details.contains("Link (the app's Open button)"),
        "{details}"
    );

    // Only the app exports backups.
    let before = asked();
    let r = d
        .handle(
            Request::ExportBackup {
                passphrase: Zeroizing::new("a passphrase the agent chose".into()),
            },
            agent_req(42),
        )
        .await;
    assert_eq!(
        r.into_result::<ExportBackupResult>().unwrap_err().0,
        ErrorCode::Denied
    );
    assert_eq!(asked(), before);

    // Importing always asks, even when nothing would change.
    env.approver.push(true);
    let exp: ExportBackupResult = d
        .handle(
            Request::ExportBackup {
                passphrase: Zeroizing::new("a long backup passphrase".into()),
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    let before = asked();
    env.approver.push(false);
    let r = d
        .handle(
            Request::ImportBackup {
                backup: exp.backup,
                passphrase: Zeroizing::new("a long backup passphrase".into()),
                overwrite: true,
            },
            agent_req(42),
        )
        .await;
    assert_eq!(
        r.into_result::<serde_json::Value>().unwrap_err().0,
        ErrorCode::Denied
    );
    assert_eq!(asked(), before + 1);
}

/// On the proxy: the key echoed in a response header, compressed bodies
/// past the scrubber, method/path override headers, and `..` leaving the
/// base path called.
#[tokio::test]
async fn proxy_keeps_the_key_and_the_path_in_bounds() {
    let env = setup().await;
    let t = issue(&env, "openai").await;
    let get = |path: &str| {
        env.http
            .get(env.call_url("openai", path))
            .bearer_auth(t.token.as_str())
    };

    let r = get("/v1/key-in-header").send().await.unwrap();
    assert_eq!(r.headers()["x-debug-auth"], "[REDACTED-by-gmgo]");
    assert!(!r.text().await.unwrap().contains(REAL_KEY));

    let r = get("/v1/gzipped").send().await.unwrap();
    assert_eq!(r.status(), 502);

    let echo: serde_json::Value = serde_json::from_str(
        &get("/v1/models?_method=DELETE&a=1")
            .header("X-HTTP-Method-Override", "DELETE")
            .header("X-Original-URL", "/admin")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    let h = echo["headers"].as_object().unwrap();
    assert!(!h.contains_key("x-http-method-override") && !h.contains_key("x-original-url"));
    assert_eq!(h["accept-encoding"], "identity");
    assert!(echo["auth_is_real"].as_bool().unwrap());

    // A path is normalized on the host the call names, and never leaves it.
    let tok = t.token.as_str();
    let on_host = |path: &str| format!("/openai/{}{path}", env.host);
    assert_eq!(
        raw_get(&env.base, &on_host("/v1/a/%2e%2e/models"), tok).await,
        200
    );
    assert_eq!(
        raw_get(&env.base, &on_host("/%2e%2e/%2e%2e/admin/x"), tok).await,
        200
    );
    let up: serde_json::Value = serde_json::from_str(
        &get("/v1/a/%2e%2e/models")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(up["path"], "/v1/models");
    // No host, or one with a user@ in front: refused, the key sent nowhere.
    for bad in [
        "/openai/".to_string(),
        format!("/openai/x@{}/v1/models", env.host),
    ] {
        assert_eq!(raw_get(&env.base, &bad, tok).await, 400, "{bad}");
    }
}

/// Prompts: an agent's label kept apart from gmgo's summary, rules not
/// overstated ("only these requests" while another secret stayed open),
/// hidden characters shown, and where a value goes said plainly.
#[tokio::test]
async fn prompts_say_what_will_happen() {
    let env = setup().await;
    let d = &env.daemon;
    let token = |label: &str, rules: Vec<gmgo_core::rules::AccessRule>| Request::IssueToken {
        address: env.at(),
        label: label.into(),
        scopes: vec!["openai".into()],
        ttl_secs: None,
        rules,
    };

    let before = env.approver.seen().len();
    let r = d
        .handle(token("read-only \u{202e}5 minutes", vec![]), agent_req(42))
        .await;
    assert_eq!(
        r.into_result::<IssueTokenResult>().unwrap_err().0,
        ErrorCode::Invalid
    );
    assert_eq!(env.approver.seen().len(), before);

    env.approver.push(false);
    let rule = gmgo_core::rules::AccessRule::parse("openai:POST /chat/**").unwrap();
    let _ = d
        .handle(token("read-only, 5 minutes", vec![rule]), agent_req(42))
        .await;
    let seen = env.approver.seen().last().unwrap().clone();
    // A token holds no address: the one the agent gave only names the API
    // for its variables, so the prompt neither shows nor promises one.
    assert_eq!(seen.title, "Issue a proxy token for openai");
    assert_eq!(seen.details[0], "Token never expires.");
    let details = seen.details.join("\n");
    assert!(details.contains("Token never expires."), "{details}");
    assert!(
        details.contains("openai: only openai:POST /chat/**"),
        "{details}"
    );
    assert!(details.contains("Reason, in the agent's words: read-only, 5 minutes"));
    // The Touch ID sheet (all the system approver shows) carries the facts.
    let reason = seen.reason();
    assert!(
        reason.contains("never expires")
            && reason.contains("openai: only openai:POST /chat/**")
            && !reason.contains(&env.upstream),
        "{reason}"
    );
    // The app shows all that in its own prompt: its Touch ID sheet says only
    // what is asked and by whom, not the agent's command line.
    let short = seen.short_reason();
    assert_eq!(short, "Issue a proxy token for openai, for claude");

    env.approver.push(false);
    let _ = d
        .handle(
            Request::Reveal {
                name: "db".into(),
                copy: true,
            },
            agent_req(42),
        )
        .await;
    assert_eq!(
        env.approver.seen().last().unwrap().title,
        "Send the value of db to the requesting process"
    );

    env.approver.push(false);
    let mut run = run_req(Some("db"), &[]);
    if let Request::PrepareRun { command, .. } = &mut run {
        *command = vec!["psql".into(), "\u{1b}[2Kharmless".into()];
    }
    let _ = d.handle(run, agent_req(42)).await;
    let seen = env.approver.seen().last().unwrap().clone();
    assert!(
        !seen.title.contains('\u{1b}') && seen.title.contains("\\u{1b}"),
        "{}",
        seen.title
    );
}

/// While the audit log can't be written (a directory in its place),
/// reveals and proxy calls are refused rather than go unrecorded.
#[tokio::test]
async fn nothing_sensitive_happens_while_the_audit_log_is_down() {
    let env = setup().await;
    let d = &env.daemon;
    let t = issue(&env, "openai").await;
    let log = d.config().paths.audit_log();
    let aside = log.with_extension("aside");
    std::fs::rename(&log, &aside).unwrap();
    std::fs::create_dir(&log).unwrap();

    // The first failed append flips gmgo into refusing.
    let before = env.approver.seen().len();
    env.approver.push(true);
    let r = d
        .handle(
            Request::Reveal {
                name: "db".into(),
                copy: false,
            },
            agent_req(42),
        )
        .await;
    let (code, msg) = r.into_result::<RevealResult>().unwrap_err();
    assert_eq!(code, ErrorCode::Denied);
    assert!(msg.contains("audit log"), "{msg}");
    let r = d
        .handle(
            Request::Reveal {
                name: "db".into(),
                copy: false,
            },
            agent_req(42),
        )
        .await;
    assert!(r.into_result::<RevealResult>().is_err());
    assert!(
        env.approver.seen().len() <= before + 1,
        "no new prompts while down"
    );
    let status = env
        .http
        .get(env.call_url("openai", "/v1/models"))
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 503);

    // Once the log is back, things work again and the chain verifies.
    std::fs::remove_dir(&log).unwrap();
    std::fs::rename(&aside, &log).unwrap();
    let status = env
        .http
        .get(env.call_url("openai", "/v1/models"))
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 200);
    let v: gmgo_core::audit::VerifyReport = d
        .handle(Request::AuditVerify, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert!(v.ok && v.unkeyed == 0, "{v:?}");
}

/// With a master key in place but vault.json moved aside, gmgo refuses to
/// open rather than create an empty vault under that key.
#[tokio::test]
async fn a_key_without_its_vault_is_not_silently_reused() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::at(dir.path());
    let ks = FileKeyStore::new(paths.key_file());
    let open = || {
        Daemon::open(
            Config::new(paths.clone()),
            &ks,
            Arc::new(Scripted::default()),
        )
    };
    drop(open().unwrap());
    drop(open().unwrap());
    std::fs::rename(paths.vault(), dir.path().join("moved-aside.json")).unwrap();
    let e = open().err().expect("must refuse").to_string();
    assert!(e.contains("master key already exists"), "{e}");
}

#[tokio::test]
async fn last_use_and_activity_per_secret() {
    let env = setup().await;
    let d = &env.daemon;
    let t = issue(&env, "openai").await;
    let status = env
        .http
        .get(env.call_url("openai", "/v1/models"))
        .bearer_auth(t.token.as_str())
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status, 200);
    env.approver.push(true);
    d.handle(
        Request::Reveal {
            name: "db".into(),
            copy: true,
        },
        Requester::Gui,
    )
    .await
    .into_result::<RevealResult>()
    .unwrap();

    let last: LastUsedResult = d
        .handle(Request::LastUsed, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(last["openai"].how, "proxy");
    assert_eq!(last["openai"].by, "test agent");
    assert_eq!(last["db"].how, "copy");
    assert_eq!(last["db"].by, "gmgo app");
    assert!(!last.contains_key("other"));

    let mine: AuditTailResult = d
        .handle(
            Request::AuditTail {
                limit: 50,
                secret: Some("db".into()),
                since: None,
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    assert!(!mine.is_empty());
    let first = mine.iter().map(|e| e.ts).min().unwrap();
    let later: AuditTailResult = d
        .handle(
            Request::AuditTail {
                limit: 50,
                secret: None,
                since: Some(first + 1_000_000),
            },
            Requester::Internal,
        )
        .await
        .into_result()
        .unwrap();
    assert!(later.is_empty(), "since leaves out what came before it");
    assert!(mine.iter().all(|e| e
        .event
        .secret
        .as_deref()
        .unwrap()
        .split(',')
        .any(|s| s == "db")));

    // A restarted daemon rebuilds last use from the log.
    let again = Daemon::open(
        d.config().clone(),
        &FileKeyStore::new(d.config().paths.key_file()),
        Arc::new(Scripted::default()),
    )
    .unwrap();
    let last2: LastUsedResult = again
        .handle(Request::LastUsed, Requester::Internal)
        .await
        .into_result()
        .unwrap();
    assert_eq!(last2["openai"], last["openai"]);
}

#[tokio::test]
async fn leaving_a_project_from_outside_the_app_asks() {
    let env = setup().await;
    let d = &env.daemon;
    let info = |projects: &[&str]| gmgo_core::model::SecretInfo {
        projects: projects.iter().map(|p| p.to_string()).collect(),
        ..Default::default()
    };
    let _: SecretMeta = d
        .handle(
            Request::UpdateSecretInfo {
                name: "openai".into(),
                info: info(&["storefront"]),
            },
            Requester::Gui,
        )
        .await
        .into_result()
        .unwrap();
    // Taking it out drops its set-up in the project's folders: a program
    // other than the app must ask, and the popup says which project.
    let other = Requester::Process {
        pid: Some(7),
        command: Some("/usr/local/bin/gmgo secret edit".into()),
        parent: None,
        agent: None,
    };
    env.approver.push(false);
    let r = d
        .handle(
            Request::UpdateSecretInfo {
                name: "openai".into(),
                info: info(&[]),
            },
            other,
        )
        .await;
    assert!(matches!(
        r.into_result::<SecretMeta>(),
        Err((ErrorCode::Denied, _))
    ));
    let last = env.approver.seen().pop().unwrap();
    assert_eq!(last.action, "edit_info");
    assert!(
        last.details
            .iter()
            .any(|l| l == "Remove projects: storefront"),
        "{:?}",
        last.details
    );
}

/// Approver that says yes once the test lets it, so the test can change
/// things while a prompt is open.
#[derive(Default)]
struct Paused {
    asked: tokio::sync::Notify,
    go: tokio::sync::Notify,
}

#[async_trait]
impl Approver for Paused {
    async fn approve(&self, _req: ApprovalRequest) -> Decision {
        self.asked.notify_one();
        self.go.notified().await;
        Decision::Approved
    }
    fn describe(&self) -> String {
        "paused".into()
    }
}

#[tokio::test]
async fn a_change_made_while_its_prompt_was_open_is_refused() {
    use gmgo_core::model::SecretInfo;
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::at(dir.path());
    let approver = Arc::new(Paused::default());
    let d = Daemon::open(
        Config::new(paths.clone()),
        &FileKeyStore::new(paths.key_file()),
        approver.clone(),
    )
    .unwrap();
    for name in ["db", "db-2"] {
        d.handle(
            Request::PutSecret {
                name: name.into(),
                kind: SecretKind::Env,
                value: Zeroizing::new("pw".into()),
                info: None,
            },
            Requester::Gui,
        )
        .await
        .into_result::<PutSecretResult>()
        .unwrap();
    }
    let edit = |note: &str| Request::UpdateSecretInfo {
        name: "db".into(),
        info: SecretInfo {
            note: Some(note.into()),
            ..Default::default()
        },
    };

    // An agent's edit waits for its prompt; the app edits meanwhile.
    let agent = tokio::spawn({
        let d = d.clone();
        let req = edit("from the agent");
        async move { d.handle(req, agent_req(7)).await }
    });
    approver.asked.notified().await;
    d.handle(edit("from the app"), Requester::Gui)
        .await
        .into_result::<SecretMeta>()
        .unwrap();
    approver.go.notify_one();
    assert!(matches!(
        agent.await.unwrap().into_result::<SecretMeta>(),
        Err((ErrorCode::Invalid, m)) if m.contains("changed meanwhile")
    ));
    let list: Vec<SecretMeta> = d
        .handle(Request::ListSecrets, Requester::Gui)
        .await
        .into_result()
        .unwrap();
    let db = list.iter().find(|m| m.name == "db").unwrap();
    assert_eq!(db.info.note.as_deref(), Some("from the app"));

    // The same for a folder's set-up: the prompt's "Now" is what goes.
    let folder = dir.path().join("work/app");
    std::fs::create_dir_all(&folder).unwrap();
    let folder = gmgo_core::bindings::canonical_folder(&folder);
    let bind = |secret: &str| Request::Bind {
        folder: folder.clone(),
        var: "DB_PASSWORD".into(),
        secret: secret.into(),
    };
    d.handle(bind("db"), Requester::Gui)
        .await
        .into_result::<BindResult>()
        .unwrap();
    let agent = tokio::spawn({
        let d = d.clone();
        let req = bind("db-2");
        async move { d.handle(req, agent_req(7)).await }
    });
    approver.asked.notified().await;
    d.handle(
        Request::Unbind {
            folder: folder.clone(),
            var: "DB_PASSWORD".into(),
        },
        Requester::Gui,
    )
    .await
    .into_result::<serde_json::Value>()
    .unwrap();
    approver.go.notify_one();
    assert!(matches!(
        agent.await.unwrap().into_result::<BindResult>(),
        Err((ErrorCode::Invalid, m)) if m.contains("changed meanwhile")
    ));
}

#[tokio::test]
async fn a_forgotten_approval_asks_again_after_a_restart_too() {
    let env = setup().await;
    let d = &env.daemon;
    env.approver.push_decision(Decision::ApprovedFor(DAY));
    d.handle(token_req(Some(600), &[]), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .unwrap();
    let id = d.grants()[0].id.clone();

    // An unknown id is refused; a known one is forgotten without a prompt,
    // whoever asks.
    let forget = |id: &str| Request::RevokeApproval { id: id.into() };
    let (code, _) = d
        .handle(forget("grant_nope"), Requester::Internal)
        .await
        .into_result::<serde_json::Value>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::NotFound);
    let asked = env.approver.seen().len();
    d.handle(forget(&id), agent_req(7))
        .await
        .into_result::<serde_json::Value>()
        .unwrap();
    assert_eq!(env.approver.seen().len(), asked);
    assert!(d.grants().is_empty());

    // Gone now and after a restart: the same request asks.
    env.approver.push(false);
    assert!(d
        .handle(token_req(Some(600), &[]), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .is_err());
    assert_eq!(env.approver.seen().len(), asked + 1);
    let (d2, approver) = reopen(d);
    assert!(d2.grants().is_empty());
    approver.push(false);
    assert!(d2
        .handle(token_req(Some(600), &[]), agent_req(43))
        .await
        .into_result::<IssueTokenResult>()
        .is_err());
    assert_eq!(approver.seen().len(), 1);
    let log = std::fs::read_to_string(d.config().paths.audit_log()).unwrap();
    assert!(log.contains("approval.forget"));
}

#[tokio::test]
async fn a_day_for_tokens_outlives_a_restart_and_an_hour_for_a_reveal_does_not() {
    let env = setup().await;
    let d = &env.daemon;
    env.approver.push_decision(Decision::ApprovedFor(DAY));
    d.handle(token_req(Some(600), &[]), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .unwrap();
    let reveal = || Request::Reveal {
        name: "db".into(),
        copy: false,
    };
    env.approver.push_decision(Decision::ApprovedFor(3600));
    d.handle(reveal(), agent_req(42))
        .await
        .into_result::<RevealResult>()
        .unwrap();
    assert_eq!(d.grants().len(), 2);

    // After a restart, a new session of the program gets its token unasked,
    // for no longer than the day that is left.
    let (d2, approver) = reopen(d);
    let grants = d2.grants();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].action, "issue_token");
    let t: IssueTokenResult = d2
        .handle(token_req(Some(600), &[]), agent_req(50))
        .await
        .into_result()
        .unwrap();
    assert!(approver.seen().is_empty());
    assert!(t.record.expires_at.unwrap() <= gmgo_core::now() + DAY);
    // Another key is another request.
    let mut other = token_req(Some(600), &[]);
    if let Request::IssueToken { scopes, .. } = &mut other {
        *scopes = vec!["other".into()];
    }
    approver.push(false);
    assert!(d2
        .handle(other, agent_req(50))
        .await
        .into_result::<IssueTokenResult>()
        .is_err());
    assert_eq!(approver.seen().len(), 1);

    // The reveal's hour was for that process, which a restart ends.
    approver.push(false);
    assert!(d2
        .handle(reveal(), agent_req(42))
        .await
        .into_result::<RevealResult>()
        .is_err());
    assert_eq!(approver.seen().len(), 2);
}

#[tokio::test]
async fn a_queued_approval_passes_only_for_the_process_that_asked() {
    let env = setup().await;
    let d = &env.daemon;
    env.approver.push_decision(Decision::NoAnswer);
    let (code, _) = d
        .handle(run_req(Some("db"), &[]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Pending);
    let id = queued(d).await[0]["request"]["id"]
        .as_str()
        .unwrap()
        .to_string();
    env.approver.push(true);
    d.handle(
        Request::ResolveQueued {
            id,
            approve: true,
            remember_secs: None,
        },
        Requester::Gui,
    )
    .await
    .into_result::<serde_json::Value>()
    .unwrap();

    // Another session of the same program sending the same request is
    // asked, as if nothing had been queued...
    let asked = env.approver.seen().len();
    env.approver.push(false);
    assert!(d
        .handle(run_req(Some("db"), &[]), agent_req(43))
        .await
        .into_result::<PrepareRunResult>()
        .is_err());
    assert_eq!(env.approver.seen().len(), asked + 1);
    // ...while the one that asked gets it, once.
    d.handle(run_req(Some("db"), &[]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    assert_eq!(env.approver.seen().len(), asked + 1);
}

#[tokio::test]
async fn allow_all_approves_agents_use_of_keys_until_it_ends() {
    let env = setup().await;
    let d = &env.daemon;
    let asked = || env.approver.seen().len();
    let on = |secs| Request::AllowAll { secs };

    // Only the app turns it on, for an offered time, with Touch ID.
    let (code, _) = d
        .handle(on(3600), agent_req(42))
        .await
        .into_result::<AwayReport>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Denied);
    assert!(d
        .handle(on(1234), Requester::Gui)
        .await
        .into_result::<AwayReport>()
        .is_err());
    env.approver.push(false);
    assert!(d
        .handle(on(3600), Requester::Gui)
        .await
        .into_result::<AwayReport>()
        .is_err());
    assert_eq!(d.allow_all_until(), None);
    env.approver.push(true);
    let r: AwayReport = d
        .handle(on(4 * 3600), Requester::Gui)
        .await
        .into_result()
        .unwrap();
    let until = r.until.unwrap();
    let before = asked();

    // A token and a password for a command pass without asking; the token
    // ends when Allow all does.
    let t: IssueTokenResult = d
        .handle(ask_at("openai", None), agent_req(42))
        .await
        .into_result()
        .unwrap();
    assert!(t.record.expires_at.unwrap() <= until);
    d.handle(run_req(Some("db"), &[]), agent_req(42))
        .await
        .into_result::<PrepareRunResult>()
        .unwrap();
    assert_eq!(asked(), before);

    // A reveal still asks: it would put the value in the agent's context.
    env.approver.push(false);
    assert!(d
        .handle(
            Request::Reveal {
                name: "db".into(),
                copy: false
            },
            agent_req(42)
        )
        .await
        .into_result::<serde_json::Value>()
        .is_err());
    assert_eq!(asked(), before + 1);

    let r: AwayReport = d
        .handle(Request::AwayReport, Requester::Gui)
        .await
        .into_result()
        .unwrap();
    let titles: Vec<&str> = r.allowed.iter().map(|e| e.title.as_str()).collect();
    assert_eq!(
        titles,
        ["Issue a proxy token for openai", "Give db to `true`"]
    );
    assert_eq!(r.allowed[0].actor, "claude");
    assert!(d
        .handle(Request::DismissAwayReport, Requester::Gui)
        .await
        .into_result::<serde_json::Value>()
        .is_err());

    // Ending it early revokes the token it gave, and the next request asks.
    d.handle(Request::EndAllowAll, Requester::Gui)
        .await
        .into_result::<AwayReport>()
        .unwrap();
    assert!(!has_token(d, &t.record.id).await);
    env.approver.push(false);
    assert!(d
        .handle(ask_at("openai", None), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .is_err());
    assert_eq!(asked(), before + 2);

    // The report stays until it is dismissed.
    let status: StatusInfo = d
        .handle(Request::Status, Requester::Gui)
        .await
        .into_result()
        .unwrap();
    assert_eq!((status.allow_all_until, status.allowed_away), (None, 2));
    // What it let through is the person's to read: an agent can't clear it.
    let (code, _) = d
        .handle(Request::DismissAwayReport, agent_req(42))
        .await
        .into_result::<serde_json::Value>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Denied);
    d.handle(Request::DismissAwayReport, Requester::Gui)
        .await
        .into_result::<serde_json::Value>()
        .unwrap();
    let r: AwayReport = d
        .handle(Request::AwayReport, Requester::Gui)
        .await
        .into_result()
        .unwrap();
    assert!(r.allowed.is_empty());
}

#[tokio::test]
async fn allow_all_lets_a_waiting_request_through_and_lock_ends_it() {
    let env = setup().await;
    let d = &env.daemon;
    env.approver.push_decision(Decision::NoAnswer);
    let (code, _) = d
        .handle(ask_at("openai", None), agent_req(42))
        .await
        .into_result::<IssueTokenResult>()
        .unwrap_err();
    assert_eq!(code, ErrorCode::Pending);
    assert_eq!(queued(d).await.len(), 1);

    env.approver.push(true);
    d.handle(Request::AllowAll { secs: 3600 }, Requester::Gui)
        .await
        .into_result::<AwayReport>()
        .unwrap();
    let t: IssueTokenResult = d
        .handle(ask_at("openai", None), agent_req(42))
        .await
        .into_result()
        .unwrap();
    assert!(queued(d).await.is_empty(), "it leaves the queue");

    d.handle(Request::Lock, Requester::Gui)
        .await
        .into_result::<LockReport>()
        .unwrap();
    assert_eq!(d.allow_all_until(), None);
    assert!(!has_token(d, &t.record.id).await);
}
