//! The credential-swapping reverse proxy.
//!
//! ```text
//! agent ──(gmgo_ token)──▶ 127.0.0.1:7171/openai/api.openai.com/v1/chat/completions
//!                             │ 1. find & remove the gmgo_ token
//!                             │ 2. token valid, not expired, scope ∋ "openai"?
//!                             │ 3. set `authorization: Bearer sk-…` (real key)
//!                             ▼
//!                          https://api.openai.com/v1/chat/completions
//! ```
//!
//! A key has no address: each call names the host it goes to, after the
//! key's name.
//!
//! Responses are streamed back (SSE works) with the real key scrubbed out.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use gmgo_core::audit::AuditEvent;
use gmgo_core::model::{ApiConfig, SecretKind};
use gmgo_core::rules::AccessRule;
use gmgo_core::vault::{looks_like_token, TokenError, TOKEN_LEN, TOKEN_PREFIX};
use zeroize::Zeroizing;

use crate::scrub::scrub_stream;
use crate::state::Daemon;
use crate::text::clip;

/// Request bodies are buffered (so upstreams get a Content-Length); cap them.
pub const MAX_BODY: usize = 64 * 1024 * 1024;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

pub fn router(d: Arc<Daemon>) -> Router {
    Router::new().fallback(handle).with_state(d)
}

pub async fn serve(
    d: Arc<Daemon>,
    listener: tokio::net::TcpListener,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) {
    if let Err(e) = axum::serve(listener, router(d))
        .with_graceful_shutdown(shutdown)
        .await
    {
        tracing::error!("proxy stopped: {e}");
    }
}

fn gmgo_error(status: StatusCode, msg: impl Into<String>) -> Response {
    let body = serde_json::json!({ "error": { "type": "gmgo_error", "message": msg.into() } });
    (status, axum::Json(body)).into_response()
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

/// First `gmgo_…` token inside `s`, with word boundaries on both sides.
pub fn find_token(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    let mut from = 0;
    while let Some(off) = s[from..].find(TOKEN_PREFIX) {
        let i = from + off;
        let end = i + TOKEN_LEN;
        let left_ok = i == 0 || !is_token_char(bytes[i - 1]);
        let right_ok = end == bytes.len() || (end < bytes.len() && !is_token_char(bytes[end]));
        // `get`: `end` may fall inside a character that follows the token.
        if let Some(t) = s
            .get(i..end)
            .filter(|t| left_ok && right_ok && looks_like_token(t))
        {
            return Some(t);
        }
        from = i + 1;
    }
    None
}

/// Remove every header / query parameter that carries a gmgo token and
/// return the token plus the cleaned query string.
pub fn extract_token(
    headers: &mut HeaderMap,
    query: Option<&str>,
) -> (Option<String>, Option<String>) {
    let mut token = None;
    let mut carriers: Vec<HeaderName> = vec![];
    for (name, value) in headers.iter() {
        if let Some(t) = value.to_str().ok().and_then(find_token) {
            token.get_or_insert_with(|| t.to_string());
            carriers.push(name.clone());
        }
    }
    for n in carriers {
        headers.remove(n);
    }
    let query = query.map(|q| {
        q.split('&')
            .filter(|pair| {
                let v = pair.split_once('=').map(|(_, v)| v).unwrap_or("");
                match find_token(v) {
                    Some(t) => {
                        token.get_or_insert_with(|| t.to_string());
                        false
                    }
                    None => true,
                }
            })
            .collect::<Vec<_>>()
            .join("&")
    });
    (token, query.filter(|q| !q.is_empty()))
}

fn host_is_local(headers: &HeaderMap) -> bool {
    // Defence against DNS rebinding from a browser tab: only accept requests
    // addressed to a loopback name.
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else {
        // HTTP/1.0, or HTTP/2, which carries :authority instead. A browser
        // speaks HTTP/1.1 to a plain-HTTP address, so it always sends Host.
        return true;
    };
    let h = host
        .rsplit_once(':')
        .map(|(h, p)| {
            if p.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                host
            }
        })
        .unwrap_or(host);
    matches!(h, "127.0.0.1" | "localhost" | "[::1]" | "::1")
}

/// A request header naming the header the API reads its key from
/// (`x-api-key`), for an API gmgo doesn't know. Never forwarded.
const KEY_HEADER: &str = "x-gmgo-key-header";

/// Request headers that let some servers change the method or path after
/// the request line was checked. Never forwarded.
const OVERRIDE_HEADERS: &[&str] = &[
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
    "x-original-url",
    "x-rewrite-url",
    "x-original-method",
];

async fn handle(State(d): State<Arc<Daemon>>, req: Request<Body>) -> Response {
    let (mut parts, body) = req.into_parts();

    if !host_is_local(&parts.headers) {
        return gmgo_error(
            StatusCode::FORBIDDEN,
            "gmgo proxy only accepts requests to 127.0.0.1 / localhost",
        );
    }
    // The address the client reached gmgo at, for links pointed back here.
    let own_host = parts
        .headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned)
        .unwrap_or_else(|| d.proxy_url().trim_start_matches("http://").to_owned());

    let path = parts.uri.path().to_string();
    let trimmed = path.trim_start_matches('/');
    let (service, rest) = match trimmed.split_once('/') {
        Some((s, r)) => (s.to_string(), format!("/{r}")),
        None => (trimmed.to_string(), String::new()),
    };
    if service.is_empty() {
        let names: Vec<String> = d
            .vault()
            .list_secrets()
            .into_iter()
            .filter(|m| matches!(m.kind, SecretKind::Api(_)))
            .map(|m| m.name)
            .collect();
        let body = serde_json::json!({ "gmgo": env!("CARGO_PKG_VERSION"), "services": names });
        return axum::Json(body).into_response();
    }

    // Nothing goes through unrecorded: while the audit log cannot be
    // written, refuse (and retry the log, so this clears once it works).
    if !d.audit_ok() && !d.audit(AuditEvent::new("audit", "check").detail("proxy request")) {
        return gmgo_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "gmgo's audit log cannot be written; requests are refused until it can",
        );
    }
    let (token, query) = extract_token(&mut parts.headers, parts.uri.query());
    let Some(token) = token else {
        // Anything (a web page too) can send these: keep the audit entry small.
        d.audit(
            AuditEvent::new("proxy", "denied")
                .secret(clip(&service, 64))
                .detail(format!("{} {}: no token", parts.method, clip(&rest, 120))),
        );
        return gmgo_error(
            StatusCode::UNAUTHORIZED,
            "missing gmgo credential token (send it where the API key would go, e.g. Authorization: Bearer gmgo_…)",
        );
    };

    let granted = match authorize(&d, &token, &service, &parts.method, &rest) {
        Ok(g) => g,
        Err(r) => return *r,
    };
    // The agent calls the name it asked for; a key the person swapped in
    // answers to it. From here on, the key given.
    let asked = service;
    let service = granted.secret.clone();
    let (host, rest) = match call_address(&d, &service, &rest, &mut parts.headers) {
        Ok(x) => x,
        Err(r) => return *r,
    };
    let cfg = host.config;

    let (mut url, base, rel) = match upstream_url(&cfg, &rest, query.as_deref()) {
        Ok(u) => u,
        Err(UrlError::Invalid) => {
            return gmgo_error(StatusCode::BAD_REQUEST, "invalid request path")
        }
        Err(UrlError::LeavesBase) => {
            return gmgo_error(StatusCode::FORBIDDEN, "the path leaves the host it names")
        }
    };
    if let Err(r) = check_rules(&d, &granted, &service, &parts.method, &mut url, &base, &rel) {
        return *r;
    }
    let Granted {
        token_id,
        token_label,
        value,
        ..
    } = granted;
    let shown_host = host.name;
    let headers = match outgoing_headers(&parts.headers, &cfg, &value) {
        Ok(h) => h,
        Err(r) => return *r,
    };

    let body = match axum::body::to_bytes(body, MAX_BODY).await {
        Ok(b) => b,
        Err(_) => {
            return gmgo_error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large for gmgo proxy (64 MiB max)",
            )
        }
    };

    let detail = format!("{} {shown_host}{rel}", parts.method);
    let upstream = d
        .http
        .request(parts.method.clone(), url)
        .headers(headers)
        .body(body)
        .send()
        .await;
    let resp = match upstream {
        Ok(r) => r,
        Err(e) => {
            d.audit(
                AuditEvent::new("proxy", "error")
                    .secret(&service)
                    .token(&token_id)
                    .actor(&token_label)
                    // reqwest's message holds the URL, query string included.
                    .detail(format!("{detail}: {}", without_url(&e))),
            );
            return gmgo_error(
                StatusCode::BAD_GATEWAY,
                format!("upstream request failed: {}", without_url(&e)),
            );
        }
    };

    let status = resp.status();
    d.audit(
        AuditEvent::new("proxy", status.as_u16().to_string())
            .secret(&service)
            .token(&token_id)
            .actor(&token_label)
            .detail(detail),
    );

    // The scrubber reads plain bytes: an encoded body could carry the key
    // past it, so refuse one.
    if is_encoded(resp.headers()) {
        return gmgo_error(
            StatusCode::BAD_GATEWAY,
            "upstream sent an encoded (compressed) body, which gmgo cannot check for the key",
        );
    }
    let out_headers = response_headers(
        resp.headers(),
        &value,
        &format!("{own_host}/{asked}/{shown_host}"),
        &cfg,
    );

    let needle = Zeroizing::new(value.as_bytes().to_vec());
    let stream = scrub_stream(resp.bytes_stream(), needle);
    let mut response = Response::new(Body::from_stream(stream));
    *response.status_mut() = status;
    *response.headers_mut() = out_headers;
    response
}

/// A refusal built by a step of [`handle`], boxed: a [`Response`] is large.
type Refused = Box<Response>;

fn refused(status: StatusCode, msg: impl Into<String>) -> Refused {
    Box::new(gmgo_error(status, msg))
}

/// What a valid token gets: who holds it, its rules, and the key.
struct Granted {
    /// The key the call uses: the one asked for, or the one swapped in.
    secret: String,
    token_id: String,
    token_label: String,
    rules: Vec<AccessRule>,
    value: Zeroizing<String>,
}

/// The host a call names and how its key goes there.
struct CallHost {
    /// As the call names it: `api.example.com`, `127.0.0.1:8080`.
    name: String,
    config: ApiConfig,
}

/// The host a call names after the key (`/openai/api.openai.com/v1/…`) and
/// the rest of its path; the header the key goes in is the one the call
/// names (`x-gmgo-key-header`), else the one gmgo knows for that host, else
/// `Authorization: Bearer`.
fn call_address(
    d: &Daemon,
    service: &str,
    rest: &str,
    headers: &mut HeaderMap,
) -> Result<(CallHost, String), Refused> {
    let after = rest.trim_start_matches('/');
    let (name, path) = match after.split_once('/') {
        Some((h, p)) => (h.to_string(), format!("/{p}")),
        None => (after.to_string(), String::new()),
    };
    if name.is_empty() {
        return Err(refused(
            StatusCode::BAD_REQUEST,
            format!(
                "name the API's host after the key: {}/{service}/api.example.com/v1/…",
                d.proxy_url()
            ),
        ));
    }
    let named = headers
        .remove(KEY_HEADER)
        .and_then(|v| v.to_str().ok().map(|s| s.trim().to_ascii_lowercase()))
        .filter(|h| !h.is_empty());
    let host_only = name.split(':').next().unwrap_or(&name);
    let loopback = matches!(host_only, "127.0.0.1" | "localhost" | "[::1]");
    let scheme = if loopback && d.config().allow_insecure_loopback {
        "http"
    } else {
        "https"
    };
    let mut config = ApiConfig {
        upstream: format!("{scheme}://{name}"),
        ..ApiConfig::bare()
    };
    match (named, gmgo_core::presets::for_host(host_only)) {
        (Some(h), _) => {
            config.prefix = if h == "authorization" { "Bearer " } else { "" }.into();
            config.header = h;
        }
        (None, Some(p)) => {
            config.header = p.header.into();
            config.prefix = p.prefix.into();
        }
        (None, None) => {}
    }
    config
        .validate(d.config().allow_insecure_loopback)
        .map_err(|e| refused(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok((CallHost { name, config }, path))
}

/// Check `token` for `service` and fetch its key; else the (audited)
/// refusal.
fn authorize(
    d: &Daemon,
    token: &str,
    service: &str,
    method: &Method,
    rest: &str,
) -> Result<Granted, Refused> {
    // Resolve token + secret under the read lock, then drop it before any I/O.
    let resolved = {
        let vault = d.vault();
        let auth = vault.authorize(token, service).map(|r| {
            (
                r.resolve(service).to_string(),
                r.id.clone(),
                r.label.clone(),
                r.rules.clone(),
            )
        });
        let given = auth.as_ref().map(|a| a.0.as_str()).unwrap_or(service);
        let secret = vault
            .secret(given)
            .map(|r| (r.meta.kind.clone(), r.value.clone()));
        (auth, secret)
    };
    let (secret, token_id, token_label, rules) = match resolved.0 {
        Ok(x) => x,
        Err(e) => {
            let id = match &e {
                TokenError::Expired(id) | TokenError::OutOfScope { id, .. } => Some(id.clone()),
                TokenError::Unknown => None,
            };
            let mut ev = AuditEvent::new("proxy", "denied")
                .secret(service)
                .detail(format!("{method} {rest}: {e}"));
            if let Some(id) = id {
                ev = ev.token(id);
            }
            d.audit(ev);
            let status = if matches!(e, TokenError::OutOfScope { .. }) {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::UNAUTHORIZED
            };
            return Err(refused(status, e.to_string()));
        }
    };
    let value = match resolved.1 {
        Some((SecretKind::Api(_), value)) => value,
        Some((SecretKind::Env, _)) => {
            return Err(refused(
                StatusCode::BAD_REQUEST,
                format!("{service:?} is an env secret and cannot be proxied"),
            ))
        }
        None => {
            return Err(refused(
                StatusCode::NOT_FOUND,
                format!("no api secret named {service:?}"),
            ))
        }
    };
    Ok(Granted {
        secret,
        token_id,
        token_label,
        rules,
        value,
    })
}

/// Hold the request to the token's rules for `service`, if it has any;
/// else the (audited) refusal.
fn check_rules(
    d: &Daemon,
    granted: &Granted,
    service: &str,
    method: &Method,
    url: &mut reqwest::Url,
    base: &str,
    rel: &str,
) -> Result<(), Refused> {
    let rules = &granted.rules;
    if !gmgo_core::rules::has_rules_for(rules, service) {
        return Ok(());
    }
    // Rules are method-specific: drop the query-string method override
    // some frameworks honour.
    if url.query_pairs().any(|(k, _)| k == "_method") {
        let kept: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(k, _)| k != "_method")
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        url.query_pairs_mut().clear().extend_pairs(kept);
    }
    if gmgo_core::rules::permits(rules, service, method.as_str(), Some(rel), base) {
        return Ok(());
    }
    d.audit(
        AuditEvent::new("proxy", "denied")
            .secret(service)
            .token(&granted.token_id)
            .actor(&granted.token_label)
            .detail(format!("{method} {rel}: not allowed by token rules")),
    );
    // The agent wrote these rules; showing them lets it fix a wrong path
    // without guessing.
    let allowed: Vec<String> = rules
        .iter()
        .filter(|r| r.applies_to(service))
        .map(|r| r.to_string())
        .collect();
    Err(refused(
        StatusCode::FORBIDDEN,
        format!(
            "gmgo token {} does not allow {method} {rel} on {service:?}; it allows only {} \
             (the API's path, after its host)",
            granted.token_id,
            allowed.join(", ")
        ),
    ))
}

/// The client's headers as the upstream gets them: no hop-by-hop or
/// override headers, an uncompressed answer asked for, and the real key.
fn outgoing_headers(sent: &HeaderMap, cfg: &ApiConfig, key: &str) -> Result<HeaderMap, Refused> {
    let mut headers = sent.clone();
    for h in HOP_BY_HOP {
        headers.remove(*h);
    }
    headers.remove(header::HOST);
    headers.remove(header::CONTENT_LENGTH);
    // Headers some servers use to change the method or path after routing:
    // the rules (and the audit log) only see the request line.
    for h in OVERRIDE_HEADERS {
        headers.remove(*h);
    }
    // Ask for an uncompressed body so the key scrubber can see it.
    headers.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("identity"),
    );
    let (name, hv) =
        key_header(cfg, key).map_err(|why| refused(StatusCode::INTERNAL_SERVER_ERROR, why))?;
    headers.insert(name, hv);
    Ok(headers)
}

/// The upstream's headers as the client gets them: no hop-by-hop ones,
/// the key redacted, and links to the host called pointed back at gmgo
/// (`back`: `127.0.0.1:7171/<key>/<host>`).
fn response_headers(got: &HeaderMap, key: &str, back: &str, cfg: &ApiConfig) -> HeaderMap {
    let mut out_headers = got.clone();
    for h in HOP_BY_HOP {
        out_headers.remove(*h);
    }
    out_headers.remove(header::CONTENT_LENGTH);
    // An upstream may echo the key in a header (debug headers, error hints).
    let key = key.as_bytes();
    for v in out_headers.values_mut() {
        if !key.is_empty() && v.as_bytes().windows(key.len()).any(|w| w == key) {
            *v = HeaderValue::from_static("[REDACTED-by-gmgo]");
        }
    }

    // Links an API sends back (the next page, a redirect, a new resource)
    // carry its real address. A client that follows one goes around gmgo
    // and fails there, so point those under the base URL called back at
    // gmgo. Links anywhere else stay as sent.
    let local = format!("http://{back}");
    for name in [header::LINK, header::LOCATION, header::CONTENT_LOCATION] {
        let sent: Vec<HeaderValue> = out_headers.get_all(&name).iter().cloned().collect();
        if sent.is_empty() {
            continue;
        }
        out_headers.remove(&name);
        for v in sent {
            let fixed = v
                .to_str()
                .ok()
                .and_then(|s| point_back(s, &cfg.upstream, &local))
                .and_then(|s| HeaderValue::from_str(&s).ok());
            out_headers.append(&name, fixed.unwrap_or(v));
        }
    }
    out_headers
}

pub(crate) enum UrlError {
    Invalid,
    LeavesBase,
}

/// The upstream URL for `rest` (and `query`) under `cfg`'s base URL, with
/// the base path and the path relative to it. Parsed once, so the rules,
/// the audit log and the request all see the same normalized path, which
/// must stay under the base: `..` could otherwise reach other paths on the
/// same host with the real key.
pub(crate) fn upstream_url(
    cfg: &ApiConfig,
    rest: &str,
    query: Option<&str>,
) -> Result<(reqwest::Url, String, String), UrlError> {
    let mut url = format!("{}{}", cfg.upstream.trim_end_matches('/'), rest);
    if let Some(q) = query {
        url.push('?');
        url.push_str(q);
    }
    let url = reqwest::Url::parse(&url).map_err(|_| UrlError::Invalid)?;
    let upstream = reqwest::Url::parse(&cfg.upstream).map_err(|_| UrlError::Invalid)?;
    let base = upstream.path().trim_end_matches('/').to_string();
    let rel = url
        .path()
        .strip_prefix(base.as_str())
        .filter(|r| upstream.origin() == url.origin() && (r.is_empty() || r.starts_with('/')))
        .map(str::to_string)
        .ok_or(UrlError::LeavesBase)?;
    Ok((url, base, rel))
}

/// The header that carries `key` to `cfg`'s upstream, marked sensitive.
pub(crate) fn key_header(
    cfg: &ApiConfig,
    key: &str,
) -> Result<(HeaderName, HeaderValue), &'static str> {
    let name = HeaderName::from_bytes(cfg.header.to_ascii_lowercase().as_bytes())
        .map_err(|_| "secret has an invalid header name")?;
    let real = Zeroizing::new(format!("{}{}", cfg.prefix, key));
    let mut hv =
        HeaderValue::from_str(&real).map_err(|_| "secret value is not a valid header value")?;
    hv.set_sensitive(true);
    Ok((name, hv))
}

/// Whether a response body is compressed or otherwise encoded, which hides
/// its bytes from a plain-text check.
pub(crate) fn is_encoded(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::CONTENT_ENCODING)
        .iter()
        .any(|v| match v.to_str() {
            Ok(v) => v
                .split(',')
                .map(str::trim)
                .any(|c| !c.is_empty() && !c.eq_ignore_ascii_case("identity")),
            // Not plain text, so no telling what it is.
            Err(_) => true,
        })
}

/// `text` with each URL under `base` starting with `local` instead; `None`
/// when there is none. A match ends at a URL boundary, so
/// `https://api.github.com.evil.example` is not under `https://api.github.com`.
fn point_back(text: &str, base: &str, local: &str) -> Option<String> {
    let base = base.trim_end_matches('/');
    if base.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut changed = false;
    while let Some(i) = rest.find(base) {
        let after = &rest[i + base.len()..];
        let ends = after
            .chars()
            .next()
            .is_none_or(|c| matches!(c, '/' | '?' | '#' | '>' | '"' | '\'' | ',' | ';' | ' '));
        out.push_str(&rest[..i]);
        out.push_str(if ends { local } else { base });
        changed |= ends;
        rest = after;
    }
    out.push_str(rest);
    changed.then_some(out)
}

pub(crate) fn without_url(e: &reqwest::Error) -> String {
    // reqwest errors include the URL, which may contain a query string;
    // keep the message short and generic.
    let mut s = e.to_string();
    if let Some(u) = e.url() {
        s = s.replace(u.as_str(), u.host_str().unwrap_or("upstream"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = "gmgo_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn finds_tokens() {
        assert_eq!(T.len(), TOKEN_LEN);
        assert_eq!(find_token(&format!("Bearer {T}")), Some(T));
        assert_eq!(find_token(T), Some(T));
        assert_eq!(find_token(&format!("{T}x")), None);
        assert_eq!(find_token("Bearer gmgo_short"), None);
        assert_eq!(find_token("sk-real"), None);
        // Cut inside a character that follows: no panic, and no token.
        let cut = format!("{}é", &T[..TOKEN_LEN - 1]);
        assert_eq!(find_token(&cut), None);
        assert_eq!(find_token(&format!("{T}é")), Some(T));
    }

    #[test]
    fn every_content_encoding_counts() {
        let enc = |values: &[&str]| {
            let mut h = HeaderMap::new();
            for v in values {
                h.append(header::CONTENT_ENCODING, HeaderValue::from_str(v).unwrap());
            }
            is_encoded(&h)
        };
        assert!(!enc(&[]));
        assert!(!enc(&["identity"]));
        assert!(!enc(&[" Identity "]));
        assert!(enc(&["gzip"]));
        assert!(enc(&["identity", "gzip"]));
        assert!(enc(&["identity, br"]));
    }

    #[test]
    fn extracts_and_strips() {
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {T}")).unwrap(),
        );
        h.insert("x-api-key", HeaderValue::from_static(T));
        h.insert("content-type", HeaderValue::from_static("application/json"));
        let (t, q) = extract_token(&mut h, Some("a=1"));
        assert_eq!(t.as_deref(), Some(T));
        assert_eq!(q.as_deref(), Some("a=1"));
        assert!(h.get("authorization").is_none() && h.get("x-api-key").is_none());
        assert!(h.get("content-type").is_some());

        let mut h = HeaderMap::new();
        let (t, q) = extract_token(&mut h, Some(&format!("alt=sse&key={T}")));
        assert_eq!(t.as_deref(), Some(T));
        assert_eq!(q.as_deref(), Some("alt=sse"));
    }

    #[test]
    fn links_point_back_at_gmgo() {
        let local = "http://127.0.0.1:7171/github";
        assert_eq!(
            point_back(
                r#"<https://api.github.com/repositories/1/issues?page=2>; rel="next", <https://api.github.com/repositories/1/issues?page=9>; rel="last""#,
                "https://api.github.com",
                local
            )
            .as_deref(),
            Some(r#"<http://127.0.0.1:7171/github/repositories/1/issues?page=2>; rel="next", <http://127.0.0.1:7171/github/repositories/1/issues?page=9>; rel="last""#)
        );
        let openai = "http://127.0.0.1:7171/openai";
        assert_eq!(
            point_back(
                "https://api.openai.com/v1/files/f1",
                "https://api.openai.com/v1/",
                openai
            )
            .as_deref(),
            Some("http://127.0.0.1:7171/openai/files/f1")
        );
        // Outside the base path, another host, or a longer host name: left alone.
        for other in [
            "https://api.openai.com/v2/x",
            "https://example.com/next",
            "https://api.github.com.evil.example/x",
        ] {
            assert_eq!(
                point_back(other, "https://api.github.com", local),
                None,
                "{other}"
            );
            assert_eq!(
                point_back(other, "https://api.openai.com/v1", openai),
                None,
                "{other}"
            );
        }
    }

    #[test]
    fn local_host_check() {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_static("127.0.0.1:7171"));
        assert!(host_is_local(&h));
        h.insert(header::HOST, HeaderValue::from_static("localhost"));
        assert!(host_is_local(&h));
        h.insert(header::HOST, HeaderValue::from_static("evil.example:7171"));
        assert!(!host_is_local(&h));
    }
}
