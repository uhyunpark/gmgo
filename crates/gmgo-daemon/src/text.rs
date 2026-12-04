//! Small text helpers for prompts, audit details and messages.

pub(crate) use gmgo_core::text::{clip, shell_words};
pub(crate) use gmgo_core::time::clock;

/// A short random id suffix (`apr_1a2b…`, `grant_…`).
pub(crate) fn hex_id() -> String {
    gmgo_core::crypto::random_bytes::<6>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Host (and port) an API key is sent to, for prompts.
pub(crate) fn host_of(upstream: &str) -> String {
    reqwest::Url::parse(upstream)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| u.port().map_or(h.to_string(), |p| format!("{h}:{p}")))
        })
        .unwrap_or_else(|| upstream.to_string())
}

/// Where the proxy reaches `upstream`: its host (and port) and its path, so
/// `https://api.example.com/v1` is called as `<proxy>/<key>/api.example.com/v1`.
pub(crate) fn through_proxy(upstream: &str) -> Option<(String, String)> {
    let u = reqwest::Url::parse(upstream.trim()).ok()?;
    let host = u.host_str()?;
    let host = u.port().map_or(host.to_string(), |p| format!("{host}:{p}"));
    Some((host, u.path().trim_end_matches('/').to_string()))
}
