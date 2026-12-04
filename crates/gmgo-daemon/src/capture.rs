//! A new secret from an API's answer: gmgo calls the API with an API-key
//! secret and stores one field of the answer, so a key the call creates
//! never reaches the agent that asked. This prevents accidents (an agent
//! printing the answer to find the field); an agent holding a proxy token
//! could make the same call through the proxy and read the answer itself.

use axum::http::{header, HeaderMap, HeaderValue, Method};
use gmgo_core::annotate;
use gmgo_core::audit::AuditEvent;
use gmgo_core::model::{validate_name, SecretKind};
use gmgo_core::proto::*;
use gmgo_core::text::{escape_hidden, is_invisible};
use gmgo_core::Error;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::approval::Requester;
use crate::gate::Ask;
use crate::proxy::{is_encoded, key_header, upstream_url, UrlError};
use crate::state::{err, invalid, Daemon};
use crate::text::{clip, host_of};

/// The approval shows the request body whole, so it must stay readable.
const MAX_REQUEST_BODY: usize = 1000;
const MAX_ANSWER: usize = 1 << 20;
const MAX_FIELDS: usize = 60;
const METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH"];

impl Daemon {
    pub(crate) async fn create_secret_from_api(
        &self,
        req: CreateFromApi,
        who: Requester,
    ) -> Response {
        if let Err(e) = validate_name(&req.name) {
            return err(e);
        }
        for p in std::iter::once(&req.field).chain(&req.keep) {
            if let Err(why) = check_path(p) {
                return invalid(why);
            }
        }
        if req.keep.len() > MAX_KEEP {
            return invalid(format!("at most {MAX_KEEP} fields in keep"));
        }
        if req.keep.contains(&req.field) {
            return invalid("keep cannot return the field that is stored");
        }
        if self.vault().contains_secret(&req.name) {
            return invalid(format!(
                "{:?} already exists: pick a new name (a new key gets its own secret)",
                req.name
            ));
        }
        match req.from_saved.clone() {
            Some(saved) => self.create_from_saved(req, &saved, who).await,
            None => self.create_from_call(req, who).await,
        }
    }

    /// Take the field from an answer saved earlier: no call, so nothing new
    /// is created, and nothing comes back but field names. It copies a
    /// stored value into a new secret, and an API key goes to whatever host
    /// a call names, so the user approves every copy: no remembered
    /// approval, no queue.
    async fn create_from_saved(&self, req: CreateFromApi, saved: &str, who: Requester) -> Response {
        if !req.keep.is_empty() {
            return invalid("keep works only on a call, not on a saved answer");
        }
        let (text, kind, origin) = {
            let v = self.vault();
            let added_by = |name: &str| {
                v.secret(name)
                    .and_then(|r| r.meta.info.sources.get(annotate::SRC_CREATED))
                    .map(|s| s.by.clone())
            };
            let text = match v.secret(saved) {
                Some(r) if matches!(r.meta.kind, SecretKind::Env) => r.value.clone(),
                Some(_) => return invalid(format!("{saved:?} is an API key, not a saved answer")),
                None => return err(Error::SecretNotFound(saved.into())),
            };
            let kind = match (req.store_as, &req.via) {
                (StoreAs::Password, _) => SecretKind::Env,
                (StoreAs::ApiKey, Some(via)) => match v.secret(via).map(|r| &r.meta.kind) {
                    Some(k @ SecretKind::Api(_)) => k.clone(),
                    _ => return invalid(format!("{via:?} is not an API-key secret")),
                },
                (StoreAs::ApiKey, None) => {
                    return invalid("to store an API key, name the API it is for with via")
                }
            };
            let mut origin = Vec::new();
            if let Some(by) = added_by(saved) {
                origin.push(format!("{saved} was saved by {by}, not in the gmgo app."));
            }
            if let (StoreAs::ApiKey, Some(via)) = (req.store_as, &req.via) {
                if let Some(by) = added_by(via) {
                    origin.push(format!(
                        "The copy goes where {via} goes; {via} was added by {by}, not in the gmgo app."
                    ));
                }
            }
            (text, kind, origin)
        };
        let Ok(json) = serde_json::from_str::<Value>(&text) else {
            return invalid(format!("{saved:?} does not hold a JSON answer"));
        };
        let Some(value) = string_at(&json, &req.field) else {
            return invalid(format!(
                "no text at {:?}. Fields: {}",
                req.field,
                json_paths(&json).join(", ")
            ));
        };
        let dest = match &kind {
            SecretKind::Api(c) if c.has_address() => {
                format!("an API key sent to {}", host_of(&c.upstream))
            }
            SecretKind::Api(_) => "an API key with no address of its own".to_string(),
            SecretKind::Env => "a password for commands you approve".to_string(),
        };
        let field = escape_hidden(&req.field);
        let mut details = vec![format!(
            "Command: copy {field} from {saved} → saves it as {}, {dest}",
            req.name
        )];
        details.extend(origin);
        details.push("The value stays in gmgo; the requester gets field names only.".into());
        let title = format!("Copy {field} from {saved} into {}, {dest}", req.name);
        let names = [saved.to_string(), req.name.clone()];
        if let Err(r) = self
            .approve(
                Ask::new("create_secret_from_saved", title, details, &names),
                &who,
            )
            .await
        {
            return r;
        }
        if let Err(r) = self.store(&req.name, kind, value, &who) {
            return r;
        }
        self.audit(
            AuditEvent::new("secret.capture", "ok")
                .secret(&req.name)
                .actor(who.label())
                .detail(format!("{} from the saved answer {saved}", req.field)),
        );
        Response::ok(&CreateFromApiResult {
            name: req.name,
            status: None,
            kept: Default::default(),
            fields: json_paths(&json),
        })
    }

    async fn create_from_call(&self, req: CreateFromApi, who: Requester) -> Response {
        let Some(via) = req.via.clone() else {
            return invalid("via names the API-key secret that makes the call");
        };
        let method = req.method.trim().to_ascii_uppercase();
        if !METHODS.contains(&method.as_str()) {
            return invalid(format!("method must be one of {}", METHODS.join(", ")));
        }
        if !req.path.starts_with('/') || req.path.len() > 512 || req.path.contains(['\r', '\n']) {
            return invalid("path starts with / and follows via's base URL, e.g. /user/tokens");
        }
        let reason: String = req
            .reason
            .chars()
            .filter(|c| !c.is_control() && !is_invisible(*c))
            .take(120)
            .collect();
        if reason.trim().is_empty() {
            return invalid("reason is required: it is shown to the user in the approval");
        }
        let body = match &req.body {
            Some(b) => {
                let text = b.to_string();
                if text.len() > MAX_REQUEST_BODY {
                    return invalid(format!(
                        "the request body is over {MAX_REQUEST_BODY} characters; the approval shows it whole, so keep it short"
                    ));
                }
                Some(text)
            }
            None => None,
        };
        let (own, key) = match self.vault().secret(&via) {
            Some(r) => match &r.meta.kind {
                SecretKind::Api(c) => (c.clone(), r.value.clone()),
                SecretKind::Env => return invalid(format!("{via:?} is not an API-key secret")),
            },
            None => return err(Error::SecretNotFound(via)),
        };
        // gmgo makes this call itself, so it needs the address: a key has
        // none of its own.
        let Some(address) = &req.address else {
            return invalid(format!(
                "give the API's base URL as `upstream`: {via:?} has no address of its own"
            ));
        };
        if let Err(r) = crate::tokens::check_address(address, self.config().allow_insecure_loopback)
        {
            return r;
        }
        let cfg = crate::tokens::call_config(address);
        let (rest, query) = match req.path.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (req.path.as_str(), None),
        };
        // Agents copy paths from the API's docs, which include the base
        // path (/v1/…) that the address given already ends in.
        let base = reqwest::Url::parse(&cfg.upstream)
            .map(|u| u.path().trim_end_matches('/').to_string())
            .unwrap_or_default();
        let rest = match rest.strip_prefix(base.as_str()) {
            Some(r) if !base.is_empty() && r.starts_with('/') => r,
            _ => rest,
        };
        let url = match upstream_url(&cfg, rest, query) {
            Ok((url, _, _)) => url,
            Err(UrlError::Invalid) => return invalid("invalid path"),
            Err(UrlError::LeavesBase) => {
                return invalid(format!("the path leaves {via:?}'s base URL"))
            }
        };
        // A new API key gets via's own settings: an agent's address is for
        // this call only.
        let kind = match req.store_as {
            StoreAs::ApiKey => SecretKind::Api(own.clone()),
            StoreAs::Password => SecretKind::Env,
        };
        // Nothing happens unrecorded.
        if !self.audit_ok() && !self.audit(AuditEvent::new("audit", "check").detail("api call")) {
            return Response::err(
                ErrorCode::Internal,
                "gmgo's audit log cannot be written; requests are refused until it can",
            );
        }

        let shown_path = escape_hidden(&match query {
            Some(q) => format!("{rest}?{q}"),
            None => rest.to_string(),
        });
        let mut block = vec![format!("{method} {shown_path}")];
        if let Some(b) = &body {
            block.push(escape_hidden(b));
        }
        block.push(format!(
            "→ saves {} as {}, {}",
            escape_hidden(&req.field),
            req.name,
            match req.store_as {
                StoreAs::ApiKey if own.has_address() => {
                    format!("an API key for {}", host_of(&own.upstream))
                }
                StoreAs::ApiKey => "an API key with no address of its own".into(),
                StoreAs::Password => "a password".into(),
            }
        ));
        if !req.keep.is_empty() {
            block.push(format!(
                "→ tells the agent {}",
                escape_hidden(&req.keep.join(", "))
            ));
        }
        let mut details = vec![format!("Command: {}", block.join("\n"))];
        details.push(crate::tokens::address_line(&cfg));
        details.extend([
            format!("Reason, in the agent's words: {reason}"),
            "The new value goes straight into gmgo; the requester gets field names and what follows \"tells the agent\".".into(),
        ]);
        let title = format!("Create {} with {via}", req.name);
        let names = [via.clone(), req.name.clone()];
        // Creating a credential always asks: no remembered approval, no queue.
        if let Err(r) = self
            .approve(
                Ask::new("create_secret_from_api", title, details, &names),
                &who,
            )
            .await
        {
            return r;
        }

        let mut headers = HeaderMap::new();
        headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        headers.insert(
            header::ACCEPT_ENCODING,
            HeaderValue::from_static("identity"),
        );
        if body.is_some() {
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
        }
        match key_header(&cfg, &key) {
            Ok((name, value)) => {
                headers.insert(name, value);
            }
            Err(why) => return Response::err(ErrorCode::Internal, why),
        }
        let call = format!("{method} {}", clip(&req.path, 120));
        let audit = |outcome: &str, detail: String| {
            self.audit(
                AuditEvent::new("secret.capture", outcome)
                    .secret(&req.name)
                    .actor(who.label())
                    .detail(format!("with {via}: {detail}")),
            );
        };
        // A failure after the call went out may leave a key created upstream.
        let maybe_created = "Nothing was stored; check the service in case it created a key.";
        let sent = self
            .http
            .request(
                Method::from_bytes(method.as_bytes()).unwrap_or(Method::POST),
                url,
            )
            .headers(headers)
            .body(body.unwrap_or_default())
            .send()
            .await;
        let mut resp = match sent {
            Ok(r) => r,
            Err(e) => {
                audit("error", format!("{call}: request failed"));
                return Response::err(
                    ErrorCode::Internal,
                    format!(
                        "the call failed ({}). {maybe_created}",
                        crate::proxy::without_url(&e)
                    ),
                );
            }
        };
        let status = resp.status();
        if is_encoded(resp.headers()) {
            audit(
                "error",
                format!("{call} → {}: encoded answer", status.as_u16()),
            );
            return Response::err(
                ErrorCode::Internal,
                format!(
                    "the API sent a compressed answer, which gmgo does not read. {maybe_created}"
                ),
            );
        }
        let mut answer = Zeroizing::new(Vec::new());
        loop {
            match resp.chunk().await {
                Ok(Some(c)) if answer.len() + c.len() <= MAX_ANSWER => answer.extend_from_slice(&c),
                Ok(Some(_)) => {
                    audit(
                        "error",
                        format!("{call} → {}: answer too large", status.as_u16()),
                    );
                    return Response::err(
                        ErrorCode::Internal,
                        format!("the answer is over 1 MiB. {maybe_created}"),
                    );
                }
                Ok(None) => break,
                Err(_) => {
                    audit(
                        "error",
                        format!("{call} → {}: answer cut off", status.as_u16()),
                    );
                    return Response::err(
                        ErrorCode::Internal,
                        format!("the answer was cut off. {maybe_created}"),
                    );
                }
            }
        }
        // An answer that echoes via's key must not become a secret a
        // command can receive: via's key is for the proxy only.
        if !key.is_empty() && answer.windows(key.len()).any(|w| w == key.as_bytes()) {
            audit(
                "denied",
                format!("{call} → {}: answer holds {via}'s key", status.as_u16()),
            );
            return Response::err(
                ErrorCode::Denied,
                format!("the answer contains {via}'s own key, so nothing was stored or returned. {maybe_created}"),
            );
        }
        if !status.is_success() {
            audit("error", format!("{call} → {}", status.as_u16()));
            let text = String::from_utf8_lossy(&answer);
            return Response::err(
                ErrorCode::Invalid,
                format!(
                    "the API answered {}: {}. Nothing was stored.",
                    status.as_u16(),
                    clip(&escape_hidden(text.trim()), 300)
                ),
            );
        }

        let json = serde_json::from_slice::<Value>(&answer).ok();
        let value = json.as_ref().and_then(|j| string_at(j, &req.field));
        let Some(value) = value else {
            // The call may have created a key that exists nowhere else now:
            // keep the whole answer rather than lose it.
            let saved = self.save_answer(&req.name, &answer, &who);
            audit(
                "saved-answer",
                format!(
                    "{call} → {}: no text at {}",
                    status.as_u16(),
                    clip(&req.field, 80)
                ),
            );
            let what = match &json {
                Some(j) => format!(
                    "There is no text at {:?}. Fields: {}.",
                    req.field,
                    json_paths(j).join(", ")
                ),
                None => "The answer is not JSON.".into(),
            };
            return Response::err(
                ErrorCode::Invalid,
                match saved {
                    Some(s) => format!(
                        "{what} The whole answer is saved as the secret {s:?}, so a key the call created is not lost. Don't call again, which would create another one: use from_saved {s:?} with the right field."
                    ),
                    None => format!("{what} The answer could not be saved either. {maybe_created}"),
                },
            );
        };
        let json = json.unwrap_or(Value::Null);
        let mut kept = std::collections::BTreeMap::new();
        for path in &req.keep {
            let v = match json_at(&json, path) {
                Some(v @ (Value::Number(_) | Value::Bool(_) | Value::Null)) => v.clone(),
                Some(Value::String(s))
                    if !s.contains(value.as_str())
                        && !(s.len() >= 8 && value.contains(s.as_str())) =>
                {
                    Value::String(s.clone())
                }
                Some(Value::String(_)) => {
                    Value::String("[withheld: part of the stored value]".into())
                }
                Some(_) => Value::String("[withheld: not a plain value]".into()),
                None => Value::Null,
            };
            kept.insert(path.clone(), v);
        }
        if let Err(r) = self.store(&req.name, kind, value, &who) {
            // Taken while the user was deciding, or the vault failed: keep
            // the answer under another name.
            let saved = self.save_answer(&req.name, &answer, &who);
            audit(
                "error",
                format!("{call} → {}: could not store", status.as_u16()),
            );
            return match saved {
                Some(s) => Response::err(
                    ErrorCode::Invalid,
                    format!("{:?} could not be stored; the whole answer is saved as {s:?}. Use from_saved {s:?}.", req.name),
                ),
                None => r,
            };
        }
        audit(
            "ok",
            format!(
                "{call} → {}, saved {}",
                status.as_u16(),
                clip(&req.field, 80)
            ),
        );
        Response::ok(&CreateFromApiResult {
            name: req.name,
            status: Some(status.as_u16()),
            kept,
            fields: json_paths(&json),
        })
    }

    /// Store a new secret, refusing a name taken meanwhile.
    fn store(
        &self,
        name: &str,
        kind: SecretKind,
        value: Zeroizing<String>,
        who: &Requester,
    ) -> Result<(), Response> {
        let mut v = self.vault_mut();
        if v.contains_secret(name) {
            return Err(invalid(format!("{name:?} was added meanwhile")));
        }
        v.put_secret_by(name, kind, value, None, who.added_by().as_deref())
            .map(|_| ())
            .map_err(err)
    }

    /// Keep a whole answer as a password-type secret named after `name`.
    fn save_answer(&self, name: &str, answer: &[u8], who: &Requester) -> Option<String> {
        let stem: String = name.chars().take(64 - "-answer-9".len()).collect();
        let text = Zeroizing::new(String::from_utf8_lossy(answer).into_owned());
        if text.is_empty() {
            return None;
        }
        for n in 1..=9 {
            let candidate = if n == 1 {
                format!("{stem}-answer")
            } else {
                format!("{stem}-answer-{n}")
            };
            if self.vault().contains_secret(&candidate) {
                continue;
            }
            return self
                .store(&candidate, SecretKind::Env, text.clone(), who)
                .ok()
                .map(|()| candidate);
        }
        None
    }
}

/// A dot path: `result.value`, `keys.0.secret`.
fn check_path(p: &str) -> Result<(), String> {
    if p.is_empty()
        || p.len() > 200
        || p.split('.').any(str::is_empty)
        || p.chars().any(|c| c.is_control() || c == ' ')
    {
        return Err(format!(
            "bad field path {p:?}: use dots, e.g. result.value or keys.0.secret"
        ));
    }
    Ok(())
}

fn json_at<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |v, seg| match v {
        Value::Object(m) => m.get(seg),
        Value::Array(a) => seg.parse::<usize>().ok().and_then(|i| a.get(i)),
        _ => None,
    })
}

/// The text (or number) at `path`, if it is not empty.
fn string_at(v: &Value, path: &str) -> Option<Zeroizing<String>> {
    match json_at(v, path)? {
        Value::String(s) if !s.is_empty() => Some(Zeroizing::new(s.clone())),
        Value::Number(n) => Some(Zeroizing::new(n.to_string())),
        _ => None,
    }
}

/// Paths of the plain values in an answer, without the values.
fn json_paths(v: &Value) -> Vec<String> {
    fn walk(v: &Value, at: &str, depth: usize, out: &mut Vec<String>) {
        if out.len() >= MAX_FIELDS {
            return;
        }
        let join = |k: &str| {
            if at.is_empty() {
                k.to_string()
            } else {
                format!("{at}.{k}")
            }
        };
        match v {
            Value::Object(m) if depth < 8 && !m.is_empty() => {
                for (k, v) in m {
                    walk(v, &join(k), depth + 1, out);
                }
            }
            Value::Array(a) if depth < 8 && !a.is_empty() => {
                for (i, v) in a.iter().enumerate().take(5) {
                    walk(v, &join(&i.to_string()), depth + 1, out);
                }
            }
            _ if !at.is_empty() => out.push(at.to_string()),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(v, "", 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn paths_and_values() {
        let answer = json!({
            "result": { "id": "tok_1", "value": "cfut_secret", "policies": [{ "id": "p1" }] },
            "success": true
        });
        assert_eq!(
            string_at(&answer, "result.value").unwrap().as_str(),
            "cfut_secret"
        );
        assert_eq!(json_at(&answer, "result.policies.0.id"), Some(&json!("p1")));
        assert!(string_at(&answer, "result").is_none());
        assert!(string_at(&answer, "result.missing").is_none());
        assert_eq!(
            json_paths(&answer),
            [
                "result.id",
                "result.policies.0.id",
                "result.value",
                "success"
            ]
        );
        assert!(check_path("keys.0.secret").is_ok());
        for bad in ["", "a..b", ".a", "a b"] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
    }
}
