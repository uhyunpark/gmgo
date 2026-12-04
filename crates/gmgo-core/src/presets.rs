//! APIs gmgo knows by their host. When a call goes to one of these hosts, the
//! key goes in the header that API reads, and a program given the address
//! gets the variables its SDKs read. Nothing here is matched against a key's
//! name or value: a key has no address of its own.

pub struct Preset {
    pub upstream: &'static str,
    pub header: &'static str,
    pub prefix: &'static str,
    pub key_env: &'static str,
    pub base_url_env: &'static str,
}

pub const PRESETS: &[Preset] = &[
    Preset {
        upstream: "https://api.openai.com/v1",
        header: "authorization",
        prefix: "Bearer ",
        key_env: "OPENAI_API_KEY",
        base_url_env: "OPENAI_BASE_URL",
    },
    Preset {
        upstream: "https://api.anthropic.com",
        header: "x-api-key",
        prefix: "",
        key_env: "ANTHROPIC_API_KEY",
        base_url_env: "ANTHROPIC_BASE_URL",
    },
    Preset {
        upstream: "https://generativelanguage.googleapis.com",
        header: "x-goog-api-key",
        prefix: "",
        key_env: "GEMINI_API_KEY",
        base_url_env: "GOOGLE_GEMINI_BASE_URL",
    },
    Preset {
        upstream: "https://api.github.com",
        header: "authorization",
        prefix: "Bearer ",
        key_env: "GITHUB_TOKEN",
        base_url_env: "GITHUB_API_URL",
    },
];

/// The API gmgo knows at `host` (`api.openai.com`), if any.
pub fn for_host(host: &str) -> Option<&'static Preset> {
    PRESETS.iter().find(|p| {
        p.upstream
            .strip_prefix("https://")
            .and_then(|r| r.split('/').next())
            .is_some_and(|h| h.eq_ignore_ascii_case(host))
    })
}

#[cfg(test)]
mod tests {
    use crate::model::ApiConfig;

    #[test]
    fn presets_are_valid() {
        for p in super::PRESETS {
            ApiConfig {
                upstream: p.upstream.into(),
                header: p.header.into(),
                prefix: p.prefix.into(),
                key_env: Some(p.key_env.into()),
                base_url_env: Some(p.base_url_env.into()),
            }
            .validate(false)
            .unwrap();
        }
        assert_eq!(
            super::for_host("API.anthropic.com").map(|p| p.header),
            Some("x-api-key")
        );
        assert!(super::for_host("anthropic.com.example").is_none());
    }
}
