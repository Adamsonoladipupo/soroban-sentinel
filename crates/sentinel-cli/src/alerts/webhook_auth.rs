//! HMAC-SHA256 request signing and bearer-token authentication for outgoing
//! webhook alerts.
//!
//! # Design
//!
//! [`WebhookSigner`] holds an HMAC-SHA256 signing key derived from a caller-
//! supplied secret. It generates two headers for every outgoing request:
//!
//! * `X-Sentinel-Timestamp` — a Unix timestamp (seconds) as a decimal string.
//! * `X-Sentinel-Signature` — a lowercase hex HMAC-SHA256 over
//!   `"{timestamp}\n{body}"`.
//!
//! The secret is stored as a [`zeroize::Zeroizing`] buffer so its contents are
//! overwritten when the struct is dropped. The buffer is never exposed through
//! `Debug` or `Display`.
//!
//! [`WebhookAuthConfig`] bundles an optional signer and an optional bearer
//! token, letting callers configure either mechanism independently or both at
//! once.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

/// A per-request HMAC-SHA256 signer.
///
/// When a signing secret is configured the signer produces two headers:
///
/// | Header | Value |
/// |---|---|
/// | `X-Sentinel-Timestamp` | Decimal Unix timestamp (seconds since epoch). |
/// | `X-Sentinel-Signature` | Lowercase hex HMAC-SHA256 of `"{ts}\n{body}"`. |
///
/// A receiving application can independently verify the signature by computing
/// `HMAC-SHA256(secret, "{timestamp}\n{body}")` and comparing it with the
/// header value.
pub struct WebhookSigner {
    /// The raw signing secret.  Wrapped in `Zeroizing` so the memory is
    /// cleared on drop.
    secret: Zeroizing<Vec<u8>>,
}

impl WebhookSigner {
    /// Creates a new signer from an arbitrary byte sequence.
    pub fn new(secret: impl Into<Vec<u8>>) -> Self {
        Self {
            secret: Zeroizing::new(secret.into()),
        }
    }

    /// Signs a request body and returns `(timestamp_header, signature_header)`.
    ///
    /// The timestamp is sourced from the system clock; callers supply an
    /// explicit override via `timestamp_override` for deterministic tests.
    pub fn sign(&self, body: &[u8], timestamp_override: Option<u64>) -> (String, String) {
        let ts = timestamp_override.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs()
        });
        let ts_str = ts.to_string();
        let signature = self.compute_signature(ts_str.as_bytes(), body);
        (ts_str, signature)
    }

    /// Computes the lowercase hex HMAC-SHA256 for `"{timestamp}\n{body}"`.
    fn compute_signature(&self, timestamp: &[u8], body: &[u8]) -> String {
        type HmacSha256 = Hmac<Sha256>;
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts any key length");
        mac.update(timestamp);
        mac.update(b"\n");
        mac.update(body);
        let result = mac.finalize();
        // Format as lowercase hex without allocating an intermediate vec.
        result
            .into_bytes()
            .iter()
            .fold(String::with_capacity(64), |mut acc, byte| {
                use std::fmt::Write;
                let _ = write!(acc, "{byte:02x}");
                acc
            })
    }
}

// Never expose the secret through Debug.
impl std::fmt::Debug for WebhookSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookSigner").finish_non_exhaustive()
    }
}

/// Combined authentication configuration passed to [`WebhookAlertNotifier`].
///
/// Both fields are optional and independent.  When neither is set the notifier
/// sends unauthenticated requests (backward-compatible behaviour).
pub struct WebhookAuthConfig {
    /// HMAC-SHA256 signer derived from the webhook secret.
    pub signer: Option<WebhookSigner>,
    /// Raw bearer token.  Stored in a `Zeroizing` buffer.
    pub bearer_token: Option<Zeroizing<String>>,
}

impl WebhookAuthConfig {
    /// Creates an empty (unauthenticated) configuration.
    pub fn none() -> Self {
        Self {
            signer: None,
            bearer_token: None,
        }
    }

    /// Returns `true` when at least one authentication mechanism is configured.
    pub fn is_configured(&self) -> bool {
        self.signer.is_some() || self.bearer_token.is_some()
    }
}

// Never expose credentials through Debug.
impl std::fmt::Debug for WebhookAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebhookAuthConfig").finish_non_exhaustive()
    }
}

/// Constructs a [`sentinel_core::WebhookAlertNotifier`] wired with the
/// authentication mechanisms specified in `config`.
///
/// When `config` is empty (`WebhookAuthConfig::none()`) the notifier operates
/// in its original unauthenticated mode.
///
/// # Errors
/// Returns the same error as `WebhookAlertNotifier::new` (invalid URL, TLS
/// configuration failure, etc.).
pub fn build_notifier(
    url: impl Into<String>,
    config: WebhookAuthConfig,
) -> sentinel_core::error::SentinelResult<sentinel_core::adapters::WebhookAlertNotifier> {
    let notifier = sentinel_core::adapters::WebhookAlertNotifier::new(url)?;

    if !config.is_configured() {
        return Ok(notifier);
    }

    // Wrap credentials in Arc so the closure can hold shared references
    // across async dispatch without cloning secrets.
    let signer: Option<Arc<WebhookSigner>> = config.signer.map(Arc::new);
    let bearer_token: Option<Arc<Zeroizing<String>>> = config.bearer_token.map(Arc::new);

    Ok(notifier.with_auth_headers(move |body: &[u8]| {
        let mut headers: Vec<(String, String)> = Vec::new();

        if let Some(signer) = &signer {
            let (ts, sig) = signer.sign(body, None);
            headers.push(("X-Sentinel-Timestamp".to_string(), ts));
            headers.push(("X-Sentinel-Signature".to_string(), sig));
        }

        if let Some(token) = &bearer_token {
            headers.push((
                "Authorization".to_string(),
                format!("Bearer {}", token.as_str()),
            ));
        }

        headers
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    fn independent_verify(secret: &[u8], timestamp: &str, body: &[u8], signature: &str) -> bool {
        type HmacSha256 = Hmac<Sha256>;
        let mut mac = HmacSha256::new_from_slice(secret).unwrap();
        mac.update(timestamp.as_bytes());
        mac.update(b"\n");
        mac.update(body);
        let expected = mac.finalize().into_bytes();
        let expected_hex: String = expected.iter().fold(String::new(), |mut acc, b| {
            use std::fmt::Write;
            let _ = write!(acc, "{b:02x}");
            acc
        });
        signature == expected_hex
    }

    #[test]
    fn signer_produces_valid_hmac_sha256() {
        let signer = WebhookSigner::new(b"test-secret".to_vec());
        let body = br#"{"hello":"world"}"#;
        let (ts, sig) = signer.sign(body, Some(1_700_000_000));
        assert_eq!(ts, "1700000000");
        assert!(independent_verify(b"test-secret", &ts, body, &sig));
    }

    #[test]
    fn signer_debug_does_not_reveal_secret() {
        let signer = WebhookSigner::new(b"super-secret".to_vec());
        let debug = format!("{signer:?}");
        assert!(!debug.contains("super-secret"));
    }

    #[test]
    fn auth_config_debug_does_not_reveal_credentials() {
        let cfg = WebhookAuthConfig {
            signer: Some(WebhookSigner::new(b"s".to_vec())),
            bearer_token: Some(Zeroizing::new("tok".to_string())),
        };
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("tok"));
    }

    #[test]
    fn empty_config_is_not_configured() {
        assert!(!WebhookAuthConfig::none().is_configured());
    }

    #[test]
    fn signer_only_is_configured() {
        let cfg = WebhookAuthConfig {
            signer: Some(WebhookSigner::new(b"k".to_vec())),
            bearer_token: None,
        };
        assert!(cfg.is_configured());
    }

    #[test]
    fn bearer_only_is_configured() {
        let cfg = WebhookAuthConfig {
            signer: None,
            bearer_token: Some(Zeroizing::new("t".to_string())),
        };
        assert!(cfg.is_configured());
    }
}
