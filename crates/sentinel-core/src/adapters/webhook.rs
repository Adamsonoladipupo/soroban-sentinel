use std::time::Duration;

use async_trait::async_trait;
use serde_json::{json, Value};

use crate::domain::RiskLevel;
use crate::error::{SentinelError, SentinelResult};
use crate::ports::{AlertKind, AlertMinLevel, AlertNotifier};
use crate::usecases::TTLReport;

const MAX_ALERT_ENTRIES: usize = 100;

/// A boxed function that receives the serialized request body and returns
/// a list of extra HTTP headers to attach to the outgoing request.
///
/// Using `Box<dyn …>` avoids a generic type parameter on [`WebhookAlertNotifier`],
/// keeping the public interface backward-compatible.
type HeaderBuilder = Box<dyn Fn(&[u8]) -> Vec<(String, String)> + Send + Sync>;

pub struct WebhookAlertNotifier {
    url: String,
    client: reqwest::Client,
    /// Optional hook that generates authentication headers for each request.
    /// When `None` the notifier behaves exactly as before.
    header_builder: Option<HeaderBuilder>,
}

impl WebhookAlertNotifier {
    /// Creates a new notifier without authentication (backward-compatible).
    pub fn new(url: impl Into<String>) -> SentinelResult<Self> {
        let url = url.into();
        let parsed = reqwest::Url::parse(&url).map_err(|_| invalid_url())?;
        let is_loopback = parsed.host_str().is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
        });
        if parsed.scheme() != "https" && !is_loopback {
            return Err(invalid_url());
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| {
                SentinelError::SerializationError("could not configure alert client".into())
            })?;
        Ok(Self {
            url,
            client,
            header_builder: None,
        })
    }

    /// Attaches an authentication header builder.
    ///
    /// The closure receives the serialized JSON body bytes that will be sent
    /// over the wire and returns a list of `(name, value)` header pairs.
    ///
    /// ```ignore
    /// let notifier = WebhookAlertNotifier::new(url)?
    ///     .with_auth_headers(|body| vec![
    ///         ("X-Sentinel-Timestamp".into(), "1700000000".into()),
    ///         ("X-Sentinel-Signature".into(), "deadbeef…".into()),
    ///     ]);
    /// ```
    pub fn with_auth_headers<F>(mut self, builder: F) -> Self
    where
        F: Fn(&[u8]) -> Vec<(String, String)> + Send + Sync + 'static,
    {
        self.header_builder = Some(Box::new(builder));
        self
    }

    fn payload(report: &TTLReport, kind: AlertKind, min_level: AlertMinLevel) -> Option<Value> {
        if !min_level.includes(report.overall_status) {
            return None;
        }
        let entries = report
            .entries
            .iter()
            .filter(|entry| min_level.includes(entry.status))
            .take(MAX_ALERT_ENTRIES)
            .map(|entry| {
                json!({
                    "key_identifier": entry.key_identifier,
                    "status": entry.status.to_string(),
                    "remaining_ledgers": entry.remaining_ledgers,
                    "remaining_days": entry.remaining_days,
                })
            })
            .collect::<Vec<_>>();
        let total = report
            .entries
            .iter()
            .filter(|entry| min_level.includes(entry.status))
            .count();
        let summary = json!({
            "contract_id": report.contract_id,
            "network": report.network,
            "overall_status": report.overall_status.to_string(),
            "entries": entries,
            "omitted_entries": total.saturating_sub(MAX_ALERT_ENTRIES),
        });
        Some(match kind {
            AlertKind::Slack => json!({
                "text": format!("Soroban Sentinel alert: {} ({})", report.contract_id, report.network),
                "blocks": [{
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": format!("Soroban Sentinel alert\nContract: {}\nNetwork: {}\nStatus: {}", report.contract_id, report.network, report.overall_status)}
                }, {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": serde_json::to_string(&summary).unwrap_or_default()}
                }]
            }),
            AlertKind::Discord => json!({
                "embeds": [{
                    "title": "Soroban Sentinel alert",
                    "description": serde_json::to_string(&summary).unwrap_or_default(),
                    "color": if report.overall_status == RiskLevel::Archived || report.overall_status == RiskLevel::Critical { 15158332 } else { 16776960 }
                }]
            }),
        })
    }
}

#[async_trait]
impl AlertNotifier for WebhookAlertNotifier {
    async fn notify(
        &self,
        report: &TTLReport,
        kind: AlertKind,
        min_level: AlertMinLevel,
    ) -> SentinelResult<bool> {
        let Some(payload) = Self::payload(report, kind, min_level) else {
            return Ok(false);
        };

        // Serialize the body once so the same bytes are both signed and sent.
        let body_bytes = serde_json::to_vec(&payload)
            .map_err(|e| SentinelError::SerializationError(e.to_string()))?;

        // Build extra authentication headers from the serialized body.
        let extra_headers: Vec<(String, String)> = self
            .header_builder
            .as_ref()
            .map(|f| f(&body_bytes))
            .unwrap_or_default();

        let mut request = self
            .client
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body_bytes);

        for (name, value) in extra_headers {
            request = request.header(name, value);
        }

        let response = request
            .send()
            .await
            .map_err(|_| SentinelError::RpcConnectionTimeout("alert delivery failed".into()))?;

        if !response.status().is_success() {
            return Err(SentinelError::RpcResponseError {
                code: i64::from(response.status().as_u16()),
                message: "alert delivery failed".into(),
            });
        }
        Ok(true)
    }
}

fn invalid_url() -> SentinelError {
    SentinelError::InvalidRpcUrl(
        "alert webhook must use HTTPS, except loopback test endpoints".into(),
    )
}
