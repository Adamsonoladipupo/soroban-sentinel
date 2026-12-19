use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use sentinel_core::adapters::{RetryPolicy, SorobanRpcClient};
use sentinel_core::error::SentinelError;
use sentinel_core::ports::LedgerReader;

#[tokio::test]
async fn test_retry_recovery_after_two_http_503_failures() {
    let mock_server = MockServer::start().await;

    let call_count = Arc::new(AtomicU32::new(0));
    let call_count_clone = Arc::clone(&call_count);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |_: &wiremock::Request| {
            let attempt = call_count_clone.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt < 3 {
                // Fail attempts 1 and 2 with HTTP 503 Service Unavailable
                ResponseTemplate::new(503)
            } else {
                // Succeed on attempt 3 with HTTP 200
                let body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": 5550000,
                        "protocolVersion": 22
                    }
                });
                ResponseTemplate::new(200).set_body_json(body)
            }
        })
        .expect(3) // Exactly 3 attempts expected
        .mount(&mock_server)
        .await;

    let client = SorobanRpcClient::new(mock_server.uri()).with_retry_policy(RetryPolicy {
        max_retries: 3,
        base_delay: Duration::from_millis(5),
        ..Default::default()
    });

    let ledger_info = client
        .get_latest_ledger()
        .await
        .expect("Should succeed on 3rd attempt after two 503 errors");

    assert_eq!(ledger_info.sequence, 5550000);
    assert_eq!(ledger_info.protocol_version, 22);
    assert_eq!(call_count.load(Ordering::SeqCst), 3);

    mock_server.verify().await;
}

#[tokio::test]
async fn test_retry_recovery_after_http_429_rate_limiting() {
    let mock_server = MockServer::start().await;

    let call_count = Arc::new(AtomicU32::new(0));
    let call_count_clone = Arc::clone(&call_count);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |_: &wiremock::Request| {
            let attempt = call_count_clone.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt == 1 {
                // Fail attempt 1 with HTTP 429 Too Many Requests
                ResponseTemplate::new(429)
            } else {
                // Succeed on attempt 2
                let body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": 6000000,
                        "protocolVersion": 22
                    }
                });
                ResponseTemplate::new(200).set_body_json(body)
            }
        })
        .expect(2)
        .mount(&mock_server)
        .await;

    let client = SorobanRpcClient::new(mock_server.uri()).with_retry_policy(RetryPolicy {
        max_retries: 3,
        base_delay: Duration::from_millis(5),
        ..Default::default()
    });

    let ledger_info = client
        .get_latest_ledger()
        .await
        .expect("Should succeed on 2nd attempt after 429 rate limit");

    assert_eq!(ledger_info.sequence, 6000000);
    assert_eq!(call_count.load(Ordering::SeqCst), 2);

    mock_server.verify().await;
}

#[tokio::test]
async fn test_retry_exhaustion_propagates_error() {
    let mock_server = MockServer::start().await;

    // Constantly returns HTTP 503
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(503))
        .expect(3)
        .mount(&mock_server)
        .await;

    let client = SorobanRpcClient::new(mock_server.uri()).with_retry_policy(RetryPolicy {
        max_retries: 3,
        base_delay: Duration::from_millis(5),
        ..Default::default()
    });

    let result = client.get_latest_ledger().await;

    assert!(
        matches!(
            result,
            Err(SentinelError::RpcResponseError { code: 503, .. })
        ),
        "Expected RpcResponseError with code 503, got: {:?}",
        result
    );

    mock_server.verify().await;
}

#[tokio::test]
async fn test_retry_after_header_is_honoured() {
    let mock_server = MockServer::start().await;

    let call_count = Arc::new(AtomicU32::new(0));
    let call_count_clone = Arc::clone(&call_count);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |_: &wiremock::Request| {
            let attempt = call_count_clone.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt == 1 {
                // Return 429 with Retry-After: 0 seconds (valid delta-seconds)
                ResponseTemplate::new(429).append_header("Retry-After", "0")
            } else {
                let body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": 7000000,
                        "protocolVersion": 22
                    }
                });
                ResponseTemplate::new(200).set_body_json(body)
            }
        })
        .expect(2)
        .mount(&mock_server)
        .await;

    let client = SorobanRpcClient::new(mock_server.uri())
        .with_retry_policy(RetryPolicy::default().with_max_delay(Duration::from_millis(50)));

    let ledger_info = client
        .get_latest_ledger()
        .await
        .expect("Should succeed after honoured Retry-After");

    assert_eq!(ledger_info.sequence, 7000000);
    assert_eq!(call_count.load(Ordering::SeqCst), 2);
    mock_server.verify().await;
}

#[tokio::test]
async fn test_retry_after_header_clamped_to_max_delay() {
    let mock_server = MockServer::start().await;

    let call_count = Arc::new(AtomicU32::new(0));
    let call_count_clone = Arc::clone(&call_count);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |_: &wiremock::Request| {
            let attempt = call_count_clone.fetch_add(1, Ordering::SeqCst) + 1;
            if attempt == 1 {
                // Hostile server specifies 86400s (24 hours)
                ResponseTemplate::new(429).append_header("Retry-After", "86400")
            } else {
                let body = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": 8000000,
                        "protocolVersion": 22
                    }
                });
                ResponseTemplate::new(200).set_body_json(body)
            }
        })
        .expect(2)
        .mount(&mock_server)
        .await;

    let start = std::time::Instant::now();
    // Clamped to 10ms max_delay
    let client = SorobanRpcClient::new(mock_server.uri())
        .with_retry_policy(RetryPolicy::default().with_max_delay(Duration::from_millis(10)));

    let ledger_info = client
        .get_latest_ledger()
        .await
        .expect("Should succeed quickly because hostile Retry-After was clamped to max_delay");

    assert_eq!(ledger_info.sequence, 8000000);
    assert_eq!(call_count.load(Ordering::SeqCst), 2);
    assert!(start.elapsed() < Duration::from_secs(5));
    mock_server.verify().await;
}

#[tokio::test]
async fn test_attempt_count_equals_configured_retries() {
    let mock_server = MockServer::start().await;

    // Configured max attempts = 4
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(503))
        .expect(4)
        .mount(&mock_server)
        .await;

    let policy = RetryPolicy {
        max_retries: 4,
        base_delay: Duration::from_millis(5),
        ..Default::default()
    };

    let client = SorobanRpcClient::new(mock_server.uri()).with_retry_policy(policy);

    let result = client.get_latest_ledger().await;
    assert!(matches!(
        result,
        Err(SentinelError::RpcResponseError { code: 503, .. })
    ));

    mock_server.verify().await;
}

#[tokio::test]
async fn test_request_timeout_fires_with_configured_value() {
    let mock_server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "sequence": 9000000, "protocolVersion": 22 }
                }))
                .set_delay(Duration::from_millis(300)),
        )
        .mount(&mock_server)
        .await;

    // Request timeout configured to 50ms (less than server delay of 300ms)
    let policy = RetryPolicy {
        max_retries: 1, // 1 attempt only
        ..Default::default()
    };

    let client = SorobanRpcClient::new_with_timeout(mock_server.uri(), Duration::from_millis(50))
        .with_retry_policy(policy);

    let result = client.get_latest_ledger().await;
    assert!(
        matches!(result, Err(SentinelError::RpcConnectionTimeout(_))),
        "Expected timeout error, got: {:?}",
        result
    );
}

use sentinel_core::adapters::{default_user_agent, RpcClientConfig};
use std::sync::Mutex;

#[tokio::test]
async fn test_default_user_agent_sent() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"sequence": 1, "protocolVersion": 22}
        })))
        .mount(&mock_server)
        .await;
    let client = SorobanRpcClient::new(mock_server.uri());
    client.get_latest_ledger().await.unwrap();
    let requests = mock_server.received_requests().await.unwrap();
    let ua = requests[0]
        .headers
        .get("user-agent")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(ua, default_user_agent());
    assert!(ua.starts_with("soroban-sentinel/"));
}

#[tokio::test]
async fn test_custom_config_headers_keepalive_pool_and_telemetry() {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "jsonrpc": "2.0", "id": 1,
            "result": {"sequence": 2, "protocolVersion": 22}
        })))
        .mount(&mock_server)
        .await;
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen);
    let config = RpcClientConfig {
        timeout: Duration::from_secs(5),
        user_agent: Some("my-daemon/1.0".to_string()),
        extra_headers: vec![
            ("x-api-key".to_string(), "secret-value".to_string()),
            ("x-tenant".to_string(), "acme".to_string()),
        ],
        tcp_keepalive: Some(Duration::from_secs(30)),
        http2_keep_alive_interval: Some(Duration::from_secs(15)),
        http2_keep_alive_timeout: Some(Duration::from_secs(5)),
        pool_idle_timeout: Some(Duration::from_secs(60)),
        pool_max_idle_per_host: Some(4),
        telemetry_hook: Some(Arc::new(move |t| {
            seen_clone
                .lock()
                .unwrap()
                .push((t.method.clone(), t.success));
        })),
    };
    // Auth-like header values are redacted in Debug output.
    assert!(!format!("{config:?}").contains("secret-value"));
    let client = SorobanRpcClient::with_config(mock_server.uri(), config).unwrap();
    // Two calls reuse the pooled client/connection configuration.
    client.get_latest_ledger().await.unwrap();
    client.get_latest_ledger().await.unwrap();
    let requests = mock_server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 2);
    for req in &requests {
        assert_eq!(req.headers.get("user-agent").unwrap(), "my-daemon/1.0");
        assert_eq!(req.headers.get("x-api-key").unwrap(), "secret-value");
        assert_eq!(req.headers.get("x-tenant").unwrap(), "acme");
    }
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 2);
    assert!(seen.iter().all(|(m, ok)| m == "getLatestLedger" && *ok));
}

#[test]
fn test_invalid_header_config_rejected() {
    let config = RpcClientConfig {
        extra_headers: vec![("bad header name".to_string(), "x".to_string())],
        ..Default::default()
    };
    let result = SorobanRpcClient::with_config("http://localhost:8000", config);
    assert!(matches!(result, Err(SentinelError::SerializationError(_))));
    let config = RpcClientConfig {
        user_agent: Some("bad\nagent".to_string()),
        ..Default::default()
    };
    let result = SorobanRpcClient::with_config("http://localhost:8000", config);
    assert!(matches!(result, Err(SentinelError::SerializationError(_))));
}
