//! Integration tests for HMAC-SHA256 and bearer-token webhook authentication.
//!
//! These tests use `wiremock` to intercept outgoing HTTP requests and verify
//! that the correct authentication headers are present and cryptographically
//! valid.  The HMAC signature is verified independently (not by calling the
//! production signer) to ensure the implementation is correct end-to-end.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use assert_cmd::Command;
use sentinel_core::derive_contract_instance_key;
use serde_json::Value;
use stellar_strkey::Contract;
use stellar_xdr::curr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
    LedgerEntryData, Limits, ScAddress, ScContractInstance, ScVal, WriteXdr,
};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn instance_xdr(contract: [u8; 32]) -> String {
    LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(Hash(contract)),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::StellarAsset,
            storage: None,
        }),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

/// Spins up a mock RPC server that responds with a contract entry whose
/// `liveUntilLedgerSeq` is well below the warning threshold, ensuring the
/// scan exits with code 2 (CRITICAL) and triggers the alert webhook.
async fn start_rpc_server(contract_bytes: [u8; 32]) -> MockServer {
    let rpc = MockServer::start().await;
    let key = derive_contract_instance_key(&contract_bytes).unwrap();
    let xdr = instance_xdr(contract_bytes);
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"sequence":100,"protocolVersion":22}}),
                ),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"latestLedger":100,"entries":[{"key":key,"xdr":xdr,"liveUntilLedgerSeq":1000,"lastModifiedLedgerSeq":90}]}}),
                ),
                "getLedgers" => ResponseTemplate::new(200).set_body_json(
                    serde_json::json!({"jsonrpc":"2.0","id":1,"result":{"ledgers":[]}}),
                ),
                method => panic!("unexpected method: {method}"),
            }
        })
        .mount(&rpc)
        .await;
    rpc
}

/// Independently verifies an HMAC-SHA256 signature.
///
/// Does NOT call the production [`WebhookSigner`] — it re-implements the
/// verification using `hmac` directly so that this test validates the actual
/// bytes transmitted over the wire.
fn independent_hmac_verify(secret: &[u8], timestamp: &str, body: &[u8], signature: &str) -> bool {
    type HmacSha256 = Hmac<Sha256>;
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(timestamp.as_bytes());
    mac.update(b"\n");
    mac.update(body);
    let result = mac.finalize().into_bytes();
    let expected_hex = result.iter().fold(String::new(), |mut acc, b| {
        use std::fmt::Write;
        let _ = write!(acc, "{b:02x}");
        acc
    });
    signature == expected_hex
}

// ---------------------------------------------------------------------------
// A. HMAC-SHA256 signing
// ---------------------------------------------------------------------------

/// Verifies that a dispatched alert contains `X-Sentinel-Timestamp` and
/// `X-Sentinel-Signature` headers and that the signature is a valid HMAC-SHA256
/// over the actual request body bytes received by Wiremock.
#[tokio::test]
async fn hmac_signed_request_has_timestamp_and_valid_signature() {
    let contract_bytes = [1u8; 32];
    let contract = Contract(contract_bytes).to_string();

    let rpc = start_rpc_server(contract_bytes).await;
    let webhook = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--alert-webhook",
            &webhook.uri(),
            "--alert-kind",
            "slack",
            "--webhook-secret",
            "test-hmac-secret",
        ])
        .assert()
        .code(2);

    let requests = webhook.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1, "expected exactly one webhook request");

    let headers = &requests[0].headers;
    let timestamp = headers
        .get("x-sentinel-timestamp")
        .expect("X-Sentinel-Timestamp header must be present")
        .to_str()
        .expect("timestamp must be valid UTF-8");
    let signature = headers
        .get("x-sentinel-signature")
        .expect("X-Sentinel-Signature header must be present")
        .to_str()
        .expect("signature must be valid UTF-8");

    // Timestamp must be a valid decimal integer (Unix seconds).
    let ts_value: u64 = timestamp
        .parse()
        .expect("X-Sentinel-Timestamp must be a decimal integer");
    assert!(ts_value > 0, "timestamp must be positive");

    // Signature must be 64 lowercase hex characters (32 bytes).
    assert_eq!(signature.len(), 64, "signature must be 64 hex chars");
    assert!(
        signature.chars().all(|c| c.is_ascii_hexdigit()),
        "signature must be lowercase hex"
    );

    // Independent cryptographic verification over the exact received body.
    let body_bytes = &requests[0].body;
    assert!(
        independent_hmac_verify(b"test-hmac-secret", timestamp, body_bytes, signature),
        "HMAC-SHA256 signature must verify against the received request body"
    );
}

/// Confirms the timestamp header is a decimal string (not ISO 8601 or similar).
#[tokio::test]
async fn timestamp_header_is_decimal_unix_seconds() {
    let contract_bytes = [2u8; 32];
    let contract = Contract(contract_bytes).to_string();

    let rpc = start_rpc_server(contract_bytes).await;
    let webhook = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--alert-webhook",
            &webhook.uri(),
            "--webhook-secret",
            "ts-check-secret",
        ])
        .assert()
        .code(2);

    let requests = webhook.received_requests().await.unwrap();
    assert!(!requests.is_empty());
    let ts = requests[0]
        .headers
        .get("x-sentinel-timestamp")
        .unwrap()
        .to_str()
        .unwrap();
    // Must parse as a u64 and be greater than 0.
    let v: u64 = ts.parse().expect("timestamp must be a decimal u64");
    assert!(v > 0);
}

// ---------------------------------------------------------------------------
// B. Bearer-token authentication
// ---------------------------------------------------------------------------

/// Verifies that a configured bearer token produces the correct Authorization
/// header using the `Bearer` scheme.
#[tokio::test]
async fn bearer_token_produces_correct_authorization_header() {
    let contract_bytes = [3u8; 32];
    let contract = Contract(contract_bytes).to_string();

    let rpc = start_rpc_server(contract_bytes).await;
    let webhook = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--alert-webhook",
            &webhook.uri(),
            "--webhook-bearer-token",
            "test-bearer-token-value",
        ])
        .assert()
        .code(2);

    let requests = webhook.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let auth = requests[0]
        .headers
        .get("authorization")
        .expect("Authorization header must be present")
        .to_str()
        .expect("Authorization header must be valid UTF-8");
    assert_eq!(auth, "Bearer test-bearer-token-value");
}

/// Confirms no HMAC headers appear when only a bearer token is configured.
#[tokio::test]
async fn bearer_only_does_not_add_hmac_headers() {
    let contract_bytes = [4u8; 32];
    let contract = Contract(contract_bytes).to_string();

    let rpc = start_rpc_server(contract_bytes).await;
    let webhook = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--alert-webhook",
            &webhook.uri(),
            "--webhook-bearer-token",
            "only-token",
        ])
        .assert()
        .code(2);

    let requests = webhook.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].headers.get("x-sentinel-timestamp").is_none(),
        "X-Sentinel-Timestamp must not be present without a webhook secret"
    );
    assert!(
        requests[0].headers.get("x-sentinel-signature").is_none(),
        "X-Sentinel-Signature must not be present without a webhook secret"
    );
}

// ---------------------------------------------------------------------------
// C. Combined authentication
// ---------------------------------------------------------------------------

/// Verifies that configuring both a webhook secret and bearer token results in
/// all three authentication headers present in a single dispatched request.
#[tokio::test]
async fn combined_auth_produces_all_three_headers() {
    let contract_bytes = [5u8; 32];
    let contract = Contract(contract_bytes).to_string();

    let rpc = start_rpc_server(contract_bytes).await;
    let webhook = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--alert-webhook",
            &webhook.uri(),
            "--webhook-secret",
            "combined-secret",
            "--webhook-bearer-token",
            "combined-token",
        ])
        .assert()
        .code(2);

    let requests = webhook.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);

    let headers = &requests[0].headers;

    // All three authentication headers must be present.
    let timestamp = headers
        .get("x-sentinel-timestamp")
        .expect("X-Sentinel-Timestamp must be present")
        .to_str()
        .unwrap();
    let signature = headers
        .get("x-sentinel-signature")
        .expect("X-Sentinel-Signature must be present")
        .to_str()
        .unwrap();
    let auth = headers
        .get("authorization")
        .expect("Authorization must be present")
        .to_str()
        .unwrap();

    // Authorization header uses the Bearer scheme.
    assert_eq!(auth, "Bearer combined-token");

    // HMAC signature must verify against the received body.
    assert!(independent_hmac_verify(
        b"combined-secret",
        timestamp,
        &requests[0].body,
        signature
    ));
}

// ---------------------------------------------------------------------------
// D. Backward compatibility
// ---------------------------------------------------------------------------

/// Verifies that webhook requests succeed when no authentication is configured,
/// preserving the original unauthenticated behaviour.
#[tokio::test]
async fn unauthenticated_request_succeeds_without_auth_headers() {
    let contract_bytes = [6u8; 32];
    let contract = Contract(contract_bytes).to_string();

    let rpc = start_rpc_server(contract_bytes).await;
    let webhook = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    // No --webhook-secret and no --webhook-bearer-token.
    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--alert-webhook",
            &webhook.uri(),
        ])
        .assert()
        .code(2);

    let requests = webhook.received_requests().await.unwrap();
    assert_eq!(
        requests.len(),
        1,
        "unauthenticated request must be delivered"
    );

    let headers = &requests[0].headers;
    assert!(
        headers.get("x-sentinel-timestamp").is_none(),
        "no HMAC timestamp without secret"
    );
    assert!(
        headers.get("x-sentinel-signature").is_none(),
        "no HMAC signature without secret"
    );
    assert!(
        headers.get("authorization").is_none(),
        "no Authorization header without bearer token"
    );
}

/// Verifies that existing payload formats are unchanged — the body must still
/// be valid JSON parseable as a Slack-format alert.
#[tokio::test]
async fn payload_format_unchanged_with_hmac_signing() {
    let contract_bytes = [7u8; 32];
    let contract = Contract(contract_bytes).to_string();

    let rpc = start_rpc_server(contract_bytes).await;
    let webhook = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--alert-webhook",
            &webhook.uri(),
            "--alert-kind",
            "slack",
            "--webhook-secret",
            "payload-compat-secret",
        ])
        .assert()
        .code(2);

    let requests = webhook.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);

    // Body must still be valid JSON with the Slack blocks structure.
    let body: Value = serde_json::from_slice(&requests[0].body).expect("body must be valid JSON");
    assert!(
        body["text"].is_string(),
        "Slack payload must have a 'text' field"
    );
    assert!(
        body["blocks"].is_array(),
        "Slack payload must have a 'blocks' array"
    );
}

// ---------------------------------------------------------------------------
// E. CLI configuration — env vars
// ---------------------------------------------------------------------------

/// Verifies that SENTINEL_WEBHOOK_SECRET env var is recognized and produces
/// HMAC headers.
#[tokio::test]
async fn env_var_webhook_secret_is_recognized() {
    let contract_bytes = [9u8; 32];
    let contract = Contract(contract_bytes).to_string();

    let rpc = start_rpc_server(contract_bytes).await;
    let webhook = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--alert-webhook",
            &webhook.uri(),
        ])
        .env("SENTINEL_WEBHOOK_SECRET", "env-secret-value")
        .assert()
        .code(2);

    let requests = webhook.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);

    let headers = &requests[0].headers;
    let timestamp = headers
        .get("x-sentinel-timestamp")
        .expect("SENTINEL_WEBHOOK_SECRET must enable X-Sentinel-Timestamp")
        .to_str()
        .unwrap();
    let signature = headers
        .get("x-sentinel-signature")
        .expect("SENTINEL_WEBHOOK_SECRET must enable X-Sentinel-Signature")
        .to_str()
        .unwrap();

    assert!(independent_hmac_verify(
        b"env-secret-value",
        timestamp,
        &requests[0].body,
        signature
    ));
}

/// Verifies that SENTINEL_WEBHOOK_BEARER_TOKEN env var is recognized.
#[tokio::test]
async fn env_var_bearer_token_is_recognized() {
    let contract_bytes = [10u8; 32];
    let contract = Contract(contract_bytes).to_string();

    let rpc = start_rpc_server(contract_bytes).await;
    let webhook = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--alert-webhook",
            &webhook.uri(),
        ])
        .env("SENTINEL_WEBHOOK_BEARER_TOKEN", "env-bearer-value")
        .assert()
        .code(2);

    let requests = webhook.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let auth = requests[0]
        .headers
        .get("authorization")
        .expect("SENTINEL_WEBHOOK_BEARER_TOKEN must set Authorization header")
        .to_str()
        .unwrap();
    assert_eq!(auth, "Bearer env-bearer-value");
}

/// Verifies that an explicit CLI argument takes precedence over the
/// corresponding environment variable (clap's standard precedence).
#[tokio::test]
async fn explicit_arg_takes_precedence_over_env_var() {
    let contract_bytes = [11u8; 32];
    let contract = Contract(contract_bytes).to_string();

    let rpc = start_rpc_server(contract_bytes).await;
    let webhook = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&webhook)
        .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "scan",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--alert-webhook",
            &webhook.uri(),
            "--webhook-bearer-token",
            "explicit-token",
        ])
        .env(
            "SENTINEL_WEBHOOK_BEARER_TOKEN",
            "env-token-should-be-ignored",
        )
        .assert()
        .code(2);

    let requests = webhook.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let auth = requests[0]
        .headers
        .get("authorization")
        .unwrap()
        .to_str()
        .unwrap();
    // Explicit argument wins.
    assert_eq!(auth, "Bearer explicit-token");
}
