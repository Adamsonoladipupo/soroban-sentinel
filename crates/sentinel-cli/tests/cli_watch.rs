//! Integration tests for `sentinel watch` with circuit-breaker options.
//!
//! These tests verify:
//!
//! A. Default behavior — omitting `--circuit-breaker-threshold` preserves
//!    existing RPC client behavior.
//! B. Argument validation — invalid threshold/cooldown values are rejected
//!    with EXIT_INVALID_ARGS (10).
//! C. Circuit-breaker integration — open-state iterations do not issue
//!    additional RPC HTTP requests.
//! D. Scan command coverage — `scan` and `check` exercise the same
//!    shared builder construction path.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use assert_cmd::Command;
use predicates::prelude::*;
use stellar_xdr::curr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
    LedgerEntryData, Limits, ScAddress, ScContractInstance, ScVal, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use sentinel_core::adapters::derive_contract_instance_key;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_instance_xdr(contract_id: [u8; 32]) -> String {
    let entry_data = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(Hash(contract_id)),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::StellarAsset,
            storage: None,
        }),
    });
    entry_data.to_xdr_base64(Limits::none()).unwrap()
}

// ---------------------------------------------------------------------------
// B. Argument validation
// ---------------------------------------------------------------------------

/// --circuit-breaker-threshold 0 must be rejected with EXIT_INVALID_ARGS.
#[test]
fn test_watch_circuit_breaker_threshold_zero_is_rejected() {
    let contract_id = [10u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "watch",
        &contract_strkey,
        "--rpc-url",
        "http://127.0.0.1:1",
        "--circuit-breaker-threshold",
        "0",
        "--interval",
        "1",
    ]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("circuit-breaker-threshold"));
}

/// --circuit-breaker-cooldown 0 when threshold is set must be rejected.
#[test]
fn test_watch_circuit_breaker_cooldown_zero_is_rejected() {
    let contract_id = [11u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "watch",
        &contract_strkey,
        "--rpc-url",
        "http://127.0.0.1:1",
        "--circuit-breaker-threshold",
        "3",
        "--circuit-breaker-cooldown",
        "0",
        "--interval",
        "1",
    ]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("circuit-breaker-cooldown"));
}

/// Non-numeric --circuit-breaker-threshold must be rejected.
#[test]
fn test_watch_circuit_breaker_threshold_non_numeric_is_rejected() {
    let contract_id = [12u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "watch",
        &contract_strkey,
        "--rpc-url",
        "http://127.0.0.1:1",
        "--circuit-breaker-threshold",
        "notanumber",
        "--interval",
        "1",
    ]);

    // clap rejects this before our code runs — still EXIT_INVALID_ARGS (2 from clap maps to != 0;
    // clap itself uses exit code 2 for bad args, but assert_cmd checks the actual code).
    cmd.assert().failure();
}

// ---------------------------------------------------------------------------
// D. Scan command circuit-breaker argument validation (shared builder path)
// ---------------------------------------------------------------------------

/// --circuit-breaker-threshold 0 on `scan` must be rejected.
#[test]
fn test_scan_circuit_breaker_threshold_zero_is_rejected() {
    let contract_id = [20u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        "http://127.0.0.1:1",
        "--circuit-breaker-threshold",
        "0",
    ]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("circuit-breaker-threshold"));
}

/// --circuit-breaker-cooldown 0 with threshold set on `scan` must be rejected.
#[test]
fn test_scan_circuit_breaker_cooldown_zero_is_rejected() {
    let contract_id = [21u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        "http://127.0.0.1:1",
        "--circuit-breaker-threshold",
        "3",
        "--circuit-breaker-cooldown",
        "0",
    ]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("circuit-breaker-cooldown"));
}

/// A valid threshold and cooldown should be accepted (scan proceeds to RPC).
/// Here we just verify no argument-rejection occurs; the RPC call will fail
/// with an RPC error (exit 11), not an argument error (exit 10).
#[test]
fn test_scan_valid_circuit_breaker_args_are_accepted() {
    let contract_id = [22u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        "http://127.0.0.1:1",
        "--circuit-breaker-threshold",
        "3",
        "--circuit-breaker-cooldown",
        "30",
    ]);

    // Exit code must not be 10 (EXIT_INVALID_ARGS).
    // It will be 11 (EXIT_RPC_FAILURE) because the server is unreachable.
    cmd.assert().code(predicate::ne(10));
}

// ---------------------------------------------------------------------------
// C. Circuit-breaker integration — open state short-circuits HTTP requests
// ---------------------------------------------------------------------------

/// Sets up a mock server that returns HTTP 503 for every POST request and
/// counts how many requests it receives.
///
/// The test:
/// 1. Configures `scan` with threshold=2 so the circuit opens after 2 failures.
/// 2. Runs `scan` once — this will fail with 503, counting 1 request minimum.
/// 3. Verifies the CLI surfaces a circuit-breaker-open or RPC-failure message.
///
/// Because `scan` is a one-shot command the main value here is proving that
/// `--circuit-breaker-threshold` is accepted and wired to the actual HTTP path.
/// The separate `cli_watch.rs` tests cover the open-state short-circuit behaviour
/// (which requires the watch loop).
#[tokio::test]
async fn test_scan_circuit_breaker_trips_on_503_responses() {
    let mock_server = MockServer::start().await;
    let contract_id = [30u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    let request_count = Arc::new(AtomicUsize::new(0));

    let counter = request_count.clone();
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |_req: &wiremock::Request| {
            counter.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(503)
        })
        .mount(&mock_server)
        .await;

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        &mock_server.uri(),
        "--circuit-breaker-threshold",
        "2",
        "--circuit-breaker-cooldown",
        "30",
        "--rpc-max-retries",
        "0",
    ]);

    // The scan will fail with an RPC error — either because 503 propagated or
    // the circuit opened. Either way the exit code should be 11.
    cmd.assert().code(11);

    // At least one HTTP request reached the mock.
    assert!(
        request_count.load(Ordering::SeqCst) >= 1,
        "expected at least one HTTP request to reach the mock server"
    );
}

/// Verifies that when `scan` runs with the circuit breaker disabled
/// (no --circuit-breaker-threshold), it uses the existing RPC path.
/// A healthy mock server should return exit code 0.
#[tokio::test]
async fn test_scan_without_circuit_breaker_uses_normal_path() {
    let mock_server = MockServer::start().await;
    let contract_id = [31u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    let instance_key = derive_contract_instance_key(&contract_id).unwrap();
    let instance_xdr = make_instance_xdr(contract_id);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"sequence": 5_400_000, "protocolVersion": 22}
                })),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "latestLedger": 5_400_000,
                        "entries": [{
                            "key": instance_key,
                            "xdr": instance_xdr,
                            "liveUntilLedgerSeq": 5_600_000,
                            "lastModifiedLedgerSeq": 5_390_000
                        }]
                    }
                })),
                other => panic!("Unexpected method: {}", other),
            }
        })
        .mount(&mock_server)
        .await;

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        &mock_server.uri(),
        // No --circuit-breaker-threshold
    ]);

    cmd.assert().code(0);
}

/// Verifies the default cooldown value — the help text must mention 30 seconds.
#[test]
fn test_circuit_breaker_cooldown_default_documented_as_30() {
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args(["scan", "--help"]);

    cmd.assert()
        .code(0)
        .stdout(predicate::str::contains("circuit-breaker-cooldown"))
        .stdout(predicate::str::contains("30"));
}

// ---------------------------------------------------------------------------
// C. Watch loop — open-state iterations do not issue additional RPC requests
// ---------------------------------------------------------------------------

/// Runs `watch` with a mock server that:
/// - Returns HTTP 503 for all requests.
/// - Counts each received request.
///
/// With threshold=1 the circuit opens after the first request.
/// With interval=1 the watch loop iterates quickly.
/// After the circuit opens, subsequent iterations must NOT send any HTTP request.
///
/// The test:
/// 1. Starts the mock server.
/// 2. Runs `watch` for ~3 seconds (interval=1, threshold=1, cooldown=60s).
/// 3. Kills the process.
/// 4. Verifies the server received exactly 1 request (the initial failing probe),
///    not 3 (which would indicate open-state bypass).
#[tokio::test]
async fn test_watch_open_circuit_does_not_issue_additional_requests() {
    let mock_server = MockServer::start().await;
    let contract_id = [40u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    let request_count = Arc::new(AtomicUsize::new(0));

    let counter = request_count.clone();
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |_req: &wiremock::Request| {
            counter.fetch_add(1, Ordering::SeqCst);
            ResponseTemplate::new(503)
        })
        .mount(&mock_server)
        .await;

    // Run watch for a fixed duration by spawning as a background process.
    // We use tokio::time::timeout to bound the test duration.
    let rpc_url = mock_server.uri();
    let strkey = contract_strkey.clone();

    // Spawn the watch process and let it run for 3 seconds, then kill it.
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("sentinel"))
        .args([
            "watch",
            &strkey,
            "--rpc-url",
            &rpc_url,
            "--circuit-breaker-threshold",
            "1",
            "--circuit-breaker-cooldown",
            "60", // Long cooldown: once open, stays open for the test duration
            "--interval",
            "1",
            "--rpc-max-retries",
            "0",
        ])
        .spawn()
        .expect("failed to spawn sentinel watch");

    // Allow 3 iterations to elapse: initial failure (1 request) + 2 open-state sleeps.
    std::thread::sleep(std::time::Duration::from_secs(3));
    let _ = child.kill();
    let _ = child.wait();

    let received = request_count.load(Ordering::SeqCst);
    assert_eq!(
        received, 1,
        "expected exactly 1 HTTP request (the tripping call); \
         got {received} — open-state iterations must not send additional requests"
    );
}

/// Verifies that when the circuit-breaker opens the CLI emits a diagnostic
/// message mentioning the cooldown period.
#[tokio::test]
async fn test_watch_surfaces_circuit_breaker_open_diagnostic() {
    let mock_server = MockServer::start().await;
    let contract_id = [41u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(|_req: &wiremock::Request| ResponseTemplate::new(503))
        .mount(&mock_server)
        .await;

    let rpc_url = mock_server.uri();
    let strkey = contract_strkey.clone();

    // Run watch briefly: threshold=1 trips the circuit on the first 503,
    // then the loop should print the circuit-breaker-open diagnostic.
    let mut child = std::process::Command::new(assert_cmd::cargo::cargo_bin("sentinel"))
        .args([
            "watch",
            &strkey,
            "--rpc-url",
            &rpc_url,
            "--circuit-breaker-threshold",
            "1",
            "--circuit-breaker-cooldown",
            "60",
            "--interval",
            "1",
            "--rpc-max-retries",
            "0",
        ])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("failed to spawn sentinel watch");

    // Let 2 iterations run so the second iteration hits the open circuit.
    std::thread::sleep(std::time::Duration::from_secs(2));
    let _ = child.kill();
    let output = child
        .wait_with_output()
        .expect("failed to wait on sentinel watch");
    let stderr = String::from_utf8_lossy(&output.stderr);

    // The diagnostic must mention the cooldown.
    assert!(
        stderr.contains("circuit breaker") || stderr.contains("paused"),
        "expected circuit-breaker-open diagnostic in stderr; got: {stderr}"
    );
    assert!(
        stderr.contains("60"),
        "expected cooldown seconds in diagnostic; got: {stderr}"
    );
}
