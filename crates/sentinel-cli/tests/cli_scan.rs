use assert_cmd::Command;
use predicates::prelude::*;
use stellar_xdr::curr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
    LedgerEntryData, Limits, ScAddress, ScContractInstance, ScVal, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use sentinel_core::adapters::derive_contract_instance_key;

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

// Test A: Valid scan returning mock OK entries -> asserts stdout table and exit code 0
#[tokio::test]
async fn test_cli_scan_ok_entries_returns_exit_code_0() {
    let mock_server = MockServer::start().await;
    let contract_id = [1u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    let instance_key = derive_contract_instance_key(&contract_id).unwrap();
    let instance_xdr = make_instance_xdr(contract_id);

    // Live until 5,600,000 -> 200,000 ledgers remaining (> 120,960) -> OK
    let live_until = 5_600_000;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": 5_400_000,
                        "protocolVersion": 22
                    }
                })),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "latestLedger": 5_400_000,
                        "entries": [{
                            "key": instance_key,
                            "xdr": instance_xdr,
                            "liveUntilLedgerSeq": live_until,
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
        "--format",
        "text",
    ]);

    cmd.assert()
        .code(0)
        .stdout(predicate::str::contains(&contract_strkey))
        .stdout(predicate::str::contains("Entry Description"))
        .stdout(predicate::str::contains("Live Until Ledger"))
        .stdout(predicate::str::contains("Contract Instance"))
        .stdout(predicate::str::contains(
            "Summary: 1 entries checked. 1 OK, 0 WARN, 0 CRITICAL/ARCHIVED.",
        ));
}

// Test B: Valid scan returning mock WARN entries -> asserts exit code 1
#[tokio::test]
async fn test_cli_scan_warn_entries_returns_exit_code_1() {
    let mock_server = MockServer::start().await;
    let contract_id = [2u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    let instance_key = derive_contract_instance_key(&contract_id).unwrap();
    let instance_xdr = make_instance_xdr(contract_id);

    // Live until 5,500,000 -> 100,000 ledgers remaining (< 120,960 and >= 34,560) -> WARN
    let live_until = 5_500_000;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": 5_400_000,
                        "protocolVersion": 22
                    }
                })),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "latestLedger": 5_400_000,
                        "entries": [{
                            "key": instance_key,
                            "xdr": instance_xdr,
                            "liveUntilLedgerSeq": live_until,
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
    cmd.args(["scan", &contract_strkey, "--rpc-url", &mock_server.uri()]);

    cmd.assert()
        .code(1)
        .stdout(predicate::str::contains("WARN"))
        .stdout(predicate::str::contains(
            "Summary: 1 entries checked. 0 OK, 1 WARN, 0 CRITICAL/ARCHIVED.",
        ));
}

// Test C: Valid scan with --format json -> parses stdout as valid JSON
#[tokio::test]
async fn test_cli_scan_json_format_outputs_valid_schema() {
    let mock_server = MockServer::start().await;
    let contract_id = [3u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    let _instance_key = derive_contract_instance_key(&contract_id).unwrap();
    let instance_xdr = make_instance_xdr(contract_id);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": 5_400_000,
                        "protocolVersion": 22
                    }
                })),
                "getLedgerEntries" => {
                    let keys = body["params"]["keys"].as_array().unwrap();
                    let mut entries = vec![];
                    for k in keys {
                        entries.push(serde_json::json!({
                            "key": k,
                            "xdr": instance_xdr,
                            "liveUntilLedgerSeq": 5_600_000,
                            "lastModifiedLedgerSeq": 5_390_000
                        }));
                    }
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "latestLedger": 5_400_000,
                            "entries": entries
                        }
                    }))
                }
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
        "--format",
        "json",
    ]);

    let assert = cmd.assert().code(0);
    let stdout_bytes = assert.get_output().stdout.clone();
    let parsed: serde_json::Value =
        serde_json::from_slice(&stdout_bytes).expect("Stdout must be valid JSON");

    assert_eq!(parsed["contract_id"], contract_strkey);
    assert_eq!(parsed["latest_ledger"], 5_400_000);
    assert_eq!(parsed["summary"]["total_entries"], 1);
    assert_eq!(parsed["summary"]["ok"], 1);
    assert_eq!(parsed["entries"].as_array().unwrap().len(), 1);
    assert_eq!(parsed["entries"][0]["identifier"], "instance");
}

// Test D: Malformed Strkey -> asserts stderr error message and exit code 10
#[test]
fn test_cli_scan_malformed_strkey_returns_exit_code_10() {
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args(["scan", "INVALID_STRKEY_NOT_CONTRACT"]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("Invalid contract address"));
}

// Test E: Unreachable RPC -> asserts exit code 11
#[test]
fn test_cli_scan_unreachable_rpc_returns_exit_code_11() {
    let contract_id = [4u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args(["scan", &contract_strkey, "--rpc-url", "http://127.0.0.1:1"]);

    cmd.assert()
        .code(11)
        .stderr(predicate::str::contains("Error"));
}

// Test F: Invalid RPC URL scheme -> asserts stderr error message and exit code 10
#[test]
fn test_cli_scan_invalid_rpc_scheme_returns_exit_code_10() {
    let contract_id = [5u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args(["scan", &contract_strkey, "--rpc-url", "file:///etc/passwd"]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("Unsupported scheme"));
}

// Test G: Contradictory threshold arguments -> asserts exit code 10
#[test]
fn test_cli_scan_contradictory_thresholds_returns_exit_code_10() {
    let contract_id = [6u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--threshold",
        "10000",
        "--critical-threshold",
        "20000",
    ]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("strictly less than"));
}

// Test H: Malformed JSON from RPC endpoint -> asserts exit code 11 (EXIT_RPC_FAILURE)
#[tokio::test]
async fn test_cli_scan_malformed_rpc_json_returns_exit_code_11() {
    let mock_server = MockServer::start().await;
    let contract_id = [7u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_string("THIS IS NOT JSON"))
        .mount(&mock_server)
        .await;

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        &mock_server.uri(),
        "--format",
        "json",
    ]);

    cmd.assert()
        .code(11)
        .stderr(predicate::str::contains(
            "Failed to parse JSON-RPC response",
        ))
        .stdout(predicate::str::is_empty());
}

// Test I: Missing required CONTRACT_ID -> asserts exit code 10 (EXIT_INVALID_ARGS)
#[test]
fn test_cli_scan_missing_contract_id_returns_exit_code_10() {
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args(["scan"]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("<CONTRACT_ID>"));
}

// Test J: CLI help and version flags continue to exit 0
#[test]
fn test_cli_help_and_version_flags_return_exit_code_0() {
    // Root --help
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.arg("--help");
    cmd.assert()
        .code(0)
        .stdout(predicate::str::contains("Usage:"));

    // Root --version
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.arg("--version");
    cmd.assert()
        .code(0)
        .stdout(predicate::str::contains("sentinel"));

    // Subcommand scan --help
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args(["scan", "--help"]);
    cmd.assert()
        .code(0)
        .stdout(predicate::str::contains("<CONTRACT_ID>"));
}

// Test K: Critical risk entries -> asserts exit code 2 (EXIT_CRITICAL_OR_ARCHIVED)
#[tokio::test]
async fn test_cli_scan_critical_entries_returns_exit_code_2() {
    let mock_server = MockServer::start().await;
    let contract_id = [8u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    let instance_key = derive_contract_instance_key(&contract_id).unwrap();
    let instance_xdr = make_instance_xdr(contract_id);

    // Live until 5,410,000 -> 10,000 ledgers remaining (< 34,560) -> CRITICAL
    let live_until = 5_410_000;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": 5_400_000,
                        "protocolVersion": 22
                    }
                })),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "latestLedger": 5_400_000,
                        "entries": [{
                            "key": instance_key,
                            "xdr": instance_xdr,
                            "liveUntilLedgerSeq": live_until,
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
    cmd.args(["scan", &contract_strkey, "--rpc-url", &mock_server.uri()]);

    cmd.assert()
        .code(2)
        .stdout(predicate::str::contains("CRITICAL"))
        .stdout(predicate::str::contains(
            "Summary: 1 entries checked. 0 OK, 0 WARN, 1 CRITICAL/ARCHIVED.",
        ));
}

// Test L: Scan with typed key expression --key-expr
#[tokio::test]
async fn test_cli_scan_with_key_expr_success() {
    let mock_server = MockServer::start().await;
    let contract_id = [9u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    let _instance_key = derive_contract_instance_key(&contract_id).unwrap();
    let instance_xdr = make_instance_xdr(contract_id);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "sequence": 5_400_000, "protocolVersion": 22 }
                })),
                "getLedgerEntries" => {
                    let keys = body["params"]["keys"].as_array().unwrap();
                    let mut entries = vec![];
                    for k in keys {
                        entries.push(serde_json::json!({
                            "key": k,
                            "xdr": instance_xdr,
                            "liveUntilLedgerSeq": 5_600_000,
                            "lastModifiedLedgerSeq": 5_390_000
                        }));
                    }
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "latestLedger": 5_400_000,
                            "entries": entries
                        }
                    }))
                }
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
        "--key-expr",
        "sym:Balance",
        "--format",
        "json",
    ]);

    cmd.assert()
        .code(0)
        .stdout(predicate::str::contains("persistent:sym:Balance"));
}

// Test M: Scan with malformed --key-expr returns exit code 10
#[test]
fn test_cli_scan_malformed_key_expr_returns_exit_code_10() {
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        "--key-expr",
        "badprefix:123",
    ]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("Unknown key expression prefix"));
}

// Test N: Invalid --rpc-timeout or --rpc-max-retries bounds return exit code 10
#[test]
fn test_cli_scan_invalid_rpc_bounds_returns_exit_code_10() {
    // Timeout 0
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        "--rpc-timeout",
        "0",
    ]);
    cmd.assert().code(10).stderr(predicate::str::contains(
        "--rpc-timeout must be between 1 and 120",
    ));

    // Retries 11
    let mut cmd2 = Command::cargo_bin("sentinel").unwrap();
    cmd2.args([
        "scan",
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        "--rpc-max-retries",
        "15",
    ]);
    cmd2.assert().code(10).stderr(predicate::str::contains(
        "--rpc-max-retries must be between 0 and 10",
    ));
}

// Test N2: Invalid --sample-window bounds return exit code 10
#[test]
fn test_cli_scan_invalid_sample_window_returns_exit_code_10() {
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        "--sample-window",
        "1",
    ]);
    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("Sample window must be between"));
}

// Test O: Scan with --baseline comparison against wiremock
#[tokio::test]
async fn test_cli_scan_baseline_comparison() {
    let mock_server = MockServer::start().await;
    let contract_id = [10u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    let instance_key = derive_contract_instance_key(&contract_id).unwrap();
    let instance_xdr = make_instance_xdr(contract_id);

    // Current live_until = 5,450,000 (WARN status with 50,000 ledgers remaining)
    let current_live = 5_450_000;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "sequence": 5_400_000, "protocolVersion": 22 }
                })),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "latestLedger": 5_400_000,
                        "entries": [{
                            "key": instance_key,
                            "xdr": instance_xdr,
                            "liveUntilLedgerSeq": current_live,
                            "lastModifiedLedgerSeq": 5_390_000
                        }]
                    }
                })),
                other => panic!("Unexpected method: {}", other),
            }
        })
        .mount(&mock_server)
        .await;

    // Create a temporary baseline file where instance was OK
    let temp_baseline = std::env::temp_dir().join(format!("baseline_{}.json", contract_strkey));
    let baseline_content = serde_json::json!({
        "contract_id": contract_strkey,
        "network": "testnet",
        "latest_ledger": 5_300_000,
        "entries": [{
            "identifier": "instance",
            "live_until_ledger": 5_450_000,
            "remaining_ledgers": 150_000,
            "status": "ok"
        }]
    });
    std::fs::write(&temp_baseline, baseline_content.to_string()).unwrap();

    // 1. Text format shows change table and summary
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        &mock_server.uri(),
        "--baseline",
        temp_baseline.to_str().unwrap(),
        "--format",
        "text",
    ]);

    cmd.assert()
        .code(1) // overall status is WARN -> exit 1
        .stdout(predicate::str::contains("Baseline Comparison"))
        .stdout(predicate::str::contains("status_worsened"))
        .stdout(predicate::str::contains("Baseline Diff Summary"));

    // 2. With --fail-on-regression, status_worsened triggers exit code 2
    let mut cmd_fail = Command::cargo_bin("sentinel").unwrap();
    cmd_fail.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        &mock_server.uri(),
        "--baseline",
        temp_baseline.to_str().unwrap(),
        "--fail-on-regression",
    ]);

    cmd_fail.assert().code(2);

    // 3. JSON format outputs "changes" object
    let mut cmd_json = Command::cargo_bin("sentinel").unwrap();
    cmd_json.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        &mock_server.uri(),
        "--baseline",
        temp_baseline.to_str().unwrap(),
        "--format",
        "json",
    ]);

    cmd_json
        .assert()
        .code(1)
        .stdout(predicate::str::contains("\"changes\""))
        .stdout(predicate::str::contains("\"has_regression\": true"));

    let _ = std::fs::remove_file(temp_baseline);
}

#[test]
fn test_cli_scan_invalid_snapshot_path_returns_exit_code_10() {
    let snapshot_path = std::env::temp_dir().join(format!(
        "sentinel-missing-snapshot-{}.sentinel-snap",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&snapshot_path);
    let contract_strkey = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        contract_strkey,
        "--snapshot",
        snapshot_path.to_str().unwrap(),
    ]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("Snapshot error"));
}

#[test]
fn test_cli_scan_snapshot_conflicts_with_rpc_flags() {
    let contract_strkey = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        contract_strkey,
        "--snapshot",
        "unused.sentinel-snap",
        "--rpc-url",
        "http://127.0.0.1:8000/soroban/rpc",
    ]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("cannot be combined with RPC"));
}

// ── Failover / fallback-rpc-url tests ──────────────────────────────────────

/// Helper: mount a healthy mock RPC server that returns a contract with
/// `live_until` ledgers remaining (relative to sequence 5_400_000).
async fn mount_healthy_rpc(server: &MockServer, contract_id: [u8; 32], live_until: u32) {
    let instance_key = derive_contract_instance_key(&contract_id).unwrap();
    let instance_xdr = make_instance_xdr(contract_id);
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |req: &wiremock::Request| {
            let body: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": { "sequence": 5_400_000, "protocolVersion": 22 }
                })),
                "getLedgerEntries" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": {
                        "latestLedger": 5_400_000,
                        "entries": [{
                            "key": instance_key,
                            "xdr": instance_xdr,
                            "liveUntilLedgerSeq": live_until,
                            "lastModifiedLedgerSeq": 5_390_000
                        }]
                    }
                })),
                // getLedgers is used for burn-rate sampling; return empty list.
                "getLedgers" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0", "id": 1,
                    "result": { "ledgers": [] }
                })),
                other => panic!("Unexpected method: {other}"),
            }
        })
        .mount(server)
        .await;
}

/// Helper: mount a mock server that always responds HTTP 503 (retryable error).
async fn mount_unavailable_rpc(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(503))
        .mount(server)
        .await;
}

// Test FA: Primary 503 → fallback succeeds → command exits 0
#[tokio::test]
async fn test_fallback_rpc_primary_503_fallback_succeeds() {
    let primary = MockServer::start().await;
    let fallback = MockServer::start().await;
    let contract_id = [20u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    // Primary returns 503 for every request.
    mount_unavailable_rpc(&primary).await;
    // Fallback returns healthy data.
    mount_healthy_rpc(&fallback, contract_id, 5_600_000).await;

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        &primary.uri(),
        "--fallback-rpc-url",
        &fallback.uri(),
        "--format",
        "json",
        // Disable retries so the 503 on the primary is immediately treated as a
        // failure, preventing the test from taking too long.
        "--rpc-max-retries",
        "0",
    ]);

    cmd.assert()
        .code(0)
        .stdout(predicate::str::contains("\"status\": \"ok\""));

    // The primary must have been attempted.
    assert!(
        !primary.received_requests().await.unwrap().is_empty(),
        "Primary RPC was not contacted"
    );
    // The fallback must also have been used.
    assert!(
        !fallback.received_requests().await.unwrap().is_empty(),
        "Fallback RPC was not contacted"
    );
}

// Test FB: Connection failure on primary → fallback succeeds.
//
// We simulate a connection failure by pointing the primary at a port where
// nothing is listening. This is distinct from an HTTP 503: the TCP connection
// itself is refused.
#[tokio::test]
async fn test_fallback_rpc_primary_connection_refused_fallback_succeeds() {
    let fallback = MockServer::start().await;
    let contract_id = [21u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    mount_healthy_rpc(&fallback, contract_id, 5_600_000).await;

    // Port 1 is effectively unreachable on loopback without root privileges,
    // giving us a quick connection-refused failure.
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        "http://127.0.0.1:1",
        "--fallback-rpc-url",
        &fallback.uri(),
        "--format",
        "json",
        "--rpc-max-retries",
        "0",
    ]);

    cmd.assert()
        .code(0)
        .stdout(predicate::str::contains("\"status\": \"ok\""));
    assert!(
        !fallback.received_requests().await.unwrap().is_empty(),
        "Fallback RPC was not contacted after primary connection failure"
    );
}

// Test FC: Multiple fallbacks — first fallback also fails, second succeeds.
#[tokio::test]
async fn test_fallback_rpc_multiple_fallbacks_second_succeeds() {
    let primary = MockServer::start().await;
    let fallback1 = MockServer::start().await;
    let fallback2 = MockServer::start().await;
    let contract_id = [22u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    mount_unavailable_rpc(&primary).await;
    mount_unavailable_rpc(&fallback1).await;
    mount_healthy_rpc(&fallback2, contract_id, 5_600_000).await;

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        &primary.uri(),
        "--fallback-rpc-url",
        &fallback1.uri(),
        "--fallback-rpc-url",
        &fallback2.uri(),
        "--format",
        "json",
        "--rpc-max-retries",
        "0",
    ]);

    cmd.assert()
        .code(0)
        .stdout(predicate::str::contains("\"status\": \"ok\""));

    assert!(
        !primary.received_requests().await.unwrap().is_empty(),
        "Primary was not attempted"
    );
    assert!(
        !fallback1.received_requests().await.unwrap().is_empty(),
        "First fallback was not attempted"
    );
    assert!(
        !fallback2.received_requests().await.unwrap().is_empty(),
        "Second fallback was not contacted"
    );
}

// Test FD: Multiple --fallback-rpc-url arguments are accepted by the CLI.
#[tokio::test]
async fn test_fallback_rpc_multiple_urls_accepted_by_cli() {
    let primary = MockServer::start().await;
    let fallback1 = MockServer::start().await;
    let fallback2 = MockServer::start().await;
    let contract_id = [23u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();

    // Primary is healthy — command should succeed without touching fallbacks.
    mount_healthy_rpc(&primary, contract_id, 5_600_000).await;

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        &primary.uri(),
        "--fallback-rpc-url",
        &fallback1.uri(),
        "--fallback-rpc-url",
        &fallback2.uri(),
        "--format",
        "json",
    ]);

    cmd.assert().code(0);

    // With a healthy primary the fallbacks should not receive requests.
    assert_eq!(
        fallback1.received_requests().await.unwrap().len(),
        0,
        "Fallback1 should not be used when primary is healthy"
    );
    assert_eq!(
        fallback2.received_requests().await.unwrap().len(),
        0,
        "Fallback2 should not be used when primary is healthy"
    );
}

// Test FE: Invalid fallback URL is rejected before any network request.
#[test]
fn test_fallback_rpc_invalid_url_rejected_before_network() {
    let contract_strkey = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        contract_strkey,
        "--rpc-url",
        "https://soroban-testnet.stellar.org",
        "--fallback-rpc-url",
        "file:///etc/passwd",
    ]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("fallback-rpc-url"))
        .stderr(predicate::str::contains("file:///etc/passwd"));
}

// Test FF: Malformed fallback URL also rejected before any network request.
#[test]
fn test_fallback_rpc_malformed_url_rejected_before_network() {
    let contract_strkey = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        contract_strkey,
        "--rpc-url",
        "https://soroban-testnet.stellar.org",
        "--fallback-rpc-url",
        "not_a_url",
    ]);

    cmd.assert()
        .code(10)
        .stderr(predicate::str::contains("fallback-rpc-url"));
}

// Test FG: No fallback configured → single-endpoint path still works.
#[tokio::test]
async fn test_no_fallback_single_endpoint_path_unchanged() {
    let server = MockServer::start().await;
    let contract_id = [24u8; 32];
    let contract_strkey = stellar_strkey::Contract(contract_id).to_string();
    mount_healthy_rpc(&server, contract_id, 5_600_000).await;

    let mut cmd = Command::cargo_bin("sentinel").unwrap();
    cmd.args([
        "scan",
        &contract_strkey,
        "--rpc-url",
        &server.uri(),
        "--format",
        "json",
    ]);

    cmd.assert()
        .code(0)
        .stdout(predicate::str::contains("\"status\": \"ok\""));
}
