use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use assert_cmd::Command;
use predicates::prelude::*;
use sentinel_core::adapters::derive_contract_instance_key;
use serde_json::{json, Value};
use stellar_xdr::curr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
    LedgerEntryData, Limits, ScAddress, ScContractInstance, ScVal, WriteXdr,
};
use wiremock::matchers::method;
use wiremock::{Mock, MockServer, ResponseTemplate};

static NEXT_MANIFEST: AtomicUsize = AtomicUsize::new(0);

struct ManifestFile(PathBuf);

impl ManifestFile {
    fn new(contents: String) -> Self {
        let file = std::env::temp_dir().join(format!(
            "sentinel-check-{}-{}.toml",
            std::process::id(),
            NEXT_MANIFEST.fetch_add(1, Ordering::Relaxed)
        ));
        fs::write(&file, contents).unwrap();
        Self(file)
    }

    fn command(&self) -> Command {
        let mut command = Command::cargo_bin("sentinel").unwrap();
        command
            .args(["check", "--config"])
            .arg(&self.0)
            .env_remove("SOROBAN_RPC_URL");
        command
    }
}

impl Drop for ManifestFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn contract(bytes: [u8; 32], name: &str) -> String {
    format!(
        "[[contracts]]\nid = '{}'\nname = '{name}'\n",
        stellar_strkey::Contract(bytes)
    )
}

fn instance_entry(id: [u8; 32], ttl: u32) -> Value {
    let xdr = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(Hash(id)),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::StellarAsset,
            storage: None,
        }),
    })
    .to_xdr_base64(Limits::none())
    .unwrap();
    json!({
        "key": derive_contract_instance_key(&id).unwrap(),
        "xdr": xdr,
        "liveUntilLedgerSeq": ttl,
        "lastModifiedLedgerSeq": 900
    })
}

async fn mock_fleet() -> MockServer {
    let server = MockServer::start().await;
    let warning = instance_entry([1; 32], 51_000);
    let critical = instance_entry([2; 32], 10_000);
    let ok = instance_entry([4; 32], 200_000);
    Mock::given(method("POST"))
        .respond_with(move |req: &wiremock::Request| {
            let call: Value = serde_json::from_slice(&req.body).unwrap();
            let response = match call["method"].as_str().unwrap() {
                "getLatestLedger" => json!({"result": {"sequence": 1000, "protocolVersion": 22}}),
                "getLedgers" => json!({"result": {"ledgers": []}}),
                "getLedgerEntries" => {
                    let key = &call["params"]["keys"][0];
                    if let Some(entry) = [&warning, &critical, &ok]
                        .into_iter()
                        .find(|entry| &entry["key"] == key)
                    {
                        json!({"result": {"latestLedger": 1000, "entries": [entry]}})
                    } else {
                        json!({"error": {"code": -32602, "message": "mock RPC failure"}})
                    }
                }
                method => panic!("Unexpected method {method}"),
            };
            let mut response = response;
            response["jsonrpc"] = json!("2.0");
            response["id"] = call["id"].clone();
            ResponseTemplate::new(200).set_body_json(response)
        })
        .mount(&server)
        .await;
    server
}

#[tokio::test]
async fn text_prints_all_sections_and_returns_worst_risk() {
    let server = mock_fleet().await;
    let manifest = ManifestFile::new(format!(
        "[defaults]\nrpc_url = '{}'\n{}{}",
        server.uri(),
        contract([1; 32], "Token"),
        contract([2; 32], "Pool")
    ));
    manifest
        .command()
        .assert()
        .code(2)
        .stdout(predicate::str::contains("=== Token"))
        .stdout(predicate::str::contains("=== Pool"))
        .stdout(predicate::str::contains(
            "2 contracts, 0 OK, 1 WARN, 1 CRITICAL, 0 ARCHIVED, 0 FAILED",
        ));
}

#[tokio::test]
async fn json_reports_rpc_failure_and_continues_in_manifest_order() {
    let server = mock_fleet().await;
    let manifest = ManifestFile::new(format!(
        "{}{}{}{}",
        contract([3; 32], "Broken"),
        contract([2; 32], "Pool"),
        contract([1; 32], "Token"),
        contract([4; 32], "Governance")
    ));
    let mut command = manifest.command();
    let output = command
        .env("SOROBAN_RPC_URL", server.uri())
        .args(["--format", "json"])
        .assert()
        .code(11);
    let value: Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    assert_eq!(
        value["summary"],
        json!({
            "total": 4, "ok": 1, "warn": 1, "critical": 1, "archived": 0, "failed": 1
        })
    );
    let contracts = value["contracts"].as_array().unwrap();
    assert_eq!(contracts[0]["name"], "Broken");
    assert_eq!(contracts[0]["error"], "RPC request failed (code -32602)");
    assert!(contracts[0]["report"].is_null());
    assert_eq!(contracts[1]["status"], "CRITICAL");
    assert_eq!(contracts[2]["status"], "WARN");
    assert_eq!(contracts[3]["status"], "OK");
}

#[tokio::test]
async fn invalid_later_contract_prevents_all_rpc_calls() {
    let server = mock_fleet().await;
    let bad_id = stellar_strkey::Contract([2; 32]).to_string();
    let manifest = ManifestFile::new(format!(
        "[defaults]\nrpc_url = '{}'\n{}{}key_xdr = ['bad-xdr!']\n",
        server.uri(),
        contract([1; 32], "Token"),
        contract([2; 32], "Pool")
    ));
    manifest
        .command()
        .assert()
        .code(10)
        .stderr(predicate::str::contains(bad_id))
        .stderr(predicate::str::contains("key_xdr"));
    assert!(server.received_requests().await.unwrap().is_empty());
}

#[tokio::test]
async fn monitoring_plugin_returns_exact_codes_and_single_line_perfdata() {
    let server = mock_fleet().await;
    for (id, code, label) in [(4_u8, 0, "OK"), (1, 1, "WARNING"), (2, 2, "CRITICAL")] {
        let output = Command::cargo_bin("sentinel")
            .unwrap()
            .args([
                "check",
                &stellar_strkey::Contract([id; 32]).to_string(),
                "--rpc-url",
                &server.uri(),
            ])
            .assert()
            .code(code)
            .get_output()
            .stdout
            .clone();
        let text = String::from_utf8(output).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.starts_with(&format!("SENTINEL {label} - contract ")));
        assert!(text.contains(" | remaining_ledgers="));
        assert!(text.contains(";120960:;34560:;0;"));
    }
}

#[test]
fn monitoring_argument_errors_are_unknown_on_stdout() {
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["check", "bad-address"])
        .assert()
        .code(3)
        .stdout(predicate::str::starts_with("SENTINEL UNKNOWN"));
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["check", "bad-address", "--warning-threshold", "oops"])
        .assert()
        .code(3)
        .stdout(predicate::str::starts_with("SENTINEL UNKNOWN"));
}

#[tokio::test]
async fn monitoring_rpc_errors_are_unknown_without_leaking_response_details() {
    let server = mock_fleet().await;
    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "check",
            &stellar_strkey::Contract([3; 32]).to_string(),
            "--rpc-url",
            &server.uri(),
        ])
        .assert()
        .code(3)
        .stdout("SENTINEL UNKNOWN - contract scan failed\n");
}

// ── Failover / fallback-rpc-url tests ──────────────────────────────────────

/// Helper: returns a mock server that responds 503 to all requests.
async fn mock_unavailable() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;
    server
}

/// Manifest text with a single ok contract that uses `server_uri` as the RPC URL.
fn single_contract_manifest(server_uri: &str) -> String {
    format!(
        "[defaults]\nrpc_url = '{server_uri}'\n[[contracts]]\nid = '{}'\nname = 'Healthy'\n",
        stellar_strkey::Contract([4; 32])
    )
}

// Test FH: Fleet check with fallback URL — primary 503, fallback succeeds.
#[tokio::test]
async fn fleet_check_fallback_primary_503_fallback_succeeds() {
    let primary = mock_unavailable().await;
    let fallback = mock_fleet().await;

    let manifest = ManifestFile::new(format!(
        "[defaults]\nrpc_url = '{}'\n{}",
        primary.uri(),
        contract([4; 32], "Healthy")
    ));
    manifest
        .command()
        .args(["--fallback-rpc-url", &fallback.uri()])
        .assert()
        .code(0);

    // The primary must have been attempted.
    assert!(
        !primary.received_requests().await.unwrap().is_empty(),
        "Primary was not attempted"
    );
    // The fallback must have been used.
    assert!(
        !fallback.received_requests().await.unwrap().is_empty(),
        "Fallback was not contacted"
    );
}

// Test FI: Fleet check — invalid fallback URL rejected before network.
#[test]
fn fleet_check_invalid_fallback_url_rejected() {
    // Fleet mode (no contract_id argument, uses config) should exit 10.
    let manifest = ManifestFile::new(format!(
        "[defaults]\nrpc_url = 'https://soroban-testnet.stellar.org'\n{}",
        contract([4; 32], "Token")
    ));
    manifest
        .command()
        .args(["--fallback-rpc-url", "file:///etc/shadow"])
        .assert()
        .code(10)
        .stderr(predicate::str::contains("fallback-rpc-url"));
}

// Test FJ: Manifest with fallback_rpc_urls — fallback used when primary fails.
#[tokio::test]
async fn manifest_fallback_rpc_urls_used_when_primary_fails() {
    let primary = mock_unavailable().await;
    let fallback = mock_fleet().await;

    let manifest = ManifestFile::new(format!(
        "[defaults]\nrpc_url = '{}'\nfallback_rpc_urls = ['{}']\n{}",
        primary.uri(),
        fallback.uri(),
        contract([4; 32], "Token")
    ));
    manifest.command().assert().code(0);

    assert!(
        !fallback.received_requests().await.unwrap().is_empty(),
        "Manifest fallback was not used"
    );
}

// Test FK: Manifest with invalid fallback_rpc_urls is rejected.
#[test]
fn manifest_invalid_fallback_rpc_url_rejected() {
    let manifest = ManifestFile::new(format!(
        "[defaults]\nrpc_url = 'https://soroban-testnet.stellar.org'\nfallback_rpc_urls = ['not-a-url']\n{}",
        contract([4; 32], "Token")
    ));
    manifest
        .command()
        .assert()
        .code(10)
        .stderr(predicate::str::contains("fallback_rpc_urls"));
}

// Test FL: Manifest without fallback_rpc_urls still parses correctly.
#[tokio::test]
async fn manifest_without_fallback_rpc_urls_remains_valid() {
    let server = mock_fleet().await;
    let manifest = ManifestFile::new(single_contract_manifest(&server.uri()));
    manifest.command().assert().code(0);
}

// Test FM: CLI --fallback-rpc-url overrides manifest fallback_rpc_urls.
//
// When the CLI provides fallback endpoints, they take precedence over the
// manifest defaults (consistent with how --rpc-url overrides defaults.rpc_url).
#[tokio::test]
async fn cli_fallback_overrides_manifest_fallback() {
    let primary = mock_unavailable().await;
    // This is the manifest fallback — it should NOT be used.
    let manifest_fallback = mock_unavailable().await;
    // This is the CLI fallback — it SHOULD be used.
    let cli_fallback = mock_fleet().await;

    let manifest = ManifestFile::new(format!(
        "[defaults]\nrpc_url = '{}'\nfallback_rpc_urls = ['{}']\n{}",
        primary.uri(),
        manifest_fallback.uri(),
        contract([4; 32], "Token")
    ));

    manifest
        .command()
        .args(["--fallback-rpc-url", &cli_fallback.uri()])
        .assert()
        .code(0);

    assert!(
        !cli_fallback.received_requests().await.unwrap().is_empty(),
        "CLI fallback was not used"
    );
    assert_eq!(
        manifest_fallback.received_requests().await.unwrap().len(),
        0,
        "Manifest fallback should be overridden by CLI fallback"
    );
}

// Test FN: Existing check invocations without fallback URLs still work.
#[tokio::test]
async fn existing_check_invocations_without_fallback_unchanged() {
    let server = mock_fleet().await;
    let manifest = ManifestFile::new(format!(
        "[defaults]\nrpc_url = '{}'\n{}{}",
        server.uri(),
        contract([4; 32], "Governance"),
        contract([1; 32], "Token"),
    ));
    manifest.command().assert().code(1); // Token is WARN
}
