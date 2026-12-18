//! Integration tests for `sentinel bump` with multisig pre-flight guard.

use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use stellar_strkey::ed25519::PublicKey as AccountStrkey;
use stellar_strkey::Contract;
use stellar_xdr::curr::{
    AccountEntry, AccountEntryExt, AccountId, LedgerEntry, LedgerEntryData, LedgerEntryExt,
    LedgerKey, LedgerKeyAccount, Limits, PublicKey, SequenceNumber, Signer, SignerKey, String32,
    Thresholds, Uint256, VecM, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

// Secret key with seed [1;32].
const TEST_SECRET_KEY: &str = "SAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC5MY";
// Corresponding public key (G...) for seed [1;32].
const TEST_PUBLIC_KEY: &str = "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR";

/// Build a base64-encoded `LedgerKey::Account` XDR for `account_strkey`.
fn account_ledger_key_xdr(account_strkey: &str) -> String {
    let pk_bytes = AccountStrkey::from_string(account_strkey)
        .expect("valid strkey")
        .0;
    let key = LedgerKey::Account(LedgerKeyAccount {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes))),
    });
    key.to_xdr_base64(Limits::none()).expect("encode key")
}

/// Build a base64-encoded `LedgerEntry` XDR for an account with the given
/// thresholds and signers.  `signers` does **not** include the master key.
fn account_entry_xdr(account_strkey: &str, thresholds: [u8; 4], signers: &[(&str, u32)]) -> String {
    let pk_bytes = AccountStrkey::from_string(account_strkey)
        .expect("valid account strkey")
        .0;
    let xdr_signers: Vec<Signer> = signers
        .iter()
        .map(|(s, w)| {
            let spk = AccountStrkey::from_string(s)
                .expect("valid signer strkey")
                .0;
            Signer {
                key: SignerKey::Ed25519(Uint256(spk)),
                weight: *w,
            }
        })
        .collect();
    let entry = LedgerEntry {
        last_modified_ledger_seq: 0,
        data: LedgerEntryData::Account(AccountEntry {
            account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes))),
            balance: 100_000_000,
            seq_num: SequenceNumber(1_000_000),
            num_sub_entries: 0,
            inflation_dest: None,
            flags: 0,
            home_domain: String32::default(),
            thresholds: Thresholds(thresholds),
            signers: VecM::try_from(xdr_signers).expect("signers fit"),
            ext: AccountEntryExt::V0,
        }),
        ext: LedgerEntryExt::V0,
    };
    entry.to_xdr_base64(Limits::none()).expect("encode entry")
}

/// Build a full mock RPC server for `sentinel bump`.
///
/// The bump command makes:
///   1. `getNetwork` – network passphrase check.
///   2. `getLatestLedger` – via bundle.
///   3. `getLedgerEntries` – for the source account (sequence number).
///   4. `getLedgerEntries` – for the contract instance key (footprint).
///   5. `simulateTransaction` – resource fee.
///   6. `getLedgerEntries` – for the source account (multisig preflight).
///   7. `sendTransaction`  – only when guard passes.
///
/// The mock handles all these in a single endpoint by branching on method.
async fn mock_bump_rpc(
    source: &str,
    account_thresholds: [u8; 4],
    account_signers: Vec<(String, u32)>,
) -> (MockServer, Arc<Mutex<u32>>) {
    let server = MockServer::start().await;
    let send_tx_calls = Arc::new(Mutex::new(0u32));
    let send_tx_calls_clone = Arc::clone(&send_tx_calls);

    let acct_key_xdr = account_ledger_key_xdr(source);
    let signers_ref: Vec<(&str, u32)> = account_signers
        .iter()
        .map(|(k, w)| (k.as_str(), *w))
        .collect();
    let acct_entry = account_entry_xdr(source, account_thresholds, &signers_ref);
    let acct_key = acct_key_xdr.clone();
    let acct_entry_xdr = acct_entry;

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getNetwork" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "networkPassphrase": "Test SDF Network ; September 2015",
                        "protocolVersion": 22
                    }
                })),
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": 2_000_000u32,
                        "protocolVersion": 22
                    }
                })),
                "getLedgerEntries" => {
                    let keys = body["params"]["keys"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_string())
                        .collect::<Vec<_>>();

                    // Any account key lookup (from bundle sequence fetch or
                    // multisig preflight) returns the same account entry.
                    if keys.iter().any(|k| k == &acct_key) {
                        return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "latestLedger": 2_000_000u32,
                                "entries": [{
                                    "key": acct_key,
                                    "xdr": acct_entry_xdr,
                                    "liveUntilLedgerSeq": 999_999_999u64,
                                    "lastModifiedLedgerSeq": 1_000_000u32
                                }]
                            }
                        }));
                    }

                    // Contract instance key lookup (from bundle footprint).
                    // Return an entry with TTL > latest so it is not expired.
                    let first_key = keys.first().cloned().unwrap_or_default();
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "latestLedger": 2_000_000u32,
                            "entries": [{
                                "key": first_key,
                                "xdr": "AAAAAQAAAAAAAAAAAAAAAQAAAA==", // minimal placeholder
                                "liveUntilLedgerSeq": 999_999_999u64,
                                "lastModifiedLedgerSeq": 1_000_000u32
                            }]
                        }
                    }))
                }
                "simulateTransaction" => {
                    // Return a minimal valid simulation with zero extension.
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "minResourceFee": "500",
                            "transactionData": null,
                            "results": []
                        }
                    }))
                }
                "sendTransaction" => {
                    *send_tx_calls_clone.lock().unwrap() += 1;
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "hash": "deadbeef",
                            "status": "PENDING"
                        }
                    }))
                }
                other => panic!("unexpected RPC method: {other}"),
            }
        })
        .mount(&server)
        .await;

    (server, send_tx_calls)
}

fn test_contract() -> (Contract, String) {
    let contract_id = [99u8; 32];
    let contract = Contract(contract_id);
    (contract, contract.to_string())
}

// ── Test 1: Sufficient single-signature weight ─────────────────────────────

/// A bump with a single-signer source account (master_weight=1, medium=1)
/// where the signing key is the master key should proceed to sendTransaction.
#[tokio::test]
async fn bump_multisig_sufficient_single_signer_allows_submission() {
    let source = TEST_PUBLIC_KEY.to_string();
    let (_, contract_str) = test_contract();

    let (server, send_tx_calls) = mock_bump_rpc(
        &source,
        [1, 0, 1, 0], // master_weight=1, medium=1
        vec![],
    )
    .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .env("SENTINEL_SECRET_KEY", TEST_SECRET_KEY)
        .args([
            "bump",
            &contract_str,
            "--extend-to",
            "100000",
            "--source-account",
            &source,
            "--max-fee",
            "10000000",
            "--submit",
            "--rpc-url",
            &server.uri(),
        ])
        .assert()
        .success();

    assert_eq!(
        *send_tx_calls.lock().unwrap(),
        1,
        "sendTransaction must be called once for sufficient signer"
    );
}

// ── Test 2: Insufficient multisig weight ───────────────────────────────────

/// When the signing key's weight (1) is below the medium threshold (3),
/// bump aborts with exit code 10 and never calls sendTransaction.
#[tokio::test]
async fn bump_multisig_insufficient_weight_aborts_before_send() {
    let source = TEST_PUBLIC_KEY.to_string();
    let (_, contract_str) = test_contract();
    let cosigner = AccountStrkey([0x11; 32]).to_string();

    let (server, send_tx_calls) = mock_bump_rpc(
        &source,
        [1, 1, 3, 5], // master_weight=1, medium=3
        vec![(cosigner, 2)],
    )
    .await;

    let result = Command::cargo_bin("sentinel")
        .unwrap()
        .env("SENTINEL_SECRET_KEY", TEST_SECRET_KEY)
        .args([
            "bump",
            &contract_str,
            "--extend-to",
            "100000",
            "--source-account",
            &source,
            "--max-fee",
            "10000000",
            "--submit",
            "--rpc-url",
            &server.uri(),
        ])
        .assert()
        .code(10);

    assert_eq!(
        *send_tx_calls.lock().unwrap(),
        0,
        "sendTransaction must not be called when preflight fails"
    );

    result
        .stderr(predicate::str::contains("multisig").or(predicate::str::contains("threshold")))
        .stderr(predicate::str::contains("3"))
        .stderr(predicate::str::contains("1"));
}

// ── Test 3: Skip override ──────────────────────────────────────────────────

/// With --skip-multisig-check, the guard is bypassed and sendTransaction
/// is called even though the signing key weight is insufficient.
#[tokio::test]
async fn bump_multisig_skip_flag_bypasses_guard() {
    let source = TEST_PUBLIC_KEY.to_string();
    let (_, contract_str) = test_contract();
    let cosigner = AccountStrkey([0x22; 32]).to_string();

    let (server, send_tx_calls) = mock_bump_rpc(&source, [1, 1, 3, 5], vec![(cosigner, 2)]).await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .env("SENTINEL_SECRET_KEY", TEST_SECRET_KEY)
        .args([
            "bump",
            &contract_str,
            "--extend-to",
            "100000",
            "--source-account",
            &source,
            "--max-fee",
            "10000000",
            "--submit",
            "--skip-multisig-check",
            "--rpc-url",
            &server.uri(),
        ])
        .assert()
        .success();

    assert_eq!(
        *send_tx_calls.lock().unwrap(),
        1,
        "sendTransaction must be called when guard is skipped"
    );
}

// ── Test 4: XDR / build mode ───────────────────────────────────────────────

/// Without --submit, bump emits a non-fatal multisig warning on stderr but
/// produces valid JSON output on stdout and never calls sendTransaction.
#[tokio::test]
async fn bump_multisig_build_mode_warns_but_does_not_fail() {
    let source = AccountStrkey([7; 32]).to_string();
    let (_, contract_str) = test_contract();
    let cosigner = AccountStrkey([0x33; 32]).to_string();

    let (server, send_tx_calls) = mock_bump_rpc(&source, [1, 1, 3, 5], vec![(cosigner, 2)]).await;

    let result = Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "bump",
            &contract_str,
            "--extend-to",
            "100000",
            "--source-account",
            &source,
            "--max-fee",
            "10000000",
            "--rpc-url",
            &server.uri(),
        ])
        .assert()
        .success();

    assert_eq!(
        *send_tx_calls.lock().unwrap(),
        0,
        "sendTransaction must never be called in build mode"
    );

    let stderr = String::from_utf8(result.get_output().stderr.clone()).unwrap();
    assert!(
        stderr.to_lowercase().contains("warning") || stderr.contains("multisig"),
        "expected multisig warning on stderr in build mode, got: {stderr:?}"
    );

    // JSON output must remain valid.
    let stdout = String::from_utf8(result.get_output().stdout.clone()).unwrap();
    let json: Value =
        serde_json::from_str(&stdout).expect("stdout must be valid JSON despite stderr warnings");
    assert!(
        json.get("envelopes").is_some(),
        "envelopes key must be present in JSON output"
    );
}
