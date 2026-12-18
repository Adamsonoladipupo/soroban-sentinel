use std::sync::{Arc, Mutex};

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use stellar_strkey::ed25519::PublicKey as AccountStrkey;
use stellar_strkey::Contract;
use stellar_xdr::curr::{
    AccountEntry, AccountEntryExt, AccountId, ContractDataDurability, ContractDataEntry,
    ExtensionPoint, Hash, LedgerEntry, LedgerEntryData, LedgerEntryExt, LedgerFootprint, LedgerKey,
    LedgerKeyAccount, Limits, OperationBody, PublicKey, ReadXdr, RestoreFootprintOp, ScAddress,
    ScSymbol, ScVal, SequenceNumber, Signer, SignerKey, String32, Thresholds, TransactionEnvelope,
    TransactionExt, Uint256, VecM, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use sentinel_core::adapters::derive_persistent_symbol_key;

const LATEST_LEDGER: u32 = 1_000;
const RESOURCE_FEE: u64 = 200;
const BASE_FEE: u32 = 100;

// Secret key with seed [1;32] – used in submit-mode tests.
const TEST_SECRET_KEY: &str = "SAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQC5MY";
// Corresponding public key (G...) for seed [1;32].
const TEST_PUBLIC_KEY: &str = "GCFIRY65OQE7DFP5KLNS2PF2LVZMUZYJX4OZIEQ36N2IQANUB5XVYOJR";

fn source_account_strkey() -> String {
    AccountStrkey([7; 32]).to_string()
}

fn persistent_entry_xdr(contract_id: [u8; 32], symbol: &str) -> String {
    LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(Hash(contract_id)),
        key: ScVal::Symbol(ScSymbol(symbol.try_into().unwrap())),
        durability: ContractDataDurability::Persistent,
        val: ScVal::U32(1),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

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
            seq_num: SequenceNumber(1),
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

/// A mock RPC server that handles all methods used by `sentinel restore`.
///
/// `archived`          – when true the contract key is not found (triggers
///                       restore flow).
/// `account_thresholds`– thresholds for the source account entry.
/// `account_signers`   – extra signers on the source account.
async fn mock_restore_rpc_full(
    archived: bool,
    expected_contract_key: String,
    contract_id: [u8; 32],
    source_account: &str,
    account_thresholds: [u8; 4],
    account_signers: Vec<(String, u32)>,
) -> (MockServer, Arc<Mutex<Vec<String>>>, Arc<Mutex<u32>>) {
    let server = MockServer::start().await;
    let seen_footprints = Arc::new(Mutex::new(Vec::new()));
    let seen_footprints_clone = Arc::clone(&seen_footprints);
    let send_tx_calls = Arc::new(Mutex::new(0u32));
    let send_tx_calls_clone = Arc::clone(&send_tx_calls);

    let live_entry_xdr = persistent_entry_xdr(contract_id, "ADMIN");
    let acct_key_xdr = account_ledger_key_xdr(source_account);
    let acct_entry = account_entry_xdr(source_account, account_thresholds, &[]);
    // Build account entry including extra signers.
    let acct_entry_with_signers = {
        let signers_ref: Vec<(&str, u32)> = account_signers
            .iter()
            .map(|(k, w)| (k.as_str(), *w))
            .collect();
        account_entry_xdr(source_account, account_thresholds, &signers_ref)
    };
    let acct_entry_xdr = if account_signers.is_empty() {
        acct_entry
    } else {
        acct_entry_with_signers
    };
    let acct_key = acct_key_xdr.clone();

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            match body["method"].as_str().unwrap() {
                "getLatestLedger" => ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "sequence": LATEST_LEDGER,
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

                    // If any requested key matches the account ledger key,
                    // this is a multisig preflight account lookup.
                    if keys.iter().any(|k| k == &acct_key) {
                        return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": 1,
                            "result": {
                                "latestLedger": LATEST_LEDGER,
                                "entries": [{
                                    "key": acct_key,
                                    "xdr": acct_entry_xdr,
                                    "liveUntilLedgerSeq": 999_999,
                                    "lastModifiedLedgerSeq": 1_000
                                }]
                            }
                        }));
                    }

                    // Otherwise it's a contract ledger key lookup.
                    let entries = if archived {
                        Vec::new()
                    } else {
                        vec![serde_json::json!({
                            "key": expected_contract_key,
                            "xdr": live_entry_xdr,
                            "liveUntilLedgerSeq": 5_000,
                            "lastModifiedLedgerSeq": 900
                        })]
                    };
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "latestLedger": LATEST_LEDGER,
                            "entries": entries
                        }
                    }))
                }
                "simulateTransaction" => {
                    let envelope_xdr = body["params"]["transaction"].as_str().unwrap();
                    let envelope =
                        TransactionEnvelope::from_xdr_base64(envelope_xdr, Limits::none()).unwrap();
                    let TransactionEnvelope::Tx(envelope) = envelope else {
                        panic!("expected v1 transaction envelope");
                    };
                    assert_eq!(envelope.tx.operations.len(), 1);
                    assert!(matches!(
                        envelope.tx.operations[0].body,
                        OperationBody::RestoreFootprint(RestoreFootprintOp {
                            ext: ExtensionPoint::V0
                        })
                    ));
                    let TransactionExt::V1(mut data) = envelope.tx.ext else {
                        panic!("expected Soroban transaction data");
                    };
                    assert_eq!(data.resources.footprint.read_write.len(), 1);
                    assert!(data.resources.footprint.read_only.is_empty());
                    seen_footprints_clone.lock().unwrap().push(
                        data.resources.footprint.read_write[0]
                            .to_xdr_base64(Limits::none())
                            .unwrap(),
                    );
                    data.resources.instructions = 12;
                    let data_xdr = data.to_xdr_base64(Limits::none()).unwrap();
                    ResponseTemplate::new(200).set_body_json(serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "minResourceFee": "200",
                            "transactionData": data_xdr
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

    (server, seen_footprints, send_tx_calls)
}

/// Convenience wrapper: single-signer account (master only, weight=1, medium=1).
async fn mock_restore_rpc(
    archived: bool,
    expected_key: String,
    contract_id: [u8; 32],
) -> (MockServer, Arc<Mutex<Vec<String>>>) {
    let source = source_account_strkey();
    let (server, footprints, _) = mock_restore_rpc_full(
        archived,
        expected_key,
        contract_id,
        &source,
        [1, 0, 1, 0], // master_weight=1, low=0, medium=1, high=0
        vec![],
    )
    .await;
    (server, footprints)
}

fn assert_final_envelope(json: &Value, expected_key: &str) {
    let transaction_xdr = json["transaction_xdr_base64"].as_str().unwrap();
    let envelope = TransactionEnvelope::from_xdr_base64(transaction_xdr, Limits::none()).unwrap();
    let TransactionEnvelope::Tx(envelope) = envelope else {
        panic!("expected v1 transaction envelope");
    };
    assert!(envelope.signatures.is_empty());
    assert!(!json["signed"].as_bool().unwrap());
    assert_eq!(envelope.tx.fee, BASE_FEE + RESOURCE_FEE as u32);
    let TransactionExt::V1(data) = envelope.tx.ext else {
        panic!("expected Soroban transaction data");
    };
    assert_eq!(data.resource_fee, RESOURCE_FEE as i64);
    assert_eq!(data.resources.instructions, 12);
    assert_eq!(data.resources.footprint.read_write.len(), 1);
    assert_eq!(
        data.resources.footprint.read_write[0]
            .to_xdr_base64(Limits::none())
            .unwrap(),
        expected_key
    );
}

// ── Original tests (unchanged) ────────────────────────────────────────────────

#[tokio::test]
async fn restore_archived_symbol_key_builds_footprint_and_fee() {
    let contract_id = [42u8; 32];
    let contract = Contract(contract_id).to_string();
    let expected_key = derive_persistent_symbol_key(&contract_id, "ADMIN").unwrap();
    let (server, seen_footprints) = mock_restore_rpc(true, expected_key.clone(), contract_id).await;

    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "restore",
            &contract,
            "--key",
            "ADMIN",
            "--source-account",
            &source_account_strkey(),
            "--rpc-url",
            &server.uri(),
            "--format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();

    let json: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(json["archived_keys"].as_array().unwrap().len(), 1);
    assert_eq!(json["archived_keys"][0], expected_key);
    assert_eq!(json["resource_fee_stroops"], RESOURCE_FEE);
    assert_eq!(json["base_fee_stroops"], BASE_FEE);
    assert_eq!(json["total_fee_stroops"], BASE_FEE as u64 + RESOURCE_FEE);
    assert_eq!(json["latest_ledger"], LATEST_LEDGER);
    assert_eq!(*seen_footprints.lock().unwrap(), vec![expected_key.clone()]);

    let footprint_xdr = json["footprint_xdr_base64"].as_str().unwrap();
    let footprint = LedgerFootprint::from_xdr_base64(footprint_xdr, Limits::none()).unwrap();
    assert_eq!(footprint.read_write.len(), 1);
    assert!(footprint.read_only.is_empty());
    assert_eq!(
        footprint.read_write[0]
            .to_xdr_base64(Limits::none())
            .unwrap(),
        expected_key
    );

    let command = json["stellar_commands"][0].as_str().unwrap();
    assert!(command.starts_with("stellar contract restore --id "));
    assert!(command.contains("--key ADMIN"));
    assert!(command.contains("--durability persistent"));
    assert!(command.contains("--network testnet"));
    assert!(command.contains("--source-account "));
    assert!(command.ends_with("--build-only"));

    assert_final_envelope(&json, &expected_key);
}

#[tokio::test]
async fn restore_text_output_contains_fee_xdr_and_cli_command() {
    let contract_id = [11u8; 32];
    let contract = Contract(contract_id).to_string();
    let expected_key = derive_persistent_symbol_key(&contract_id, "ADMIN").unwrap();
    let (server, _) = mock_restore_rpc(true, expected_key, contract_id).await;

    let stdout = Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "restore",
            &contract,
            "--key",
            "ADMIN",
            "--rpc-url",
            &server.uri(),
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let stdout = String::from_utf8(stdout).unwrap();

    assert!(stdout.contains("State Restoration Plan"));
    assert!(stdout.contains("300 stroops"));
    assert!(stdout.contains("Footprint XDR (base64):"));
    assert!(stdout.contains("Unsigned transaction XDR (base64):"));
    assert!(stdout.contains("stellar contract restore --id"));
}

#[tokio::test]
async fn restore_rejects_live_key_with_exit_code_10() {
    let contract_id = [13u8; 32];
    let contract = Contract(contract_id).to_string();
    let expected_key = derive_persistent_symbol_key(&contract_id, "ADMIN").unwrap();
    let (server, _) = mock_restore_rpc(false, expected_key, contract_id).await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "restore",
            &contract,
            "--key",
            "ADMIN",
            "--rpc-url",
            &server.uri(),
        ])
        .assert()
        .code(10)
        .stderr(predicate::str::contains("No archived keys found"));
}

#[test]
fn restore_rejects_invalid_key_expression_before_rpc() {
    let contract = Contract([15u8; 32]).to_string();
    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "restore",
            &contract,
            "--key-expr",
            "not-a-valid-expression",
            "--rpc-url",
            "http://127.0.0.1:1",
        ])
        .assert()
        .code(10)
        .stderr(predicate::str::contains("key").or(predicate::str::contains("expr")));
}

#[test]
fn restore_rejects_invalid_source_account_before_rpc() {
    let contract = Contract([16u8; 32]).to_string();
    Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "restore",
            &contract,
            "--source-account",
            "not-a-strkey",
            "--rpc-url",
            "http://127.0.0.1:1",
        ])
        .assert()
        .code(10)
        .stderr(predicate::str::contains("Invalid source account"));
}

// ── Multisig pre-flight guard tests ───────────────────────────────────────────

/// Test 1: Sufficient single-signature weight.
/// A single-signer source account with master_weight=1 and medium=1 should
/// allow submission to proceed.
#[tokio::test]
async fn restore_multisig_sufficient_single_signer_allows_submission() {
    let contract_id = [50u8; 32];
    let contract = Contract(contract_id).to_string();
    let expected_key = derive_persistent_symbol_key(&contract_id, "ADMIN").unwrap();

    // source account = public key derived from TEST_SECRET_KEY seed
    let source = TEST_PUBLIC_KEY.to_string();

    let (server, _footprints, send_tx_calls) = mock_restore_rpc_full(
        true,
        expected_key.clone(),
        contract_id,
        &source,
        [1, 0, 1, 0], // master_weight=1, medium=1 — signing key meets threshold
        vec![],
    )
    .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .env("SENTINEL_SECRET_KEY", TEST_SECRET_KEY)
        .args([
            "restore",
            &contract,
            "--key",
            "ADMIN",
            "--source-account",
            &source,
            "--submit",
            "--max-fee",
            "10000000",
            "--rpc-url",
            &server.uri(),
            "--format",
            "json",
        ])
        .assert()
        .success();

    // sendTransaction must have been called exactly once.
    assert_eq!(
        *send_tx_calls.lock().unwrap(),
        1,
        "sendTransaction should be called once for sufficient signer"
    );
}

/// Test 2: Insufficient multisig weight.
/// A source account with medium=3 but signing key weight=1 should abort
/// with EXIT_INVALID_ARGS (10) and never call sendTransaction.
#[tokio::test]
async fn restore_multisig_insufficient_weight_aborts_before_send() {
    let contract_id = [51u8; 32];
    let contract = Contract(contract_id).to_string();
    let expected_key = derive_persistent_symbol_key(&contract_id, "ADMIN").unwrap();

    // source account = public key derived from TEST_SECRET_KEY
    // The signing key (TEST_PUBLIC_KEY) has weight=1, but medium threshold=3.
    let source = TEST_PUBLIC_KEY.to_string();
    // Add a cosigner to make the account a real multisig.
    let cosigner = AccountStrkey([0x11; 32]).to_string();

    let (server, _footprints, send_tx_calls) = mock_restore_rpc_full(
        true,
        expected_key.clone(),
        contract_id,
        &source,
        [1, 1, 3, 5], // master_weight=1, medium=3; signing key (master) weight=1 < 3
        vec![(cosigner, 2)],
    )
    .await;

    let result = Command::cargo_bin("sentinel")
        .unwrap()
        .env("SENTINEL_SECRET_KEY", TEST_SECRET_KEY)
        .args([
            "restore",
            &contract,
            "--key",
            "ADMIN",
            "--source-account",
            &source,
            "--submit",
            "--max-fee",
            "10000000",
            "--rpc-url",
            &server.uri(),
        ])
        .assert()
        .code(10);

    // sendTransaction must NOT have been called.
    assert_eq!(
        *send_tx_calls.lock().unwrap(),
        0,
        "sendTransaction must not be called when preflight fails"
    );

    // Diagnostic mentions required threshold and available weight.
    result
        .stderr(predicate::str::contains("multisig").or(predicate::str::contains("threshold")))
        .stderr(predicate::str::contains("3")) // required threshold
        .stderr(predicate::str::contains("1")); // available weight
}

/// Test 3: Skip override.
/// When --skip-multisig-check is supplied, the guard is bypassed and the
/// existing submission flow proceeds.
#[tokio::test]
async fn restore_multisig_skip_flag_bypasses_guard() {
    let contract_id = [52u8; 32];
    let contract = Contract(contract_id).to_string();
    let expected_key = derive_persistent_symbol_key(&contract_id, "ADMIN").unwrap();

    // Same insufficient-weight setup as Test 2.
    let source = TEST_PUBLIC_KEY.to_string();
    let cosigner = AccountStrkey([0x22; 32]).to_string();

    let (server, _footprints, send_tx_calls) = mock_restore_rpc_full(
        true,
        expected_key.clone(),
        contract_id,
        &source,
        [1, 1, 3, 5],
        vec![(cosigner, 2)],
    )
    .await;

    Command::cargo_bin("sentinel")
        .unwrap()
        .env("SENTINEL_SECRET_KEY", TEST_SECRET_KEY)
        .args([
            "restore",
            &contract,
            "--key",
            "ADMIN",
            "--source-account",
            &source,
            "--submit",
            "--max-fee",
            "10000000",
            "--skip-multisig-check",
            "--rpc-url",
            &server.uri(),
        ])
        .assert()
        .success();

    // With the guard bypassed, sendTransaction should have been called.
    assert_eq!(
        *send_tx_calls.lock().unwrap(),
        1,
        "sendTransaction should be called when guard is skipped"
    );
}

/// Test 4: XDR / build mode.
/// Without --submit, an account that would fail the guard still produces
/// valid XDR output on stdout and emits a non-fatal warning on stderr.
#[tokio::test]
async fn restore_multisig_build_mode_warns_but_does_not_fail() {
    let contract_id = [53u8; 32];
    let contract = Contract(contract_id).to_string();
    let expected_key = derive_persistent_symbol_key(&contract_id, "ADMIN").unwrap();

    let source = source_account_strkey();
    // medium=3, master_weight=1 → guard would fail in submit mode.
    let cosigner = AccountStrkey([0x33; 32]).to_string();

    let (server, _footprints, send_tx_calls) = mock_restore_rpc_full(
        true,
        expected_key.clone(),
        contract_id,
        &source,
        [1, 1, 3, 5],
        vec![(cosigner, 2)],
    )
    .await;

    let result = Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "restore",
            &contract,
            "--key",
            "ADMIN",
            "--source-account",
            &source,
            "--rpc-url",
            &server.uri(),
            "--format",
            "json",
        ])
        .assert()
        .success(); // Must succeed even with multisig warning.

    // sendTransaction must never be called in build mode.
    assert_eq!(
        *send_tx_calls.lock().unwrap(),
        0,
        "sendTransaction must never be called in build mode"
    );

    let stderr = String::from_utf8(result.get_output().stderr.clone()).unwrap();
    // A non-fatal warning must be present on stderr.
    assert!(
        stderr.to_lowercase().contains("warning") || stderr.contains("multisig"),
        "expected multisig warning on stderr, got: {stderr:?}"
    );

    // XDR output must not be corrupted by the warning.
    let stdout = String::from_utf8(result.get_output().stdout.clone()).unwrap();
    let json: Value =
        serde_json::from_str(&stdout).expect("stdout must be valid JSON despite stderr warnings");
    assert!(
        json["transaction_xdr_base64"].as_str().is_some(),
        "transaction XDR must be present in JSON output"
    );
    // Verify the XDR itself is valid.
    let xdr = json["transaction_xdr_base64"].as_str().unwrap();
    TransactionEnvelope::from_xdr_base64(xdr, Limits::none())
        .expect("transaction XDR must be valid");
}
