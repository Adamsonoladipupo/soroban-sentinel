use assert_cmd::Command;
use sentinel_core::{
    derive_contract_instance_key, derive_sac_admin_key, derive_sac_allowance_key,
    derive_sac_balance_key,
};
use serde_json::Value;
use stellar_strkey::{ed25519::PublicKey, Contract};
use stellar_xdr::curr::{
    AccountId, ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
    LedgerEntryData, Limits, PublicKey as XdrPublicKey, ScAddress, ScContractInstance, ScMap,
    ScMapEntry, ScSymbol, ScVal, ScVec, Uint256, WriteXdr,
};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn sym(s: &str) -> ScVal {
    ScVal::Symbol(ScSymbol(s.try_into().unwrap()))
}

fn instance_xdr(contract: [u8; 32], admin: [u8; 32]) -> String {
    let metadata = ScVal::Map(Some(ScMap(
        vec![
            ScMapEntry {
                key: sym("name"),
                val: ScVal::String(stellar_xdr::curr::ScString(
                    "Test Token".try_into().unwrap(),
                )),
            },
            ScMapEntry {
                key: sym("symbol"),
                val: sym("TST"),
            },
            ScMapEntry {
                key: sym("decimal"),
                val: ScVal::U32(7),
            },
        ]
        .try_into()
        .unwrap(),
    )));
    let admin_key = ScVal::Vec(Some(ScVec(vec![sym("Admin")].try_into().unwrap())));
    let storage = ScMap(
        vec![
            ScMapEntry {
                key: sym("METADATA"),
                val: metadata,
            },
            ScMapEntry {
                key: admin_key,
                val: ScVal::Address(ScAddress::Account(AccountId(
                    XdrPublicKey::PublicKeyTypeEd25519(Uint256(admin)),
                ))),
            },
        ]
        .try_into()
        .unwrap(),
    );
    LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: ScAddress::Contract(Hash(contract)),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::StellarAsset,
            storage: Some(storage),
        }),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

#[tokio::test]
async fn sac_inspects_instance_admin_holder_and_allowance() {
    let rpc = MockServer::start().await;
    let contract_bytes = [9u8; 32];
    let contract = Contract(contract_bytes).to_string();
    let holder = PublicKey([3u8; 32]).to_string();
    let spender = PublicKey([4u8; 32]).to_string();
    let admin = PublicKey([5u8; 32]).to_string();
    let instance_key = derive_contract_instance_key(&contract_bytes).unwrap();
    let admin_key = derive_sac_admin_key(&contract_bytes).unwrap();
    let balance_key = derive_sac_balance_key(&contract_bytes, &holder).unwrap();
    let allowance_key = derive_sac_allowance_key(&contract_bytes, &holder, &spender).unwrap();
    let xdr = instance_xdr(contract_bytes, [5u8; 32]);

    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(move |request: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&request.body).unwrap();
            assert_eq!(body["method"], "getLedgerEntries");
            let keys = body["params"]["keys"].as_array().unwrap();
            assert_eq!(keys.len(), 4);
            let entries: Vec<Value> = keys
                .iter()
                .map(|k| {
                    let key = k.as_str().unwrap();
                    let (entry_xdr, live) = if key == instance_key {
                        (xdr.clone(), 9000)
                    } else if key == admin_key {
                        ("ADMIN_XDR".to_string(), 8000)
                    } else if key == balance_key {
                        ("BALANCE_XDR".to_string(), 7000)
                    } else if key == allowance_key {
                        ("ALLOWANCE_XDR".to_string(), 6000)
                    } else {
                        panic!("unexpected key {key}");
                    };
                    serde_json::json!({
                        "key": key, "xdr": entry_xdr,
                        "liveUntilLedgerSeq": live, "lastModifiedLedgerSeq": 100
                    })
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0", "id": 1,
                "result": {"latestLedger": 1000, "entries": entries}
            }))
        })
        .mount(&rpc)
        .await;

    let allowance = format!("{holder}:{spender}");
    let output = Command::cargo_bin("sentinel")
        .unwrap()
        .args([
            "sac",
            &contract,
            "--rpc-url",
            &rpc.uri(),
            "--holder",
            &holder,
            "--allowance",
            &allowance,
            "--format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(report["contract_id"], contract);
    assert_eq!(report["admin"], admin);
    assert_eq!(report["keys"].as_array().unwrap().len(), 4);
    assert!(report["keys"]
        .as_array()
        .unwrap()
        .iter()
        .all(|k| k["found"] == true));
    let labels: Vec<&str> = report["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["label"].as_str().unwrap())
        .collect();
    assert_eq!(labels[0], "instance");
    assert_eq!(labels[1], "admin");
    assert!(labels[2].starts_with("balance:"));
    assert!(labels[3].starts_with("allowance:"));
}

#[test]
fn sac_rejects_invalid_allowance_pair() {
    let contract = Contract([9u8; 32]).to_string();
    Command::cargo_bin("sentinel")
        .unwrap()
        .args(["sac", &contract, "--allowance", "no-colon-here"])
        .assert()
        .code(10);
}
