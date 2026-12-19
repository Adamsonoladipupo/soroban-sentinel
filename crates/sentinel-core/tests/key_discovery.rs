use sentinel_core::discover_storage_keys;
use stellar_xdr::curr::{
    ContractCodeEntry, ContractCodeEntryExt, ContractDataDurability, Hash, LedgerKey, Limits,
    ScSpecEntry, ScSpecUdtUnionCaseV0, ScSpecUdtUnionCaseVoidV0, ScSpecUdtUnionV0, ScVal, WriteXdr,
};

fn type_entry(name: &str, case: &str) -> ScSpecEntry {
    ScSpecEntry::UdtUnionV0(ScSpecUdtUnionV0 {
        name: name.try_into().unwrap(),
        doc: "".try_into().unwrap(),
        lib: "".try_into().unwrap(),
        cases: vec![ScSpecUdtUnionCaseV0::VoidV0(ScSpecUdtUnionCaseVoidV0 {
            name: case.try_into().unwrap(),
            doc: "".try_into().unwrap(),
        })]
        .try_into()
        .unwrap(),
    })
}

#[test]
fn key_discovery_reads_a_sample_wasm_spec_and_ignores_non_storage_types() {
    // A minimal WASM module with the same XDR custom section shape emitted by Soroban.
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();
    let mut contents = b"\x0econtractspecv0".to_vec();
    for entry in [type_entry("DataKey", "Count"), type_entry("Order", "Paid")] {
        contents.extend(entry.to_xdr(Limits::none()).unwrap());
    }
    assert!(contents.len() < 128);
    wasm.extend([0, contents.len() as u8]);
    wasm.extend(contents);
    let code = ContractCodeEntry {
        ext: ContractCodeEntryExt::V0,
        hash: Hash([0; 32]),
        code: wasm.try_into().unwrap(),
    };
    let keys = discover_storage_keys(
        "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        &code,
    )
    .unwrap();
    let symbol = ScVal::Symbol(stellar_xdr::curr::ScSymbol("Count".try_into().unwrap()));
    assert_eq!(keys.len(), 4);
    for durability in [
        ContractDataDurability::Persistent,
        ContractDataDurability::Temporary,
    ] {
        assert!(keys.iter().any(|key| matches!(key, LedgerKey::ContractData(data) if data.durability == durability && data.key == symbol)));
        assert!(keys.iter().any(
            |key| matches!(key, LedgerKey::ContractData(data) if data.durability == durability &&
            matches!(&data.key, ScVal::Vec(Some(list)) if list.as_slice() == std::slice::from_ref(&symbol)))
        ));
    }
}

use sentinel_core::{derive_sac_admin_key, derive_sac_allowance_key};
use stellar_xdr::curr::ReadXdr;

#[test]
fn sac_admin_and_allowance_keys_are_canonical_and_validated() {
    let contract = [7u8; 32];
    let admin = derive_sac_admin_key(&contract).unwrap();
    assert_eq!(admin, derive_sac_admin_key(&contract).unwrap());
    let decoded = LedgerKey::from_xdr_base64(&admin, Limits::none()).unwrap();
    match decoded {
        LedgerKey::ContractData(data) => {
            assert_eq!(data.durability, ContractDataDurability::Persistent);
            match data.key {
                ScVal::Vec(Some(vec)) => {
                    assert_eq!(vec.0.len(), 1);
                    assert!(
                        matches!(&vec.0[0], ScVal::Symbol(sym) if sym.0.to_string() == "Admin")
                    );
                }
                other => panic!("expected Vec([Admin]), got {other:?}"),
            }
        }
        other => panic!("expected ContractData key, got {other:?}"),
    }
    // Allowance validates G.../C... strkeys for both parties.
    let holder = stellar_strkey::ed25519::PublicKey([1u8; 32]).to_string();
    let spender = stellar_strkey::Contract([2u8; 32]).to_string();
    assert!(derive_sac_allowance_key(&contract, &holder, &spender).is_ok());
    assert!(derive_sac_allowance_key(&contract, "not-an-address", &spender).is_err());
    assert!(derive_sac_allowance_key(&contract, &holder, "GINVALID").is_err());
}
