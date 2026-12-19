//! `sentinel sac` — Stellar Asset Contract full storage inspector.
//!
//! Inspects a SAC's instance entry (decoded token metadata + admin), the
//! admin entry, and any requested holder balance / allowance persistent
//! keys in a single `getLedgerEntries` round-trip.

use sentinel_core::{
    derive_contract_instance_key, derive_sac_admin_key, derive_sac_allowance_key,
    derive_sac_balance_key, extract_sac_admin_address, extract_sac_asset_info, parse_contract_id,
    SorobanRpcClient,
};

use crate::{
    args::SacArgs,
    commands::{resolve_rpc_url, EXIT_INVALID_ARGS, EXIT_OK, EXIT_RPC_FAILURE},
};

struct InspectedKey {
    label: String,
    key_xdr: String,
}

pub async fn run_sac(args: SacArgs) -> i32 {
    let contract_bytes = match parse_contract_id(&args.contract_id) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };
    let rpc_url = match resolve_rpc_url(&args.network, args.rpc_url.as_deref()) {
        Ok(url) => url,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };

    let mut keys: Vec<InspectedKey> = Vec::new();
    let mut push = |label: String, derived: sentinel_core::SentinelResult<String>| match derived {
        Ok(key_xdr) => {
            keys.push(InspectedKey { label, key_xdr });
            Ok(())
        }
        Err(error) => Err(error),
    };
    let derived = (|| -> sentinel_core::SentinelResult<()> {
        push(
            "instance".to_string(),
            derive_contract_instance_key(&contract_bytes),
        )?;
        push("admin".to_string(), derive_sac_admin_key(&contract_bytes))?;
        for holder in &args.holder {
            push(
                format!("balance:{holder}"),
                derive_sac_balance_key(&contract_bytes, holder),
            )?;
        }
        for allowance in &args.allowance {
            let Some((from, spender)) = allowance.split_once(':') else {
                return Err(sentinel_core::SentinelError::InvalidXdrKey(format!(
                    "--allowance must be FROM:SPENDER, got '{allowance}'"
                )));
            };
            push(
                format!("allowance:{from}:{spender}"),
                derive_sac_allowance_key(&contract_bytes, from, spender),
            )?;
        }
        Ok(())
    })();
    if let Err(error) = derived {
        eprintln!("Error: {error}");
        return EXIT_INVALID_ARGS;
    }

    let client = SorobanRpcClient::new(rpc_url);
    let key_xdrs: Vec<String> = keys.iter().map(|k| k.key_xdr.clone()).collect();
    let outcome = match client.get_ledger_entries_with_isolation(&key_xdrs).await {
        Ok(outcome) => outcome,
        Err(error) => {
            eprintln!("Error: SAC inspection RPC failed: {error}");
            return EXIT_RPC_FAILURE;
        }
    };

    let entry_for = |key_xdr: &str| {
        outcome
            .entries
            .iter()
            .find(|entry| entry.key_xdr_base64 == key_xdr)
    };
    let instance_entry = entry_for(&keys[0].key_xdr);
    let asset_info = instance_entry.and_then(|entry| {
        extract_sac_asset_info(&entry.entry_xdr_base64)
            .ok()
            .flatten()
    });
    let admin_address = instance_entry.and_then(|entry| {
        extract_sac_admin_address(&entry.entry_xdr_base64)
            .ok()
            .flatten()
    });

    let key_reports: Vec<serde_json::Value> = keys
        .iter()
        .map(|key| {
            let entry = entry_for(&key.key_xdr);
            serde_json::json!({
                "label": key.label,
                "key_xdr": key.key_xdr,
                "found": entry.is_some(),
                "live_until_ledger_seq": entry.map(|e| e.live_until_ledger_seq),
                "last_modified_ledger_seq": entry.map(|e| e.last_modified_ledger_seq),
            })
        })
        .collect();

    if args.format == "json" {
        let report = serde_json::json!({
            "contract_id": args.contract_id,
            "network": args.network,
            "asset": asset_info,
            "admin": admin_address,
            "keys": key_reports,
            "warnings": outcome.warnings,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
        );
    } else {
        println!("SAC {}", args.contract_id);
        if let Some(info) = &asset_info {
            println!(
                "Asset: {} ({}) decimals={} native={}",
                info.name.as_deref().unwrap_or("-"),
                info.symbol.as_deref().unwrap_or("-"),
                info.decimals
                    .map(|d| d.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                info.is_native
            );
            if let Some(issuer) = &info.issuer {
                println!("Issuer: {issuer}");
            }
        } else {
            println!("Asset: metadata not found (not a SAC instance?)");
        }
        println!("Admin: {}", admin_address.as_deref().unwrap_or("-"));
        for key in &keys {
            match entry_for(&key.key_xdr) {
                Some(entry) => println!(
                    "{}: live_until={} last_modified={}",
                    key.label, entry.live_until_ledger_seq, entry.last_modified_ledger_seq
                ),
                None => println!("{}: not found", key.label),
            }
        }
        for warning in &outcome.warnings {
            eprintln!("Warning: {warning}");
        }
    }
    EXIT_OK
}
