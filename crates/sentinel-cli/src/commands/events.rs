use super::{resolve_rpc_url, scan::resolve_alias, EXIT_INVALID_ARGS, EXIT_OK, EXIT_RPC_FAILURE};
use crate::args::EventsArgs;
use sentinel_core::{
    adapters::SorobanRpcClient,
    domain::events::StateArchivalEventKind,
    ports::{events::EventStreamReader, reader::LedgerReader},
};

fn label(kind: StateArchivalEventKind) -> &'static str {
    match kind {
        StateArchivalEventKind::TtlExtension => "ttl-extension",
        StateArchivalEventKind::Archived => "archived",
        StateArchivalEventKind::Restored => "restored",
    }
}

pub async fn run_events(mut args: EventsArgs) -> i32 {
    if let Err(code) = resolve_alias(&mut args.contract_id) {
        return code;
    }
    if let Err(e) = sentinel_core::parse_contract_id(&args.contract_id) {
        eprintln!("Error: {e}");
        return EXIT_INVALID_ARGS;
    }
    let url = match resolve_rpc_url(&args.network, args.rpc_url.as_deref()) {
        Ok(url) => url,
        Err(e) => {
            eprintln!("Error: {e}");
            return EXIT_INVALID_ARGS;
        }
    };
    let client = SorobanRpcClient::new(url);
    let result = async {
        let start = match args.start_ledger {
            Some(n) => n,
            None => client
                .get_latest_ledger()
                .await?
                .sequence
                .saturating_sub(99)
                .max(1),
        };
        client.get_contract_events(&args.contract_id, start).await
    }
    .await;
    let mut events = match result {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Error: {e}");
            return EXIT_RPC_FAILURE;
        }
    };
    events.retain(|e| args.kind == "all" || label(e.kind) == args.kind);
    match args.format.as_str() {
        "json" => println!("{}", serde_json::json!(events)),
        "ndjson" => {
            for event in events {
                println!("{}", serde_json::json!(event))
            }
        }
        _ => {
            println!("Contract {}", args.contract_id);
            println!("LEDGER     KIND           LIVE UNTIL   EVENT ID");
            for e in events {
                println!(
                    "{:<10} {:<14} {:<12} {}",
                    e.ledger,
                    label(e.kind),
                    e.live_until_ledger
                        .map_or_else(|| "-".to_string(), |n| n.to_string()),
                    e.id
                )
            }
        }
    }
    EXIT_OK
}
