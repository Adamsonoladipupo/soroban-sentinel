use super::SorobanRpcClient;
use crate::{
    domain::events::{ContractEvent, StateArchivalEventKind},
    error::{SentinelError, SentinelResult},
    ports::events::EventStreamReader,
};
use serde::Deserialize;
use serde_json::json;
use stellar_xdr::curr::{Limits, ReadXdr, ScVal};

#[derive(Deserialize)]
struct Page {
    events: Vec<Event>,
    cursor: Option<String>,
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Event {
    id: String,
    contract_id: String,
    ledger: u32,
    topic: Vec<String>,
    value: String,
}

fn decode(raw: &str) -> SentinelResult<ScVal> {
    ScVal::from_xdr_base64(
        raw,
        Limits {
            depth: 32,
            len: 1024 * 1024,
        },
    )
    .map_err(|e| SentinelError::SerializationError(format!("Invalid event XDR: {e}")))
}

impl Event {
    fn parse(self) -> SentinelResult<Option<ContractEvent>> {
        let Some(first) = self.topic.first() else {
            return Ok(None);
        };
        let ScVal::Symbol(symbol) = decode(first)? else {
            return Ok(None);
        };
        // Lifecycle symbols are a contract convention. Ignore unrelated events.
        let kind = match symbol.to_string().to_ascii_lowercase().as_str() {
            "extend_ttl" | "ttl_extension" | "bump" | "bump_ttl" => {
                StateArchivalEventKind::TtlExtension
            }
            "archive" | "archived" => StateArchivalEventKind::Archived,
            "restore" | "restored" => StateArchivalEventKind::Restored,
            _ => return Ok(None),
        };
        let live_until_ledger = match decode(&self.value)? {
            ScVal::U32(n) if kind == StateArchivalEventKind::TtlExtension => Some(n),
            _ => None,
        };
        Ok(Some(ContractEvent {
            id: self.id,
            contract_id: self.contract_id,
            ledger: self.ledger,
            kind,
            topics: self.topic,
            value_xdr: self.value,
            live_until_ledger,
        }))
    }
}

#[async_trait::async_trait]
impl EventStreamReader for SorobanRpcClient {
    async fn get_contract_events(
        &self,
        contract_id: &str,
        start_ledger: u32,
    ) -> SentinelResult<Vec<ContractEvent>> {
        super::parse_contract_id(contract_id)?;
        const LIMIT: usize = 200;
        let mut events = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut params = json!({"startLedger":start_ledger,"filters":[{"contractIds":[contract_id],"topics":[["*","**"]]}],"pagination":{"limit":LIMIT}});
        loop {
            let page: Page = self.send_rpc_request("getEvents", &params).await?;
            let count = page.events.len();
            if count == 0 {
                break;
            }
            let next = page
                .cursor
                .or_else(|| (count == LIMIT).then(|| page.events[count - 1].id.clone()));
            for event in page.events {
                if event.contract_id == contract_id {
                    if let Some(parsed) = event.parse()? {
                        events.push(parsed);
                    }
                }
            }
            let Some(cursor) = next.filter(|s| !s.is_empty()) else {
                break;
            };
            if !seen.insert(cursor.clone()) {
                return Err(SentinelError::SerializationError(
                    "Repeated getEvents cursor".into(),
                ));
            }
            params.as_object_mut().unwrap().remove("startLedger");
            params["pagination"]["cursor"] = json!(cursor);
        }
        Ok(events)
    }
}
