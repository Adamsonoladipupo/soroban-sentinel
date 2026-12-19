use sentinel_core::{
    adapters::SorobanRpcClient, domain::events::StateArchivalEventKind::*,
    ports::events::EventStreamReader,
};
use serde_json::json;
use stellar_xdr::curr::{Limits, ScVal, WriteXdr};
use wiremock::{matchers::body_partial_json, Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn follows_cursor_and_decodes_lifecycle_events() {
    let server = MockServer::start().await;
    let id = stellar_strkey::Contract([1; 32]).to_string();
    let event = |name: &str| json!({"id":name,"contractId":id,"ledger":42,"topic":[ScVal::Symbol(name.try_into().unwrap()).to_xdr_base64(Limits::none()).unwrap()],"value":ScVal::U32(99).to_xdr_base64(Limits::none()).unwrap()});
    for (params, result) in [
        (
            json!({"startLedger":42,"filters":[{"contractIds":[id]}]}),
            json!({"events":[event("extend_ttl"),event("transfer")],"cursor":"next"}),
        ),
        (
            json!({"pagination":{"cursor":"next"}}),
            json!({"events":[event("archived"),event("restore")]}),
        ),
    ] {
        Mock::given(body_partial_json(
            json!({"method":"getEvents","params":params}),
        ))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc":"2.0","id":1,"result":result})),
        )
        .expect(1)
        .mount(&server)
        .await;
    }
    let events = SorobanRpcClient::new(server.uri())
        .get_contract_events(&id, 42)
        .await
        .unwrap();
    assert_eq!(
        events.iter().map(|e| e.kind).collect::<Vec<_>>(),
        [TtlExtension, Archived, Restored]
    );
    assert_eq!(events[0].live_until_ledger, Some(99));
    let requests = server.received_requests().await.unwrap();
    assert!(
        requests[1].body_json::<serde_json::Value>().unwrap()["params"]
            .get("startLedger")
            .is_none()
    );
}
