use assert_cmd::Command;
use serde_json::{json, Value};
use stellar_xdr::curr::{Limits, ScVal, WriteXdr};
use wiremock::{matchers::body_partial_json, Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn formats_and_filters_events() {
    let server = MockServer::start().await;
    let id = stellar_strkey::Contract([1; 32]).to_string();
    let event = |name: &str| json!({"id":name,"contractId":id,"ledger":42,"topic":[ScVal::Symbol(name.try_into().unwrap()).to_xdr_base64(Limits::none()).unwrap()],"value":ScVal::U32(99).to_xdr_base64(Limits::none()).unwrap()});
    for (request, result) in [
        (
            json!({"method":"getLatestLedger"}),
            json!({"sequence":141,"protocolVersion":22}),
        ),
        (
            json!({"method":"getEvents","params":{"startLedger":42}}),
            json!({"events":[event("extend_ttl"),event("archived"),event("restore")]}),
        ),
    ] {
        Mock::given(body_partial_json(request))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"jsonrpc":"2.0","id":1,"result":result})),
            )
            .mount(&server)
            .await;
    }
    let run = |args: &[&str]| {
        let output = Command::cargo_bin("sentinel")
            .unwrap()
            .args(["events", &id, "--rpc-url", &server.uri()])
            .args(args)
            .assert()
            .success();
        String::from_utf8(output.get_output().stdout.clone()).unwrap()
    };
    assert!(run(&[]).contains("ttl-extension"));
    let json = run(&[
        "--format",
        "json",
        "--kind",
        "archived",
        "--start-ledger",
        "42",
    ]);
    let rows: Vec<Value> = serde_json::from_str(&json).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["kind"], "archived");
    let lines = run(&["--format", "ndjson"]);
    let rows: Vec<Value> = lines
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2]["kind"], "restored");
}
