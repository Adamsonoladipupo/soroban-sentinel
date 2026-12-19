use serde_json::Value;
use std::time::Duration;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use sentinel_core::adapters::{RetryPolicy, SorobanRpcClient, MAX_KEYS_PER_REQUEST};
use sentinel_core::ports::LedgerReader;

#[tokio::test]
async fn test_rpc_chunking_with_250_keys() {
    let mock_server = MockServer::start().await;

    // Generate 250 unique test keys
    let keys: Vec<String> = (0..250).map(|i| format!("TEST_KEY_{i}")).collect();

    // Both 200-key chunks are sent as one JSON-RPC batch POST.
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(|req: &wiremock::Request| {
            let requests: Vec<Value> = serde_json::from_slice(&req.body).expect("Valid JSON");
            assert_eq!(requests.len(), 2);
            let responses: Vec<Value> = requests
                .iter()
                .map(|request| {
                    assert_eq!(request["method"], "getLedgerEntries");
                    let entries: Vec<Value> = request["params"]["keys"]
                        .as_array()
                        .expect("Keys array in params")
                        .iter()
                        .map(|k| {
                            serde_json::json!({
                                "key": k.as_str().unwrap(),
                                "xdr": format!("XDR_FOR_{}", k.as_str().unwrap()),
                                "liveUntilLedgerSeq": 6000000,
                                "lastModifiedLedgerSeq": 5900000,
                            })
                        })
                        .collect();
                    serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": request["id"],
                        "result": {
                            "latestLedger": 5950000,
                            "entries": entries
                        }
                    })
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(responses)
        })
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = SorobanRpcClient::new(mock_server.uri()).with_retry_policy(RetryPolicy {
        max_retries: 1,
        base_delay: Duration::from_millis(1),
        ..Default::default()
    });

    let results = client
        .get_ledger_entries(&keys)
        .await
        .expect("Chunked queries should succeed");

    // Verify all 250 entries were retrieved and assembled
    assert_eq!(results.len(), 250);
    for (i, entry) in results.iter().enumerate() {
        assert_eq!(entry.key_xdr_base64, format!("TEST_KEY_{i}"));
        assert_eq!(entry.entry_xdr_base64, format!("XDR_FOR_TEST_KEY_{i}"));
        assert_eq!(entry.live_until_ledger_seq, 6000000);
        assert_eq!(entry.last_modified_ledger_seq, 5900000);
    }

    // Verify the mock expectations were satisfied (exactly 1 request)
    mock_server.verify().await;

    // Inspect the batch payload to verify chunk sizes: 200 then 50.
    let received_requests = mock_server.received_requests().await.unwrap();
    assert_eq!(received_requests.len(), 1);

    let body: Value = serde_json::from_slice(&received_requests[0].body).unwrap();
    let batch = body.as_array().unwrap();
    assert_eq!(batch.len(), 2);

    let keys_req_1 = batch[0]["params"]["keys"].as_array().unwrap();
    let keys_req_2 = batch[1]["params"]["keys"].as_array().unwrap();

    assert_eq!(keys_req_1.len(), MAX_KEYS_PER_REQUEST); // 200 keys
    assert_eq!(keys_req_2.len(), 50); // 50 keys
    assert_eq!(keys_req_1[0].as_str().unwrap(), "TEST_KEY_0");
    assert_eq!(keys_req_1[199].as_str().unwrap(), "TEST_KEY_199");
    assert_eq!(keys_req_2[0].as_str().unwrap(), "TEST_KEY_200");
    assert_eq!(keys_req_2[49].as_str().unwrap(), "TEST_KEY_249");
}

use sentinel_core::adapters::MAX_BISECTION_PROBES;

/// Mock RPC that rejects any request containing a `BAD` key with `-32602`,
/// mirroring a node rejecting a malformed ledger key.
async fn bad_key_mock_server() -> MockServer {
    let mock_server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/"))
        .respond_with(|req: &wiremock::Request| {
            let body: Value = serde_json::from_slice(&req.body).expect("Valid JSON");
            let keys = body["params"]["keys"].as_array().expect("keys array");
            if keys.iter().any(|k| k.as_str().unwrap().contains("BAD")) {
                return ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0", "id": 1,
                    "error": {"code": -32602, "message": "invalid params: bad key"}
                }));
            }
            let entries: Vec<Value> = keys
                .iter()
                .map(|k| {
                    serde_json::json!({
                        "key": k.as_str().unwrap(),
                        "xdr": format!("XDR_FOR_{}", k.as_str().unwrap()),
                        "liveUntilLedgerSeq": 6000000,
                        "lastModifiedLedgerSeq": 5900000,
                    })
                })
                .collect();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0", "id": 1,
                "result": {"latestLedger": 5950000, "entries": entries}
            }))
        })
        .mount(&mock_server)
        .await;
    mock_server
}

#[tokio::test]
async fn test_single_bad_key_isolated_valid_entries_preserved() {
    let mock_server = bad_key_mock_server().await;
    let client = SorobanRpcClient::new(mock_server.uri());
    let keys: Vec<String> = (0..8)
        .map(|i| {
            if i == 5 {
                "BAD_KEY".to_string()
            } else {
                format!("KEY_{i}")
            }
        })
        .collect();
    let outcome = client
        .get_ledger_entries_with_isolation(&keys)
        .await
        .unwrap();
    assert_eq!(outcome.entries.len(), 7);
    assert_eq!(outcome.isolated_keys, vec!["BAD_KEY".to_string()]);
    assert!(!outcome.warnings.is_empty());
    assert!(outcome.probe_count > 0 && outcome.probe_count <= MAX_BISECTION_PROBES);
    // Trait path returns the same valid entries without erroring.
    let entries = client.get_ledger_entries(&keys).await.unwrap();
    assert_eq!(entries.len(), 7);
}

#[tokio::test]
async fn test_multiple_bad_keys_isolated() {
    let mock_server = bad_key_mock_server().await;
    let client = SorobanRpcClient::new(mock_server.uri());
    let mut keys: Vec<String> = (0..16).map(|i| format!("KEY_{i}")).collect();
    keys[2] = "BAD_A".to_string();
    keys[13] = "BAD_B".to_string();
    let outcome = client
        .get_ledger_entries_with_isolation(&keys)
        .await
        .unwrap();
    assert_eq!(outcome.entries.len(), 14);
    assert_eq!(outcome.isolated_keys.len(), 2);
    assert!(outcome.isolated_keys.contains(&"BAD_A".to_string()));
    assert!(outcome.isolated_keys.contains(&"BAD_B".to_string()));
}

#[tokio::test]
async fn test_probe_bound_enforced_when_all_keys_bad() {
    let mock_server = bad_key_mock_server().await;
    let client = SorobanRpcClient::new(mock_server.uri());
    let keys: Vec<String> = (0..200).map(|i| format!("BAD_{i}")).collect();
    let outcome = client
        .get_ledger_entries_with_isolation(&keys)
        .await
        .unwrap();
    assert!(outcome.entries.is_empty());
    assert_eq!(outcome.probe_count, MAX_BISECTION_PROBES);
    assert!(outcome.warnings.iter().any(|w| w.contains("probe bound")));
    let requests = mock_server.received_requests().await.unwrap();
    // One initial chunk request plus at most MAX_BISECTION_PROBES probes.
    assert!(requests.len() <= 1 + MAX_BISECTION_PROBES);
}

#[tokio::test]
async fn test_successful_chunk_costs_no_extra_calls() {
    let mock_server = bad_key_mock_server().await;
    let client = SorobanRpcClient::new(mock_server.uri());
    let keys: Vec<String> = (0..4).map(|i| format!("KEY_{i}")).collect();
    let outcome = client
        .get_ledger_entries_with_isolation(&keys)
        .await
        .unwrap();
    assert_eq!(outcome.entries.len(), 4);
    assert_eq!(outcome.probe_count, 0);
    assert_eq!(mock_server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn test_single_key_invalid_params_propagates_error() {
    // Bisection only applies to multi-key chunks: a lone key rejected with
    // -32602 must surface as an RPC error, not an empty outcome.
    let mock_server = bad_key_mock_server().await;
    let client = SorobanRpcClient::new(mock_server.uri());
    let keys = vec!["BAD_KEY".to_string()];
    assert!(client
        .get_ledger_entries_with_isolation(&keys)
        .await
        .is_err());
    assert!(client.get_ledger_entries(&keys).await.is_err());
}
