use std::time::Duration;

use crate::{
    alerts::incident::{IncidentDispatcher, Provider},
    args::WatchArgs,
    commands::{scan::prepare_scan, EXIT_INVALID_ARGS},
    formatters::{render_json, render_text_with_options},
};

pub async fn run_watch(args: WatchArgs) -> i32 {
    if args.scan.baseline.is_some() || args.scan.fail_on_regression {
        eprintln!("Error: baseline comparison is available with sentinel scan");
        return EXIT_INVALID_ARGS;
    }
    let format = args.scan.format.to_ascii_lowercase();
    if !matches!(format.as_str(), "json" | "text") {
        eprintln!("Error: --format must be text or json");
        return EXIT_INVALID_ARGS;
    }
    if let Err(error) = sentinel_core::parse_contract_id(&args.scan.contract_id) {
        eprintln!("Error: {error}");
        return EXIT_INVALID_ARGS;
    }
    let (usecase, request) = match prepare_scan(&args.scan) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };

    let providers = [
        args.pagerduty_routing_key
            .map(|routing_key| Provider::PagerDuty {
                endpoint: "https://events.pagerduty.com/v2/enqueue"
                    .parse()
                    .expect("valid PagerDuty URL"),
                routing_key,
            }),
        args.opsgenie_api_key.map(|api_key| Provider::Opsgenie {
            endpoint: "https://api.opsgenie.com/v2/alerts"
                .parse()
                .expect("valid Opsgenie URL"),
            api_key,
        }),
    ];
    let mut dispatchers: Vec<_> = match providers
        .into_iter()
        .flatten()
        .map(IncidentDispatcher::new)
        .collect()
    {
        Ok(value) => value,
        Err(_) => {
            eprintln!("Error: could not initialize incident HTTP client");
            return EXIT_INVALID_ARGS;
        }
    };

    loop {
        match usecase.execute_with_keys(request.clone()).await {
            Ok((report, keys)) => {
                let output = if format == "json" {
                    render_json(&report)
                } else {
                    Ok(render_text_with_options(&report, args.scan.no_color))
                };
                match output {
                    Ok(output) => println!("{output}"),
                    Err(error) => eprintln!("Watch report failed: {error}"),
                }
                for dispatcher in &mut dispatchers {
                    if let Err(error) = dispatcher.observe(&report, &keys).await {
                        eprintln!("Watch notification failed: {error}");
                    }
                }
            }
            Err(
                error @ (sentinel_core::SentinelError::InvalidXdrKey(_)
                | sentinel_core::SentinelError::InvalidContractAddress(_)),
            ) => {
                eprintln!("Error: {error}");
                return EXIT_INVALID_ARGS;
            }
            Err(sentinel_core::SentinelError::CircuitBreakerOpen { cooldown_secs }) => {
                // The circuit breaker is open: too many consecutive RPC failures have
                // been recorded. Do not issue another request; just log and wait out
                // the configured iteration interval before attempting a half-open probe.
                eprintln!(
                    "Watch: RPC requests are temporarily paused — the circuit breaker is open \
                     after repeated failures. The next probe is permitted after the \
                     {cooldown_secs}s cooldown."
                );
            }
            Err(error) => eprintln!("Watch scan failed: {error}"),
        }
        tokio::time::sleep(Duration::from_secs(args.interval)).await;
    }
}
