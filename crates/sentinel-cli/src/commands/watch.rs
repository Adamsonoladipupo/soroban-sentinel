use std::{collections::HashMap, time::Duration};

use sentinel_core::{AlertKind, AlertMinLevel, AlertNotifier, RiskLevel, StorageEntry, TTLReport};
use zeroize::Zeroizing;
use sentinel_core::{
    AlertMinLevel, HysteresisFilter, HysteresisSnapshot, RiskLevel, StorageEntry, TTLReport,
};

use crate::{
    adapters::{
        alert_mattermost::MattermostAlertDispatcher,
        alert_teams::TeamsAlertDispatcher,
        alert_telegram::{
            SentinelEvent, TelegramAlertDispatcher, ENV_TELEGRAM_BOT_TOKEN, ENV_TELEGRAM_CHAT_ID,
        },
    },
    alerts::{
        datadog::{DatadogAdapter, DatadogSite},
        incident::{dedup_key, IncidentDispatcher, Provider},
        webhook_auth::{build_notifier, WebhookAuthConfig, WebhookSigner},
    },
    args::WatchArgs,
    commands::{scan::prepare_scan, EXIT_INVALID_ARGS, EXIT_OK},
    formatters::{render_json, render_text_with_options},
};

/// Builds a configured [`MattermostAlertDispatcher`] when `--alert-mattermost` is supplied.
pub fn build_mattermost_dispatcher(
    args: &WatchArgs,
) -> Result<Option<MattermostAlertDispatcher>, String> {
    let Some(webhook_url) = args.alert_mattermost.as_deref() else {
        return Ok(None);
    };

    let min_level = match args.scan.alert_min_level.as_str() {
        "warn" => AlertMinLevel::Warn,
        "critical" => AlertMinLevel::Critical,
        other => return Err(format!("invalid --alert-min-level value: {other}")),
    };

    let mut dispatcher = MattermostAlertDispatcher::new(webhook_url)
        .map_err(|error| error.to_string())?
        .with_min_level(min_level);

    if let Some(channel) = args.alert_mattermost_channel.as_deref() {
        dispatcher = dispatcher.with_channel(channel);
    }
    if let Some(username) = args.alert_mattermost_username.as_deref() {
        dispatcher = dispatcher.with_username(username);
    }

    Ok(Some(dispatcher))
}

/// Initializes an optional [`TelegramAlertDispatcher`] from CLI/environment credentials.
pub fn init_telegram_dispatcher(
    bot_token: Option<String>,
    chat_id: Option<String>,
) -> Result<Option<TelegramAlertDispatcher>, String> {
    match (bot_token, chat_id) {
        (Some(token), Some(chat_id)) => TelegramAlertDispatcher::new(token, chat_id)
            .map(Some)
            .map_err(|error| error.to_string()),
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => Err(format!(
            "both {ENV_TELEGRAM_BOT_TOKEN} and {ENV_TELEGRAM_CHAT_ID} must be set to enable Telegram alerts"
        )),
    }
}

/// Emits and dispatches [`SentinelEvent::RiskThresholdBreached`] alerts to Telegram for
/// every entry that has entered or changed to a non-`Ok` risk level since the previous scan.
///
/// Entries that return to `RiskLevel::Ok` are cleared from `reported` so future
/// regressions trigger a fresh alert. Failed deliveries remain eligible on the next scan.
pub async fn dispatch_telegram_report(
    dispatcher: &TelegramAlertDispatcher,
    report: &TTLReport,
    keys: &[String],
    reported: &mut HashMap<String, RiskLevel>,
) -> Result<usize, String> {
    if report.entries.len() != keys.len() {
        return Err("Report entries and ledger keys differ in count".into());
    }

    let mut dispatched = 0usize;
    let mut errors = Vec::new();

    for (entry, key) in report.entries.iter().zip(keys) {
        let dedup = dedup_key(&report.network, &report.contract_id, key);
        if entry.status == RiskLevel::Ok {
            reported.remove(&dedup);
            continue;
        }
        if reported.get(&dedup).copied() == Some(entry.status) {
            continue;
        }

        let storage_entry = StorageEntry::new(
            &entry.key_identifier,
            entry.entry_type,
            entry.durability,
            entry.byte_size,
            entry.live_until_ledger,
            report.latest_ledger,
        );
        let event = SentinelEvent::risk_threshold_breached(
            &report.contract_id,
            &report.network,
            storage_entry,
            entry.remaining_ledgers,
            entry.status,
        );

        match dispatcher.handle_event(&event).await {
            Ok(true) => {
                reported.insert(dedup, entry.status);
                dispatched += 1;
            }
            Ok(false) => {
                reported.remove(&dedup);
            }
            Err(error) => {
                errors.push(error.to_string());
            }
        }
    }

    if errors.is_empty() {
        Ok(dispatched)
    } else {
        Err(errors.join(", "))
    }
}

pub async fn run_watch(mut args: WatchArgs) -> i32 {
/// Load persisted hysteresis state. A missing file means fresh state; a
/// corrupted or unsupported-version file warns and also starts fresh.
pub fn load_hysteresis_state(path: &std::path::Path) -> HysteresisFilter {
    let contents = match std::fs::read_to_string(path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return HysteresisFilter::new()
        }
        Err(error) => {
            eprintln!(
                "Warning: could not read watch state file {}: {error}; starting fresh",
                path.display()
            );
            return HysteresisFilter::new();
        }
    };
    match serde_json::from_str::<HysteresisSnapshot>(&contents)
        .map_err(|e| e.to_string())
        .and_then(HysteresisFilter::from_snapshot)
    {
        Ok(filter) => filter,
        Err(error) => {
            eprintln!(
                "Warning: corrupted watch state file {}: {error}; starting fresh",
                path.display()
            );
            HysteresisFilter::new()
        }
    }
}

/// Persist hysteresis state atomically: write a temp file in the same
/// directory, then rename over the target.
pub fn save_hysteresis_state(
    path: &std::path::Path,
    filter: &HysteresisFilter,
) -> std::io::Result<()> {
    let snapshot = filter.snapshot();
    let json = serde_json::to_string_pretty(&snapshot)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty());
    let tmp = match dir {
        Some(dir) => dir.join(format!(
            ".{}.tmp-{}",
            path.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id()
        )),
        None => std::path::PathBuf::from(format!(
            ".{}.tmp-{}",
            path.file_name().unwrap_or_default().to_string_lossy(),
            std::process::id()
        )),
    };
    std::fs::write(&tmp, json)?;
    std::fs::rename(&tmp, path)
}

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
    let mattermost_dispatcher = match build_mattermost_dispatcher(&args) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("Error: {error}");
            return EXIT_INVALID_ARGS;
        }
    };

    let mut teams = if let Some(webhook_url) = args.alert_teams.as_deref() {
        match TeamsAlertDispatcher::new(webhook_url) {
            Ok(dispatcher) => Some(dispatcher),
            Err(error) => {
                eprintln!("Error: {error}");
                return EXIT_INVALID_ARGS;
            }
        }
    } else {
        None
    };

    let providers = [
        args.pagerduty_routing_key
            .take()
            .map(|routing_key| Provider::PagerDuty {
                endpoint: "https://events.pagerduty.com/v2/enqueue"
                    .parse()
                    .expect("valid PagerDuty URL"),
                routing_key,
            }),
        args.opsgenie_api_key
            .take()
            .map(|api_key| Provider::Opsgenie {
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

    // Extract auth credentials and webhook URL before further borrows of args.
    let webhook_url = args.scan.alert_webhook.clone();
    let webhook_secret = args.scan.webhook_secret.take();
    let webhook_bearer_token = args.scan.webhook_bearer_token.take();

    // Build the optional webhook alert notifier with authentication.
    let webhook_notifier = if let Some(ref url) = webhook_url {
        let auth_config = WebhookAuthConfig {
            signer: webhook_secret.map(|s| WebhookSigner::new(s.into_bytes())),
            bearer_token: webhook_bearer_token.map(Zeroizing::new),
        };
        match build_notifier(url.as_str(), auth_config) {
            Ok(n) => Some(n),
            Err(error) => {
                eprintln!("Error: {error}");
                return EXIT_INVALID_ARGS;
            }
        }
    } else {
        None
    };

    let alert_kind = match args.scan.alert_kind.as_str() {
        "slack" => AlertKind::Slack,
        "discord" => AlertKind::Discord,
        _ => {
            eprintln!("Error: unsupported --alert-kind");
            return EXIT_INVALID_ARGS;
        }
    };
    let alert_min_level = match args.scan.alert_min_level.as_str() {
        "warn" => AlertMinLevel::Warn,
        "critical" => AlertMinLevel::Critical,
        _ => {
            eprintln!("Error: unsupported --alert-min-level");
            return EXIT_INVALID_ARGS;
        }
    };

    // Build the optional Datadog adapter when credentials are provided.
    let mut datadog: Option<DatadogAdapter> = if let Some(api_key) = args.datadog_api_key {
        let site = match DatadogSite::parse(&args.datadog_site) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Error: {e}");
                return EXIT_INVALID_ARGS;
            }
        };
        match DatadogAdapter::new(api_key, &site) {
            Ok(adapter) => Some(adapter),
            Err(_) => {
                eprintln!("Error: could not initialize Datadog HTTP client");
                return EXIT_INVALID_ARGS;
            }
        }
    } else {
        None
    };

    let telegram_dispatcher =
        match init_telegram_dispatcher(args.telegram_bot_token, args.telegram_chat_id) {
            Ok(dispatcher) => dispatcher,
            Err(error) => {
                eprintln!("Error: {error}");
                return EXIT_INVALID_ARGS;
            }
        };
    let mut hysteresis = match &args.state_file {
        Some(path) => load_hysteresis_state(path),
        None => HysteresisFilter::new(),
    };
    let mut telegram_reported: HashMap<String, RiskLevel> = hysteresis
        .reported
        .iter()
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    let mut iteration: u64 = 0;

    loop {
        iteration += 1;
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
                // With persisted state, an already-reported breach must not
                // re-fire alerts after a restart.
                let has_new_alert = report.entries.iter().zip(&keys).any(|(entry, key)| {
                    entry.status != RiskLevel::Ok
                        && !hysteresis.already_reported(
                            &dedup_key(&report.network, &report.contract_id, key),
                            entry.status,
                        )
                });
                let dispatch_alerts = args.state_file.is_none() || has_new_alert;
                if dispatch_alerts {
                    for dispatcher in &mut dispatchers {
                        if let Err(error) = dispatcher.observe(&report, &keys).await {
                            eprintln!("Watch notification failed: {error}");
                        }
                    }
                }
                if let Some(notifier) = &webhook_notifier {
                    if let Err(_error) = notifier.notify(&report, alert_kind, alert_min_level).await
                    {
                        eprintln!("Warning: alert delivery failed");
                    }
                }
                if let Some(dd) = datadog.as_mut() {
                    if let Err(error) = dd.observe(&report).await {
                        eprintln!("Datadog notification failed: {error}");
                    if let Some(dd) = datadog.as_mut() {
                        if let Err(error) = dd.observe(&report).await {
                            eprintln!("Datadog notification failed: {error}");
                        }
                    }
                    if let Some(dispatcher) = mattermost_dispatcher.as_ref() {
                        if let Err(error) = dispatcher.dispatch(&report).await {
                            eprintln!("Watch Mattermost notification failed: {error}");
                        }
                    }
                    if let Some(dispatcher) = &telegram_dispatcher {
                        if let Err(error) = dispatch_telegram_report(
                            dispatcher,
                            &report,
                            &keys,
                            &mut telegram_reported,
                        )
                        .await
                        {
                            eprintln!("Watch Telegram notification failed: {error}");
                        }
                    }
                    if let Some(teams) = teams.as_mut() {
                        if let Err(error) = teams.observe(&report).await {
                            eprintln!("Teams notification failed: {error}");
                        }
                    }
                }
                for (entry, key) in report.entries.iter().zip(&keys) {
                    hysteresis.observe(
                        &dedup_key(&report.network, &report.contract_id, key),
                        entry.status,
                    );
                }
                if let Some(path) = &args.state_file {
                    if let Err(error) = save_hysteresis_state(path, &hysteresis) {
                        eprintln!("Warning: could not persist watch state: {error}");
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
        if args.max_iterations.is_some_and(|max| iteration >= max) {
            return EXIT_OK;
        }
        tokio::time::sleep(Duration::from_secs(args.interval)).await;
    }
}
