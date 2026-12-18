use clap::{Args, Parser, Subcommand};
use sentinel_core::domain::DEFAULT_SAMPLE_WINDOW_LEDGERS;

/// Autonomous storage TTL monitoring and expiry-risk detection for Soroban smart contracts.
#[derive(Parser, Debug)]
#[command(
    name = "sentinel",
    author = "Soroban Sentinel Contributors",
    version,
    about = "Autonomous storage TTL monitoring and expiry-risk detection for Soroban smart contracts on Stellar",
    long_about = "Soroban Sentinel provides operator-grade storage TTL monitoring, expiry-risk classification, and automated maintenance detection for smart contracts on the Stellar network."
)]
pub struct Cli {
    /// OTLP collector endpoint for traces and metrics (e.g. "http://localhost:4317").
    ///
    /// Falls back to the OTEL_EXPORTER_OTLP_ENDPOINT environment variable.
    #[arg(long = "otlp-endpoint", global = true, value_name = "URL")]
    pub otlp_endpoint: Option<String>,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Scan a contract and inspect storage entry TTL status and expiry risk
    Scan(Box<ScanArgs>),
    /// Model the expiration timeline of storage entries that will not be renewed
    PrunePlan(PrunePlanArgs),
    /// Export OpenAPI 3.1 webhook contracts offline
    ExportOpenapi(ExportOpenapiArgs),
    /// Score contract health from a fleet manifest
    HealthMatrix(HealthMatrixArgs),
    /// Rank resolved contract entries by serialized byte size
    TopConsumers(TopConsumersArgs),
    /// Check Soroban RPC connectivity, network identity, and protocol support
    Doctor(DoctorArgs),
    /// Measure the connection and response latency of a Soroban RPC endpoint
    TraceRoute(TraceRouteArgs),
    /// Monitor one contract and notify configured incident providers
    Watch(Box<WatchArgs>),

    /// Compare the cost of extending contract storage TTL across duration tiers
    CostMatrix(CostMatrixArgs),

    /// Bundle contract and persistent-key TTL extensions into simulated transactions
    Bundle(BundleArgs),

    /// Build, sign, and optionally submit a TTL extension transaction
    Bump(BumpArgs),

    /// Detect archived persistent keys and assemble CAP-0046 restoration transactions
    Restore(RestoreArgs),

    /// Check one contract as a monitoring plugin, or scan a fleet manifest
    Check(CheckArgs),

    /// Audit contract storage placement, entry sizes, and cost-saving opportunities
    AuditKeys(AuditKeysArgs),
    /// Generate a systemd or launchd service definition for autonomous watching
    InstallService(InstallServiceArgs),

    /// Generate a sentinel.toml fleet manifest
    Init(InitArgs),

    /// Generate Docker deployment files
    GenerateDocker(GenerateDockerArgs),

    /// Encode a Soroban storage key expression as XDR
    KeyEncode(KeyEncodeArgs),

    /// Decode a base64 Soroban storage key XDR value
    KeyDecode(KeyDecodeArgs),

    /// Compare two saved JSON TTL reports without using RPC
    DiffReports(DiffReportsArgs),

    /// Compare a contract's storage health across two Stellar networks
    DiffNetworks(DiffNetworksArgs),

    /// Compare storage keys between two saved scan reports
    KeyDiff(KeyDiffArgs),

    /// Estimate the fee for extending a contract footprint TTL
    Forecast(ForecastArgs),

    /// Display network state-archival and contract entry limits
    Network(NetworkArgs),
    /// Estimate a contract TTL extension's resource limits
    EstimateGas(EstimateGasArgs),

    /// Analyze historical scan snapshots to project TTL decay and threshold crossings
    Trend(TrendArgs),
}

/// Command-line arguments for `sentinel generate-docker`.
#[derive(Args, Debug, Clone)]
pub struct GenerateDockerArgs {
    /// Directory where Docker deployment files are written
    #[arg(long = "out-dir", default_value = ".", value_name = "PATH")]
    pub out_dir: std::path::PathBuf,
}

#[derive(Args, Debug)]
pub struct TraceRouteArgs {
    #[arg(long, value_name = "URL")]
    pub rpc_url: String,
    /// Emit timing measurements as JSON
    #[arg(long)]
    pub json: bool,
    /// Disable ANSI color codes in terminal output
    #[arg(long)]
    pub no_color: bool,
}

#[derive(Args, Debug)]
pub struct DoctorArgs {
    #[arg(long, value_name = "URL", env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,
    #[arg(long, default_value = "testnet", value_name = "NETWORK")]
    pub network: String,
    /// Disable ANSI color codes in text output (also honored via the NO_COLOR environment variable)
    #[arg(long = "no-color")]
    pub no_color: bool,
}

#[derive(Args, Debug, Clone)]
pub struct EstimateGasArgs {
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: String,
    #[arg(long = "extend-by", value_name = "LEDGERS")]
    pub extend_by: u32,
    #[arg(long, default_value = "testnet", value_name = "NETWORK")]
    pub network: String,
    #[arg(long, value_name = "URL", env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,
    #[arg(long = "key", value_name = "SYMBOL")]
    pub key: Vec<String>,
    #[arg(long = "key-xdr", value_name = "BASE64_XDR")]
    pub key_xdr: Vec<String>,
    #[arg(long = "key-expr", value_name = "EXPR")]
    pub key_expr: Vec<String>,
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,
}

// Avoid Debug implementations that print provider credentials.
#[derive(Args)]
pub struct WatchArgs {
    #[command(flatten)]
    pub scan: ScanArgs,
    /// Seconds between scans
    #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(1..))]
    pub interval: u64,
    #[arg(long, env = "PAGERDUTY_ROUTING_KEY", hide_env_values = true)]
    pub pagerduty_routing_key: Option<String>,
    #[arg(long, env = "OPSGENIE_API_KEY", hide_env_values = true)]
    pub opsgenie_api_key: Option<String>,
    /// Mattermost incoming webhook URL for formatted alert cards
    #[arg(
        long = "alert-mattermost",
        env = "SENTINEL_ALERT_MATTERMOST",
        value_name = "URL",
        hide_env_values = true
    )]
    pub alert_mattermost: Option<String>,
    /// Optional Mattermost channel override for incoming webhook alerts
    #[arg(long = "alert-mattermost-channel", value_name = "CHANNEL")]
    pub alert_mattermost_channel: Option<String>,
    /// Optional Mattermost username override for incoming webhook alerts
    #[arg(long = "alert-mattermost-username", value_name = "USERNAME")]
    pub alert_mattermost_username: Option<String>,
    /// Telegram Bot API token for outbound risk alerts
    #[arg(long, env = "SENTINEL_TELEGRAM_BOT_TOKEN", hide_env_values = true)]
    pub telegram_bot_token: Option<String>,
    /// Telegram target chat or channel ID for outbound risk alerts
    #[arg(
        long,
        env = "SENTINEL_TELEGRAM_CHAT_ID",
        hide_env_values = true,
        allow_hyphen_values = true
    )]
    pub telegram_chat_id: Option<String>,
    /// Datadog API key for metrics and events submission
    #[arg(
        long,
        env = "DATADOG_API_KEY",
        hide_env_values = true,
        value_name = "KEY"
    )]
    pub datadog_api_key: Option<String>,
    /// Datadog intake site: "datadoghq.com" (US, default) or "datadoghq.eu" (EU)
    #[arg(long, default_value = "datadoghq.com", value_name = "SITE",
          value_parser = ["datadoghq.com", "datadoghq.eu"])]
    pub datadog_site: String,
    /// Microsoft Teams incoming webhook URL for Adaptive Card alerts
    #[arg(
        long = "alert-teams",
        env = "TEAMS_WEBHOOK_URL",
        hide_env_values = true,
        value_name = "WEBHOOK_URL"
    )]
    pub alert_teams: Option<String>,
}

impl std::fmt::Debug for WatchArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WatchArgs").finish_non_exhaustive()
    }
}

/// Command-line arguments for forecast.
#[derive(Args, Debug, Clone)]
pub struct ForecastArgs {
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: String,
    #[arg(long, value_name = "LEDGER", value_parser = clap::value_parser!(u32).range(1..))]
    pub extend_to: u32,
    #[arg(long, value_name = "G...")]
    pub source: String,
    #[arg(long, default_value = "testnet")]
    pub network: String,
    #[arg(long, env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,
    #[arg(long = "key", value_name = "SYMBOL")]
    pub key: Vec<String>,
    #[arg(long = "key-xdr", value_name = "BASE64_XDR")]
    pub key_xdr: Vec<String>,
    #[arg(long = "key-expr", value_name = "EXPR")]
    pub key_expr: Vec<String>,
}

/// Command-line arguments for `sentinel init`.
#[derive(Args, Debug, Clone)]
pub struct InitArgs {
    /// Path to the manifest to create
    #[arg(long, default_value = "sentinel.toml", value_name = "PATH")]
    pub output: std::path::PathBuf,

    /// Target Stellar network
    #[arg(long, default_value = "testnet", value_name = "NETWORK")]
    pub network: String,

    /// Contract ID to include (repeatable)
    #[arg(long = "contract", value_name = "ID")]
    pub contracts: Vec<String>,

    /// Persistent symbol key to include on every contract (repeatable)
    #[arg(long = "key", value_name = "SYM")]
    pub keys: Vec<String>,

    /// Warning threshold in ledgers
    #[arg(long, default_value_t = 120960, value_name = "LEDGERS")]
    pub warning_threshold: u32,

    /// Critical threshold in ledgers
    #[arg(long, value_name = "LEDGERS")]
    pub critical_threshold: Option<u32>,

    /// Do not prompt for missing values
    #[arg(long)]
    pub non_interactive: bool,

    /// Replace an existing output file
    #[arg(long)]
    pub force: bool,
}

/// Command-line arguments for `sentinel key-encode`.
#[derive(Args, Debug, Clone)]
pub struct KeyEncodeArgs {
    /// Key expression, such as `sym:Balance` or `vec[sym:Balance, u32:1]`
    #[arg(value_name = "EXPRESSION")]
    pub expression: String,

    /// Contract ID; when supplied, encode a full LedgerKey instead of ScVal
    #[arg(long, value_name = "ID")]
    pub contract: Option<String>,

    /// Ledger data durability for full LedgerKey output
    #[arg(long, default_value = "persistent", value_parser = ["persistent", "temporary"])]
    pub durability: String,

    /// Output format
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,
}

/// Command-line arguments for `sentinel key-decode`.
#[derive(Args, Debug, Clone)]
pub struct KeyDecodeArgs {
    /// Base64 XDR for a ScVal or LedgerKey
    #[arg(value_name = "BASE64_XDR")]
    pub xdr: String,

    /// Output format
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,
}

/// Command-line arguments for `sentinel diff-reports`.
#[derive(Args, Debug, Clone)]
pub struct DiffReportsArgs {
    /// Older JSON TTL report
    #[arg(value_name = "OLD_JSON")]
    pub old: std::path::PathBuf,

    /// Newer JSON TTL report
    #[arg(value_name = "NEW_JSON")]
    pub new: std::path::PathBuf,

    /// Output format
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,

    /// Return exit code 2 when a risk regression or removal is found
    #[arg(long)]
    pub fail_on_regression: bool,
}

/// Arguments for `sentinel key-diff`.
#[derive(Args, Debug, Clone)]
pub struct KeyDiffArgs {
    /// Earlier scan report
    #[arg(long, value_name = "SCAN_A.json")]
    pub before: std::path::PathBuf,
    /// Later scan report
    #[arg(long, value_name = "SCAN_B.json")]
    pub after: std::path::PathBuf,
    /// Output format
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,
    /// Disable ANSI color codes in text output
    #[arg(long = "no-color")]
    pub no_color: bool,
}

/// Command-line arguments for `sentinel diff-networks`.
#[derive(Args, Debug, Clone)]
pub struct DiffNetworksArgs {
    /// Contract address to scan on both networks
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: String,

    /// First Stellar network
    #[arg(long = "network-a", value_name = "NET_A")]
    pub network_a: String,

    /// Second Stellar network
    #[arg(long = "network-b", value_name = "NET_B")]
    pub network_b: String,

    /// Custom Soroban RPC endpoint for network A
    #[arg(long = "rpc-url-a", value_name = "URL")]
    pub rpc_url_a: Option<String>,

    /// Custom Soroban RPC endpoint for network B
    #[arg(long = "rpc-url-b", value_name = "URL")]
    pub rpc_url_b: Option<String>,

    /// TTL horizon difference in ledgers that is considered significant
    #[arg(
        long = "ttl-drift-threshold",
        default_value_t = 0,
        value_name = "LEDGERS"
    )]
    pub ttl_drift_threshold: u32,

    /// Persistent storage symbol key to compare (repeatable)
    #[arg(long = "key", value_name = "SYMBOL")]
    pub key: Vec<String>,

    /// Persistent storage key encoded as base64 XDR (repeatable)
    #[arg(long = "key-xdr", value_name = "BASE64_XDR")]
    pub key_xdr: Vec<String>,

    /// Persistent storage key encoded as a typed expression (repeatable)
    #[arg(long = "key-expr", value_name = "EXPR")]
    pub key_expr: Vec<String>,

    /// Output format
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,
}

/// Command-line arguments for the `sentinel scan` command.
#[derive(Args, Debug, Clone)]
pub struct ScanArgs {
    /// Target Soroban smart contract address (C... Strkey format) or a contract alias
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: String,

    /// Custom Soroban RPC endpoint URL (overrides default network endpoint)
    #[arg(long, value_name = "URL", env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,

    /// Additional Soroban RPC fallback endpoint (repeatable). When one or more
    /// fallback endpoints are provided, `FailoverLedgerReader` is used and the
    /// primary endpoint and all fallbacks are tried in priority order.
    #[arg(long = "fallback-rpc-url", value_name = "URL")]
    pub fallback_rpc_urls: Vec<String>,

    /// Target Stellar network: "testnet", "mainnet", "futurenet", or "local"
    #[arg(long, default_value = "testnet", value_name = "NETWORK")]
    pub network: String,

    /// Output format for scan results: text, json, ndjson, csv, parquet, sarif, markdown, pushgateway, or html (self-contained HTML5 report)
    /// Output format for scan results: "text" (colorized ASCII table), "json" (machine-readable), "ndjson" (line-delimited JSON per storage entry), "csv" (flat tabular export), "parquet" (binary columnar export, requires the `parquet` Cargo feature), "sarif" (GitHub Code Scanning), "markdown" (CI summary), or "html" (self-contained HTML5 report)
    /// Output format for scan results: text, json, csv, parquet, sarif, markdown, or pushgateway
    /// Output format for scan results: "text" (colorized ASCII table), "json" (machine-readable), "ndjson" (line-delimited JSON per storage entry), "csv" (flat tabular export), "parquet" (binary columnar export, requires the `parquet` Cargo feature), "sarif" (GitHub Code Scanning), or "markdown"
    #[arg(long, default_value = "text", value_name = "FORMAT")]
    pub format: String,

    /// Disable ANSI color codes in text output (also honored via the NO_COLOR environment variable)
    #[arg(long = "no-color")]
    pub no_color: bool,

    /// Write report output to a file instead of stdout (existing files are overwritten)
    #[arg(long, value_name = "PATH")]
    pub output: Option<String>,

    /// Persistent storage key symbol to inspect (can be specified multiple times)
    #[arg(long = "key", value_name = "SYMBOL")]
    pub key: Vec<String>,

    /// Persistent storage key encoded as raw base64 ScVal XDR (can be specified multiple times)
    #[arg(long = "key-xdr", value_name = "BASE64_XDR")]
    pub key_xdr: Vec<String>,

    /// Persistent storage key encoded as typed expression (can be specified multiple times, e.g. "sym:Balance", "vec[sym:Balance, addr:G...]")
    #[arg(long = "key-expr", value_name = "EXPR")]
    pub key_expr: Vec<String>,

    /// Warning threshold in ledgers below which entries trigger WARN status (defaults to 120,960 ledgers ≈ 7 days)
    #[arg(long, default_value_t = 120960, value_name = "LEDGERS")]
    pub threshold: u32,

    /// Critical threshold in ledgers below which entries trigger CRITICAL status (defaults to 34,560 ledgers ≈ 2 days, or threshold / 3 if threshold <= 34,560)
    #[arg(long, value_name = "LEDGERS")]
    pub critical_threshold: Option<u32>,

    /// Custom RPC request timeout in seconds (1–120, defaults to 10)
    #[arg(long = "rpc-timeout", value_name = "SECS")]
    pub rpc_timeout: Option<u64>,

    /// Maximum RPC retry attempts for transient errors (0–10, defaults to 3)
    #[arg(long = "rpc-max-retries", value_name = "N")]
    pub rpc_max_retries: Option<u32>,

    /// Override ledger close velocity in seconds per ledger (1.0–60.0)
    #[arg(long = "ledger-seconds", value_name = "SECS")]
    pub ledger_seconds: Option<f64>,

    /// Number of recent ledgers sampled to measure storage burn velocity (2–10000)
    #[arg(
        long = "sample-window",
        default_value_t = DEFAULT_SAMPLE_WINDOW_LEDGERS,
        value_name = "N_LEDGERS"
    )]
    pub sample_window: u32,

    /// Path to a previous JSON scan report baseline file for comparison
    #[arg(long = "baseline", value_name = "PATH")]
    pub baseline: Option<String>,

    /// Return exit code 2 if any entry regressed in risk status or was removed compared to baseline
    #[arg(long = "fail-on-regression")]
    pub fail_on_regression: bool,

    /// Launch the interactive TUI dashboard (requires the `tui` Cargo feature and a TTY)
    #[arg(long)]
    pub tui: bool,

    /// Webhook URL for WARN/CRITICAL alerts
    #[arg(
        long = "alert-webhook",
        env = "SENTINEL_ALERT_WEBHOOK",
        value_name = "URL"
    )]
    pub alert_webhook: Option<String>,
    /// Alert payload format
    #[arg(long = "alert-kind", default_value = "slack", value_parser = ["slack", "discord"])]
    pub alert_kind: String,
    /// Minimum risk level that triggers an alert
    #[arg(long = "alert-min-level", default_value = "warn", value_parser = ["warn", "critical"])]
    pub alert_min_level: String,

    /// HMAC-SHA256 signing secret for outgoing webhook requests
    ///
    /// When set, every alert request includes X-Sentinel-Timestamp and
    /// X-Sentinel-Signature headers.  Receiving endpoints can verify the
    /// signature independently with the same secret.
    #[arg(
        long = "webhook-secret",
        env = "SENTINEL_WEBHOOK_SECRET",
        value_name = "SECRET",
        hide_env_values = true
    )]
    pub webhook_secret: Option<String>,

    /// Bearer token for outgoing webhook requests
    ///
    /// When set, every alert request includes an Authorization: Bearer <token>
    /// header.
    #[arg(
        long = "webhook-bearer-token",
        env = "SENTINEL_WEBHOOK_BEARER_TOKEN",
        value_name = "TOKEN",
        hide_env_values = true
    )]
    pub webhook_bearer_token: Option<String>,

    /// Replay an offline .sentinel-snap ledger snapshot instead of querying RPC
    #[arg(long = "snapshot", value_name = "PATH")]
    pub snapshot: Option<String>,

    /// Render actionable TTL extension recommendations.
    #[arg(long)]
    pub recommend: bool,

    /// Target maintenance horizon in days used by recommendations.
    #[arg(long, default_value_t = 30, value_name = "DAYS")]
    pub target_days: u32,

    /// Number of consecutive RPC failures that trip the circuit breaker open.
    ///
    /// When omitted, circuit-breaker protection is disabled. When supplied,
    /// the CLI wraps the RPC client in a circuit breaker that blocks additional
    /// requests while the circuit is open and allows a probe after the cooldown.
    #[arg(long = "circuit-breaker-threshold", value_name = "N")]
    pub circuit_breaker_threshold: Option<u32>,

    /// Seconds the circuit breaker stays open before allowing a half-open probe.
    ///
    /// Only meaningful when --circuit-breaker-threshold is set.
    /// Defaults to 30 seconds.
    #[arg(
        long = "circuit-breaker-cooldown",
        value_name = "SECS",
        default_value_t = 30
    )]
    pub circuit_breaker_cooldown: u64,
}

/// Command-line arguments for `sentinel prune-plan`.
///
/// `--key` variants add active persistent keys used as reference sources, while
/// `--expire-key` variants mark entries as intentionally expiring. Temporary
/// entries are always explicit because Soroban RPC cannot enumerate them.
#[derive(Args, Debug, Clone)]
pub struct PrunePlanArgs {
    /// Contract address whose entries may be allowed to expire (C... Strkey format)
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: String,

    /// Active persistent key symbol to include as a reference source (repeatable)
    #[arg(long = "key", value_name = "SYMBOL")]
    pub key: Vec<String>,

    /// Active persistent key encoded as base64 ScVal XDR (repeatable)
    #[arg(long = "key-xdr", value_name = "BASE64_XDR")]
    pub key_xdr: Vec<String>,

    /// Active persistent key encoded as a typed expression (repeatable)
    #[arg(long = "key-expr", value_name = "EXPR")]
    pub key_expr: Vec<String>,

    /// Persistent key symbol marked for expiration (repeatable)
    #[arg(long = "expire-key", value_name = "SYMBOL")]
    pub expire_key: Vec<String>,

    /// Persistent key encoded as base64 ScVal XDR and marked for expiration (repeatable)
    #[arg(long = "expire-key-xdr", value_name = "BASE64_XDR")]
    pub expire_key_xdr: Vec<String>,

    /// Persistent key encoded as a typed expression and marked for expiration (repeatable)
    #[arg(long = "expire-key-expr", value_name = "EXPR")]
    pub expire_key_expr: Vec<String>,

    /// Temporary key symbol marked for expiration (repeatable)
    #[arg(long = "temp-key", value_name = "SYMBOL")]
    pub temp_key: Vec<String>,

    /// Temporary key encoded as a typed expression and marked for expiration (repeatable)
    #[arg(long = "temp-key-expr", value_name = "EXPR")]
    pub temp_key_expr: Vec<String>,

    /// Target Stellar network
    #[arg(long, default_value = "testnet", value_name = "NETWORK")]
    pub network: String,

    /// Custom Soroban RPC endpoint URL
    #[arg(long, value_name = "URL", env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,

    /// Output format: "text" (table) or "json"
    #[arg(long, default_value = "text", value_parser = ["text", "json"], value_name = "FORMAT")]
    pub format: String,

    /// Warning threshold in ledgers used to classify remaining TTL
    #[arg(long, default_value_t = 120960, value_name = "LEDGERS")]
    pub warning_threshold: u32,

    /// Critical threshold in ledgers used to classify remaining TTL
    #[arg(long, value_name = "LEDGERS")]
    pub critical_threshold: Option<u32>,
}

/// Command-line arguments for the cost-matrix command.
#[derive(Args, Debug)]
pub struct CostMatrixArgs {
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: String,

    /// TTL targets in days, separated by commas
    #[arg(long, value_delimiter = ',', default_value = "30,90,180,365", value_parser = clap::value_parser!(u32).range(1..))]
    pub tiers: Vec<u32>,

    #[arg(long, default_value = "testnet")]
    pub network: String,

    #[arg(long, env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,

    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,

    /// Persistent storage key symbol (repeatable)
    #[arg(long)]
    pub key: Vec<String>,

    /// Assumed effective rent fee per KiB in stroops
    #[arg(long, default_value_t = 1000)]
    pub rent_rate_per_kib: u64,

    /// Assumed persistent rent divisor
    #[arg(long, default_value_t = 1215, value_parser = clap::value_parser!(u32).range(1..))]
    pub persistent_rent_denominator: u32,

    /// Assumed non-rent fee per batched transaction in stroops
    #[arg(long, default_value_t = 100)]
    pub transaction_fee: u64,

    /// Assumed network base reserve in stroops
    #[arg(long, default_value_t = 5_000_000)]
    pub base_reserve: u64,
}

/// Command-line arguments for the `sentinel bundle` command.
#[derive(Args, Debug, Clone)]
pub struct BundleArgs {
    /// Contract addresses to include (can be specified multiple times)
    #[arg(long = "contract", value_name = "CONTRACT_ID")]
    pub contracts: Vec<String>,

    /// Persistent storage key symbol applied to each contract
    #[arg(long = "key", value_name = "SYMBOL")]
    pub keys: Vec<String>,

    /// Persistent storage key encoded as base64 ScVal XDR
    #[arg(long = "key-xdr", value_name = "BASE64_XDR")]
    pub key_xdr: Vec<String>,

    /// JSON bundle manifest path
    #[arg(long, value_name = "PATH")]
    pub manifest: Option<std::path::PathBuf>,

    /// Source Stellar account that will sign the transaction
    #[arg(long, value_name = "G...")]
    pub source_account: String,

    /// Ledger TTL extension length
    #[arg(long, value_name = "LEDGERS")]
    pub extend_by: u32,

    /// Base transaction fee in stroops
    #[arg(long, default_value_t = 100, value_name = "STROOPS")]
    pub base_fee: u32,

    /// Target Stellar network
    #[arg(long, default_value = "testnet", value_name = "NETWORK")]
    pub network: String,

    /// Custom Soroban RPC endpoint URL
    #[arg(long, value_name = "URL", env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,
}

/// Command-line arguments for the `sentinel restore` command.
#[derive(Args, Debug, Clone)]
pub struct RestoreArgs {
    /// Target Soroban smart contract address (C... Strkey format)
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: String,

    /// Persistent storage key symbol to restore (can be specified multiple times)
    #[arg(long = "key", value_name = "SYMBOL")]
    pub key: Vec<String>,

    /// Persistent storage key encoded as base64 ScVal XDR (can be specified multiple times)
    #[arg(long = "key-xdr", value_name = "BASE64_XDR")]
    pub key_xdr: Vec<String>,

    /// Persistent storage key encoded as typed expression (can be specified multiple times)
    #[arg(long = "key-expr", value_name = "EXPR")]
    pub key_expr: Vec<String>,

    /// Source Stellar account used for the simulated transaction (defaults to a placeholder)
    #[arg(short = 's', long, value_name = "G...")]
    pub source_account: Option<String>,

    /// Base transaction fee in stroops (resource fee is added after simulation)
    #[arg(long, default_value_t = 100, value_name = "STROOPS")]
    pub base_fee: u32,

    /// Target Stellar network
    #[arg(long, default_value = "testnet", value_name = "NETWORK")]
    pub network: String,

    /// Output format: "text" (human readable) or "json" (machine readable)
    #[arg(long, default_value = "text", value_parser = ["text", "json"], value_name = "FORMAT")]
    pub format: String,

    /// Custom Soroban RPC endpoint URL
    #[arg(long, value_name = "URL", env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,

    /// Maximum total fee in stroops; required when --submit is used.
    #[arg(long, value_name = "STROOPS")]
    pub max_fee: Option<u64>,

    /// Sign and submit the restoration transaction to the network.
    ///
    /// Requires the SENTINEL_SECRET_KEY environment variable and --max-fee.
    /// Before submitting, the multisig pre-flight guard verifies that the
    /// signing key carries sufficient weight to satisfy the account's medium
    /// threshold.
    #[arg(long)]
    pub submit: bool,

    /// Skip the multisig pre-flight safety check.
    ///
    /// By default, before submitting a transaction the CLI verifies that the
    /// signing key's weight meets the source account's medium threshold.
    /// Supply this flag to bypass that check and allow the existing signing
    /// and submission flow to proceed regardless.  Has no effect when
    /// --submit is omitted (warnings are still emitted in XDR/build mode).
    #[arg(long = "skip-multisig-check")]
    pub skip_multisig_check: bool,
}

/// Command-line arguments for a one-shot manifest check.
#[derive(Args, Debug)]
#[command(
    after_help = "Single-contract monitoring exits: 0 OK, 1 WARNING, 2 CRITICAL, 3 UNKNOWN. Fleet mode exits: 0 OK, 1 warning, 2 critical or archived, 10 invalid input, 11 RPC failure."
)]
pub struct CheckArgs {
    /// Single contract to check with Nagios exit codes and performance data
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: Option<String>,
    #[command(flatten)]
    pub scan: StorageScanOptions,
    /// Path to the fleet manifest
    #[arg(
        long,
        default_value = "sentinel.toml",
        value_name = "PATH",
        conflicts_with = "contract_id"
    )]
    pub config: std::path::PathBuf,

    /// Report format
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,

    /// Disable ANSI color codes in text output (also honored via the NO_COLOR environment variable)
    #[arg(long = "no-color")]
    pub no_color: bool,
}

/// Shared selection for read-only contract entry inspection.
#[derive(Args, Debug, Clone)]
pub struct StorageScanOptions {
    #[arg(long, env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,
    /// Additional Soroban RPC fallback endpoint (repeatable). When one or more
    /// fallback endpoints are provided, `FailoverLedgerReader` is used.
    #[arg(long = "fallback-rpc-url", value_name = "URL")]
    pub fallback_rpc_urls: Vec<String>,
    #[arg(long, default_value = "testnet")]
    pub network: String,
    #[arg(long = "key")]
    pub key: Vec<String>,
    #[arg(long = "key-xdr")]
    pub key_xdr: Vec<String>,
    #[arg(long = "key-expr")]
    pub key_expr: Vec<String>,
    #[arg(long, default_value_t = 120960)]
    pub warning_threshold: u32,
    #[arg(long)]
    pub critical_threshold: Option<u32>,

    /// Number of consecutive RPC failures that trip the circuit breaker open.
    ///
    /// When omitted, circuit-breaker protection is disabled.
    #[arg(long = "circuit-breaker-threshold", value_name = "N")]
    pub circuit_breaker_threshold: Option<u32>,

    /// Seconds the circuit breaker stays open before allowing a half-open probe.
    ///
    /// Only meaningful when --circuit-breaker-threshold is set.
    /// Defaults to 30 seconds.
    #[arg(
        long = "circuit-breaker-cooldown",
        value_name = "SECS",
        default_value_t = 30
    )]
    pub circuit_breaker_cooldown: u64,
}

#[derive(Args, Debug, Clone)]
pub struct TopConsumersArgs {
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: String,
    #[arg(long, default_value_t = 10)]
    pub limit: usize,
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,
    #[command(flatten)]
    pub scan: StorageScanOptions,
}

/// Command-line arguments for the `sentinel audit-keys` command.
#[derive(Args, Debug, Clone)]
pub struct AuditKeysArgs {
    /// Target Soroban smart contract address (C... Strkey format)
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: String,

    /// Custom Soroban RPC endpoint URL (overrides the network preset)
    #[arg(long, value_name = "URL", env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,

    /// Target Stellar network
    #[arg(long, default_value = "testnet", value_name = "NETWORK")]
    pub network: String,

    /// Output format: text or json
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,

    /// Persistent storage key symbols to inspect
    #[arg(long = "key", value_name = "SYMBOL")]
    pub key: Vec<String>,

    /// Persistent storage key encoded as base64 ScVal XDR
    #[arg(long = "key-xdr", value_name = "BASE64_XDR")]
    pub key_xdr: Vec<String>,

    /// Persistent storage key typed expression
    #[arg(long = "key-expr", value_name = "EXPR")]
    pub key_expr: Vec<String>,

    /// Temporary storage key symbols to inspect
    #[arg(long = "temp-key", value_name = "SYMBOL")]
    pub temp_key: Vec<String>,

    /// Temporary storage key typed expression
    #[arg(long = "temp-key-expr", value_name = "EXPR")]
    pub temp_key_expr: Vec<String>,

    /// Custom RPC request timeout in seconds
    #[arg(long = "rpc-timeout", value_name = "SECS")]
    pub rpc_timeout: Option<u64>,

    /// Maximum RPC retry attempts
    #[arg(long = "rpc-max-retries", value_name = "N")]
    pub rpc_max_retries: Option<u32>,
}

/// Command-line arguments for the `sentinel bump` command.
#[derive(Args, Debug, Clone)]
pub struct BumpArgs {
    /// Contract address whose selected entries will be extended.
    #[arg(value_name = "CONTRACT_ID")]
    pub contract_id: String,

    /// Persistent storage key symbol (repeatable).
    #[arg(long = "key", value_name = "SYMBOL")]
    pub key: Vec<String>,

    /// Base64 XDR storage key (repeatable).
    #[arg(long = "key-xdr", value_name = "BASE64_XDR")]
    pub key_xdr: Vec<String>,

    /// Ledger TTL extension target.
    #[arg(long, value_name = "LEDGERS")]
    pub extend_to: u32,

    #[arg(long, default_value = "testnet")]
    pub network: String,

    #[arg(long, value_name = "URL", env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,

    /// Source Stellar account G... address.
    #[arg(long, value_name = "G...")]
    pub source_account: String,

    /// Maximum total fee; required for submission.
    #[arg(long, value_name = "STROOPS")]
    pub max_fee: Option<u64>,

    /// Submit the signed transaction instead of dry-run only.
    #[arg(long)]
    pub submit: bool,

    /// Network passphrase required when a custom RPC URL is used.
    #[arg(long, value_name = "PASSPHRASE")]
    pub network_passphrase: Option<String>,

    /// Skip the multisig pre-flight safety check.
    ///
    /// By default, before submitting a transaction the CLI verifies that the
    /// signing key's weight meets the source account's medium threshold.
    /// Supply this flag to bypass that check and allow the existing signing
    /// and submission flow to proceed regardless.  Has no effect when
    /// --submit is omitted (warnings are still emitted in XDR/build mode).
    #[arg(long = "skip-multisig-check")]
    pub skip_multisig_check: bool,
}

/// Command-line arguments for `sentinel network`.
#[derive(Args, Debug, Clone)]
pub struct NetworkArgs {
    #[arg(long, default_value = "testnet", value_name = "NETWORK")]
    pub network: String,

    #[arg(long, value_name = "URL", env = "SOROBAN_RPC_URL")]
    pub rpc_url: Option<String>,

    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,
}

/// Command-line arguments for `sentinel install-service`.
#[derive(Args, Debug, Clone)]
pub struct InstallServiceArgs {
    /// Generate a systemd .service unit (mutually exclusive with --launchd)
    #[arg(long, conflicts_with = "launchd")]
    pub systemd: bool,

    /// Generate a macOS launchd .plist (mutually exclusive with --systemd)
    #[arg(long, conflicts_with = "systemd")]
    pub launchd: bool,

    /// Path to the TOML fleet manifest
    #[arg(long, value_name = "PATH")]
    pub manifest: std::path::PathBuf,

    /// User account used by the service
    #[arg(long, value_name = "USER")]
    pub user: Option<String>,

    /// Directory in which to write the generated service file
    #[arg(long, value_name = "DIR")]
    pub output_dir: Option<std::path::PathBuf>,
}

/// Command-line arguments for `sentinel trend`.
#[derive(Args, Debug, Clone)]
pub struct TrendArgs {
    /// Directory containing historical JSON scan reports
    #[arg(long = "input-dir", value_name = "DIR")]
    pub input_dir: std::path::PathBuf,

    /// Optional contract ID filter (required when input directory contains multiple contracts)
    #[arg(long, value_name = "ID")]
    pub contract: Option<String>,

    /// Warning threshold in ledgers for projecting threshold crossings
    #[arg(long, default_value_t = 120960, value_name = "LEDGERS")]
    pub warning_threshold: u32,

    /// Critical threshold in ledgers for projecting threshold crossings
    #[arg(long, value_name = "LEDGERS")]
    pub critical_threshold: Option<u32>,

    /// Output format: "text" (ASCII table) or "json"
    #[arg(long, default_value = "text", value_parser = ["text", "json"])]
    pub format: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_scan_defaults() {
        let args = Cli::parse_from([
            "sentinel",
            "scan",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
        ]);
        assert!(args.otlp_endpoint.is_none());
        match args.command {
            Commands::Scan(scan) => {
                assert_eq!(
                    scan.contract_id,
                    "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
                );
                assert_eq!(scan.network, "testnet");
                assert_eq!(scan.format, "text");
                assert!(!scan.no_color);
                assert!(scan.output.is_none());
                assert_eq!(scan.threshold, 120960);
                assert!(scan.rpc_url.is_none());
                assert!(scan.key.is_empty());
                assert!(scan.key_xdr.is_empty());
                assert!(scan.key_expr.is_empty());
                assert!(scan.rpc_timeout.is_none());
                assert!(scan.rpc_max_retries.is_none());
                assert!(scan.ledger_seconds.is_none());
                assert_eq!(scan.sample_window, DEFAULT_SAMPLE_WINDOW_LEDGERS);
                assert!(scan.baseline.is_none());
                assert!(!scan.fail_on_regression);
                assert!(!scan.tui);
                assert!(scan.snapshot.is_none());
            }
            _ => panic!("expected scan command"),
        }
    }

    #[test]
    fn test_parse_scan_custom_flags() {
        let args = Cli::parse_from([
            "sentinel",
            "scan",
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "--rpc-url",
            "https://soroban-testnet.stellar.org",
            "--network",
            "mainnet",
            "--format",
            "ndjson",
            "--no-color",
            "--output",
            "report.csv",
            "--threshold",
            "50000",
            "--key",
            "COUNTER",
            "--key",
            "ADMIN",
            "--key-xdr",
            "AAAAFA==",
            "--key-expr",
            "sym:Balance",
            "--key-expr",
            "vec[sym:Data, u32:1]",
            "--rpc-timeout",
            "30",
            "--rpc-max-retries",
            "5",
            "--ledger-seconds",
            "5.5",
            "--sample-window",
            "250",
            "--baseline",
            "baseline.json",
            "--fail-on-regression",
            "--tui",
            "--otlp-endpoint",
            "http://localhost:4317",
        ]);

        assert_eq!(args.otlp_endpoint.as_deref(), Some("http://localhost:4317"));
        match args.command {
            Commands::Scan(scan) => {
                assert_eq!(
                    scan.contract_id,
                    "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM"
                );
                assert_eq!(
                    scan.rpc_url.as_deref(),
                    Some("https://soroban-testnet.stellar.org")
                );
                assert_eq!(scan.network, "mainnet");
                assert_eq!(scan.format, "ndjson");
                assert!(scan.no_color);
                assert_eq!(scan.output.as_deref(), Some("report.csv"));
                assert_eq!(scan.threshold, 50000);
                assert_eq!(scan.key, vec!["COUNTER", "ADMIN"]);
                assert_eq!(scan.key_xdr, vec!["AAAAFA=="]);
                assert_eq!(scan.key_expr, vec!["sym:Balance", "vec[sym:Data, u32:1]"]);
                assert_eq!(scan.rpc_timeout, Some(30));
                assert_eq!(scan.rpc_max_retries, Some(5));
                assert_eq!(scan.ledger_seconds, Some(5.5));
                assert_eq!(scan.sample_window, 250);
                assert_eq!(scan.baseline.as_deref(), Some("baseline.json"));
                assert!(scan.fail_on_regression);
                assert!(scan.tui);
                assert!(scan.snapshot.is_none());
            }
            _ => panic!("expected scan command"),
        }
    }

    #[test]
    fn test_parse_restore_defaults_and_flags() {
        let contract = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let defaults = Cli::parse_from(["sentinel", "restore", contract]);
        match defaults.command {
            Commands::Restore(restore) => {
                assert_eq!(restore.contract_id, contract);
                assert!(restore.key.is_empty());
                assert!(restore.key_xdr.is_empty());
                assert!(restore.key_expr.is_empty());
                assert!(restore.source_account.is_none());
                assert_eq!(restore.base_fee, 100);
                assert_eq!(restore.network, "testnet");
                assert_eq!(restore.format, "text");
                assert!(restore.rpc_url.is_none());
                assert!(!restore.submit);
                assert!(restore.max_fee.is_none());
                assert!(!restore.skip_multisig_check);
            }
            _ => panic!("expected restore command"),
        }

        let custom = Cli::parse_from([
            "sentinel",
            "restore",
            contract,
            "--key",
            "ADMIN",
            "--key-xdr",
            "AAAAFA==",
            "--key-expr",
            "sym:Balance",
            "--source-account",
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "--base-fee",
            "200",
            "--network",
            "mainnet",
            "--format",
            "json",
            "--skip-multisig-check",
        ]);
        match custom.command {
            Commands::Restore(restore) => {
                assert_eq!(restore.key, vec!["ADMIN"]);
                assert_eq!(restore.key_xdr, vec!["AAAAFA=="]);
                assert_eq!(restore.key_expr, vec!["sym:Balance"]);
                assert_eq!(restore.base_fee, 200);
                assert_eq!(restore.network, "mainnet");
                assert_eq!(restore.format, "json");
                assert!(restore.skip_multisig_check);
            }
            _ => panic!("expected restore command"),
        }
    }

    #[test]
    fn test_parse_bump_skip_multisig_check() {
        let contract = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let source = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let defaults = Cli::parse_from([
            "sentinel",
            "bump",
            contract,
            "--extend-to",
            "100000",
            "--source-account",
            source,
        ]);
        match defaults.command {
            Commands::Bump(bump) => {
                assert!(!bump.skip_multisig_check);
                assert!(!bump.submit);
            }
            _ => panic!("expected bump command"),
        }

        let with_flag = Cli::parse_from([
            "sentinel",
            "bump",
            contract,
            "--extend-to",
            "100000",
            "--source-account",
            source,
            "--skip-multisig-check",
        ]);
        match with_flag.command {
            Commands::Bump(bump) => {
                assert!(bump.skip_multisig_check);
            }
            _ => panic!("expected bump command"),
        }
    }

    #[test]
    fn test_parse_restore_submit_and_max_fee() {
        let contract = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let source = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let args = Cli::parse_from([
            "sentinel",
            "restore",
            contract,
            "--source-account",
            source,
            "--submit",
            "--max-fee",
            "5000000",
        ]);
        match args.command {
            Commands::Restore(restore) => {
                assert!(restore.submit);
                assert_eq!(restore.max_fee, Some(5_000_000));
                assert!(!restore.skip_multisig_check);
            }
            _ => panic!("expected restore command"),
        }
    }

    #[test]
    fn test_parse_prune_plan_defaults_and_flags() {
        let contract = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let defaults = Cli::parse_from(["sentinel", "prune-plan", contract]);
        match defaults.command {
            Commands::PrunePlan(args) => {
                assert_eq!(args.contract_id, contract);
                assert!(args.expire_key.is_empty());
                assert!(args.temp_key.is_empty());
                assert_eq!(args.network, "testnet");
                assert_eq!(args.format, "text");
                assert_eq!(args.warning_threshold, 120960);
            }
            _ => panic!("expected prune-plan command"),
        }

        let custom = Cli::parse_from([
            "sentinel",
            "prune-plan",
            contract,
            "--expire-key",
            "OLD",
            "--expire-key-expr",
            "sym:Legacy",
            "--temp-key",
            "CACHE",
            "--key",
            "LIVE",
            "--format",
            "json",
        ]);
        match custom.command {
            Commands::PrunePlan(args) => {
                assert_eq!(args.expire_key, vec!["OLD"]);
                assert_eq!(args.expire_key_expr, vec!["sym:Legacy"]);
                assert_eq!(args.temp_key, vec!["CACHE"]);
                assert_eq!(args.key, vec!["LIVE"]);
                assert_eq!(args.format, "json");
            }
            _ => panic!("expected prune-plan command"),
        }
    }

    #[test]
    fn test_parse_trend_defaults_and_flags() {
        let defaults = Cli::parse_from(["sentinel", "trend", "--input-dir", "./scans"]);
        match defaults.command {
            Commands::Trend(trend) => {
                assert_eq!(trend.input_dir, std::path::PathBuf::from("./scans"));
                assert!(trend.contract.is_none());
                assert_eq!(trend.warning_threshold, 120960);
                assert!(trend.critical_threshold.is_none());
                assert_eq!(trend.format, "text");
            }
            _ => panic!("expected trend command"),
        }

        let contract = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let custom = Cli::parse_from([
            "sentinel",
            "trend",
            "--input-dir",
            "/tmp/history",
            "--contract",
            contract,
            "--warning-threshold",
            "100000",
            "--critical-threshold",
            "25000",
            "--format",
            "json",
        ]);
        match custom.command {
            Commands::Trend(trend) => {
                assert_eq!(trend.input_dir, std::path::PathBuf::from("/tmp/history"));
                assert_eq!(trend.contract.as_deref(), Some(contract));
                assert_eq!(trend.warning_threshold, 100000);
                assert_eq!(trend.critical_threshold, Some(25000));
                assert_eq!(trend.format, "json");
            }
            _ => panic!("expected trend command"),
        }
    }
}

#[derive(Args, Debug)]
pub struct ExportOpenapiArgs {
    #[arg(long, default_value = "json", value_parser = ["json", "yaml"])]
    pub format: String,
}

#[derive(Args, Debug)]
pub struct HealthMatrixArgs {
    #[arg(long, value_name = "PATH")]
    pub manifest: std::path::PathBuf,
    /// Show only contracts scoring below this minimum.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=100))]
    pub min_score: Option<u8>,
    /// Persistent-key count consuming all 20 count-headroom points.
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u32).range(1..))]
    pub entry_budget: u32,
    /// Largest-entry byte size consuming all 20 storage-headroom points.
    #[arg(long, default_value_t = 65536, value_parser = clap::value_parser!(u64).range(1..))]
    pub storage_budget_bytes: u64,
    /// Supply a planning rent rate together with its denominator.
    #[arg(long, requires = "rent_denominator")]
    pub rent_fee_per_kib: Option<u64>,
    #[arg(long, requires = "rent_fee_per_kib", value_parser = clap::value_parser!(u64).range(1..))]
    pub rent_denominator: Option<u64>,
}
