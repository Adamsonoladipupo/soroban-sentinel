//! Multisig threshold pre-flight safety guard for `sentinel bump` and
//! `sentinel restore`.
//!
//! Before a transaction is submitted the guard:
//! 1. Fetches the source account's signer configuration from the network.
//! 2. Checks the signing key's weight against the account's medium threshold
//!    (the threshold required for `ExtendFootprintTTLOp` and
//!    `RestoreFootprintOp`).
//! 3. Aborts with [`EXIT_INVALID_ARGS`] and a clear diagnostic when the weight
//!    is insufficient.
//!
//! In XDR/build mode (no `--submit`) the guard performs the same check but
//! only emits a non-fatal warning on stderr; XDR output continues normally.

use sentinel_core::adapters::fetch_account_signer_config;
use sentinel_core::domain::{verify_bumper_authority, MultisigError};
use sentinel_core::SorobanRpcClient;

use crate::commands::scan::EXIT_INVALID_ARGS;

/// Outcome of a completed pre-flight check.
pub enum PreflightOutcome {
    /// The signing key meets the required threshold.
    Sufficient,
    /// The signing key's weight is below the threshold.  The error contains
    /// details about the deficit and suggested co-signers.
    Insufficient(MultisigError),
    /// The account could not be fetched (e.g. not found, RPC error).  Callers
    /// decide whether to treat this as fatal.
    Unavailable(String),
}

/// Run the multisig medium-threshold pre-flight check.
///
/// Fetches the signer config for `source_account_strkey` from `rpc_url` and
/// evaluates `signing_key_strkey`'s weight against the medium threshold.
///
/// Returns [`PreflightOutcome`] so the caller can decide how to react in
/// submit vs build mode.
pub async fn run_preflight(
    rpc_url: &str,
    source_account_strkey: &str,
    signing_key_strkey: &str,
) -> PreflightOutcome {
    let client = SorobanRpcClient::new(rpc_url);
    let config = match fetch_account_signer_config(&client, source_account_strkey).await {
        Ok(cfg) => cfg,
        Err(err) => {
            return PreflightOutcome::Unavailable(err.to_string());
        }
    };

    match verify_bumper_authority(&config, signing_key_strkey) {
        Ok(_) => PreflightOutcome::Sufficient,
        Err(err) => PreflightOutcome::Insufficient(err),
    }
}

/// Apply the pre-flight guard in **submit mode**.
///
/// Returns `Some(EXIT_INVALID_ARGS)` when the guard blocks submission, or
/// `None` when the submission should proceed.
///
/// The guard is skipped when `skip_check` is `true`.
pub async fn guard_submit(
    rpc_url: &str,
    source_account_strkey: &str,
    signing_key_strkey: &str,
    skip_check: bool,
) -> Option<i32> {
    if skip_check {
        return None;
    }

    match run_preflight(rpc_url, source_account_strkey, signing_key_strkey).await {
        PreflightOutcome::Sufficient => None,
        PreflightOutcome::Insufficient(err) => {
            eprintln!("Error: multisig pre-flight check failed: {err}");
            if let MultisigError::InsufficientWeight {
                bumper_weight,
                medium_threshold,
                additional_signers,
                ..
            } = &err
            {
                eprintln!("  Required threshold (medium): {medium_threshold}");
                eprintln!("  Available signing weight:    {bumper_weight}");
                eprintln!("  Additional cosigners needed to close the gap:");
                for key in additional_signers {
                    eprintln!("    - {key}");
                }
                eprintln!("  Use --skip-multisig-check to bypass this guard.");
            }
            Some(EXIT_INVALID_ARGS)
        }
        PreflightOutcome::Unavailable(reason) => {
            // Cannot fetch account: abort to prevent submitting a transaction
            // that will likely fail on the network.
            eprintln!("Error: multisig pre-flight check could not fetch source account: {reason}");
            eprintln!("  Use --skip-multisig-check to bypass this guard.");
            Some(EXIT_INVALID_ARGS)
        }
    }
}

/// Apply the pre-flight guard in **XDR/build mode** (no `--submit`).
///
/// Emits a non-fatal warning on stderr when the account requires additional
/// cosigners.  Never aborts.  When `skip_check` is `true` the guard is
/// silenced.
pub async fn warn_build_mode(
    rpc_url: &str,
    source_account_strkey: &str,
    signing_key_strkey: &str,
    skip_check: bool,
) {
    if skip_check {
        return;
    }

    match run_preflight(rpc_url, source_account_strkey, signing_key_strkey).await {
        PreflightOutcome::Sufficient => {}
        PreflightOutcome::Insufficient(err) => {
            eprintln!("Warning: multisig pre-flight check: {err}");
            if let MultisigError::InsufficientWeight {
                bumper_weight,
                medium_threshold,
                additional_signers,
                ..
            } = &err
            {
                eprintln!("  Required threshold (medium): {medium_threshold}");
                eprintln!("  Available signing weight:    {bumper_weight}");
                eprintln!("  Additional cosigners needed to close the gap:");
                for key in additional_signers {
                    eprintln!("    - {key}");
                }
                eprintln!(
                    "  The XDR envelope above is unsigned; collect the remaining signatures \
                     before submitting."
                );
            }
        }
        PreflightOutcome::Unavailable(reason) => {
            eprintln!("Warning: multisig pre-flight check skipped (could not fetch source account: {reason})");
        }
    }
}
