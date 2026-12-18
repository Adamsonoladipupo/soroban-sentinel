//! Circuit-breaker wrapper for any [`LedgerReader`].
//!
//! Wraps a delegate [`LedgerReader`] and opens the circuit after
//! `threshold` consecutive failures, blocking further requests for
//! `cooldown` seconds before allowing a single half-open probe.
//!
//! # State machine
//!
//! ```text
//!   Closed ──(N consecutive errors)──► Open
//!     ▲                                  │
//!     │      (probe succeeds)            │  (cooldown elapsed)
//!     └──────────────────────────────────► Half-open
//!                                        │
//!                              (probe fails)
//!                                        │
//!                                       Open
//! ```
//!
//! All methods share the same state so a failure on
//! `get_latest_ledger` counts toward the threshold alongside failures
//! on `get_ledger_entries`.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use async_trait::async_trait;

use crate::domain::burn_rate::LedgerCloseSample;
use crate::error::{SentinelError, SentinelResult};
use crate::ports::reader::{LatestLedgerInfo, LedgerReader, RawLedgerEntry};

/// Configuration for [`CircuitBreakerReader`].
#[derive(Debug, Clone)]
pub struct CircuitBreakerConfig {
    /// Number of consecutive RPC failures that trip the circuit open.
    pub threshold: u32,
    /// Duration to keep the circuit open before allowing a half-open probe.
    pub cooldown: Duration,
}

impl CircuitBreakerConfig {
    /// Create a new configuration.
    pub fn new(threshold: u32, cooldown: Duration) -> Self {
        Self {
            threshold,
            cooldown,
        }
    }
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            threshold: 5,
            cooldown: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Closed,
    Open,
    HalfOpen,
}

struct Inner {
    state: State,
    consecutive_failures: u32,
    opened_at: Option<Instant>,
}

impl Inner {
    fn new() -> Self {
        Self {
            state: State::Closed,
            consecutive_failures: 0,
            opened_at: None,
        }
    }

    /// Check whether the circuit allows a request right now.
    ///
    /// Returns `Ok(())` when closed or when the cooldown has elapsed and a
    /// probe is permitted (the state transitions to `HalfOpen`).
    /// Returns `Err(CircuitBreakerOpen)` when in Open state within cooldown.
    fn check_and_maybe_probe(
        &mut self,
        cooldown: Duration,
        cooldown_secs: u64,
    ) -> SentinelResult<()> {
        match self.state {
            State::Closed | State::HalfOpen => Ok(()),
            State::Open => {
                if let Some(opened_at) = self.opened_at {
                    if opened_at.elapsed() >= cooldown {
                        // Cooldown elapsed — allow one probe.
                        self.state = State::HalfOpen;
                        Ok(())
                    } else {
                        Err(SentinelError::CircuitBreakerOpen { cooldown_secs })
                    }
                } else {
                    Err(SentinelError::CircuitBreakerOpen { cooldown_secs })
                }
            }
        }
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = State::Closed;
        self.opened_at = None;
    }

    fn record_failure(&mut self, threshold: u32) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.consecutive_failures >= threshold && self.state != State::Open {
            self.state = State::Open;
            self.opened_at = Some(Instant::now());
        }
    }
}

/// A [`LedgerReader`] decorator that opens the circuit after repeated failures.
///
/// Construct with [`CircuitBreakerReader::with_config`].
pub struct CircuitBreakerReader<R> {
    inner: R,
    config: CircuitBreakerConfig,
    state: Mutex<Inner>,
}

impl<R: LedgerReader> CircuitBreakerReader<R> {
    /// Create a `CircuitBreakerReader` with an explicit configuration.
    pub fn with_config(inner: R, config: CircuitBreakerConfig) -> Self {
        Self {
            inner,
            config,
            state: Mutex::new(Inner::new()),
        }
    }

    fn cooldown_secs(&self) -> u64 {
        self.config.cooldown.as_secs()
    }

    fn check(&self) -> SentinelResult<()> {
        self.state
            .lock()
            .unwrap()
            .check_and_maybe_probe(self.config.cooldown, self.cooldown_secs())
    }

    fn on_success(&self) {
        self.state.lock().unwrap().record_success();
    }

    fn on_failure(&self) {
        self.state
            .lock()
            .unwrap()
            .record_failure(self.config.threshold);
    }
}

#[async_trait]
impl<R: LedgerReader> LedgerReader for CircuitBreakerReader<R> {
    async fn get_latest_ledger(&self) -> SentinelResult<LatestLedgerInfo> {
        self.check()?;
        match self.inner.get_latest_ledger().await {
            Ok(result) => {
                self.on_success();
                Ok(result)
            }
            Err(err) => {
                self.on_failure();
                Err(err)
            }
        }
    }

    async fn get_ledger_entries(
        &self,
        keys_xdr_base64: &[String],
    ) -> SentinelResult<Vec<RawLedgerEntry>> {
        self.check()?;
        match self.inner.get_ledger_entries(keys_xdr_base64).await {
            Ok(result) => {
                self.on_success();
                Ok(result)
            }
            Err(err) => {
                self.on_failure();
                Err(err)
            }
        }
    }

    async fn get_ledger_close_velocity(&self, latest_ledger: u32) -> SentinelResult<Option<f64>> {
        self.check()?;
        match self.inner.get_ledger_close_velocity(latest_ledger).await {
            Ok(result) => {
                self.on_success();
                Ok(result)
            }
            Err(err) => {
                self.on_failure();
                Err(err)
            }
        }
    }

    async fn get_ledger_close_samples(
        &self,
        latest_ledger: u32,
        sample_window: u32,
    ) -> SentinelResult<Option<Vec<LedgerCloseSample>>> {
        self.check()?;
        match self
            .inner
            .get_ledger_close_samples(latest_ledger, sample_window)
            .await
        {
            Ok(result) => {
                self.on_success();
                Ok(result)
            }
            Err(err) => {
                self.on_failure();
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::ports::reader::LatestLedgerInfo;

    /// A minimal in-process mock that counts calls and can be configured to fail.
    struct CountingMock {
        call_count: Arc<Mutex<u32>>,
        fail: bool,
    }

    impl CountingMock {
        fn new(fail: bool) -> (Self, Arc<Mutex<u32>>) {
            let count = Arc::new(Mutex::new(0u32));
            (
                Self {
                    call_count: count.clone(),
                    fail,
                },
                count,
            )
        }
    }

    #[async_trait]
    impl LedgerReader for CountingMock {
        async fn get_latest_ledger(&self) -> SentinelResult<LatestLedgerInfo> {
            *self.call_count.lock().unwrap() += 1;
            if self.fail {
                Err(SentinelError::RpcConnectionTimeout("mock".into()))
            } else {
                Ok(LatestLedgerInfo::new(1_000, 22))
            }
        }

        async fn get_ledger_entries(
            &self,
            _keys: &[String],
        ) -> SentinelResult<Vec<RawLedgerEntry>> {
            *self.call_count.lock().unwrap() += 1;
            if self.fail {
                Err(SentinelError::RpcConnectionTimeout("mock".into()))
            } else {
                Ok(vec![])
            }
        }
    }

    #[tokio::test]
    async fn closed_circuit_passes_through() {
        let (mock, _count) = CountingMock::new(false);
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(3, Duration::from_secs(30)),
        );
        let result = cb.get_latest_ledger().await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn circuit_opens_after_threshold_failures() {
        let (mock, count) = CountingMock::new(true);
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(3, Duration::from_secs(30)),
        );
        // Three consecutive failures should trip the circuit.
        for _ in 0..3 {
            let _ = cb.get_latest_ledger().await;
        }
        // The 4th call must be blocked by the open circuit.
        let result = cb.get_latest_ledger().await;
        assert!(matches!(
            result,
            Err(SentinelError::CircuitBreakerOpen { .. })
        ));
        // Exactly 3 calls reached the mock, not 4.
        assert_eq!(*count.lock().unwrap(), 3);
    }

    #[tokio::test]
    async fn circuit_recovers_after_cooldown() {
        let (mock, count) = CountingMock::new(false);
        // Pre-warm the internal state to Open by directly manipulating it.
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(1, Duration::from_millis(1)),
        );
        // Trigger open (1 failure via a fresh failing mock is not possible here
        // because mock is non-failing; use internal state directly).
        {
            let mut s = cb.state.lock().unwrap();
            s.state = State::Open;
            // Set opened_at far in the past so cooldown has elapsed.
            s.opened_at = Some(Instant::now() - Duration::from_millis(100));
        }
        // After cooldown, a probe should be allowed.
        let result = cb.get_latest_ledger().await;
        assert!(result.is_ok());
        assert_eq!(*count.lock().unwrap(), 1);
        // State must be closed after success.
        assert_eq!(cb.state.lock().unwrap().state, State::Closed);
    }

    #[tokio::test]
    async fn open_circuit_does_not_call_inner() {
        let (mock, count) = CountingMock::new(true);
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(2, Duration::from_secs(60)),
        );
        // Trip the circuit.
        let _ = cb.get_latest_ledger().await;
        let _ = cb.get_latest_ledger().await;
        let before = *count.lock().unwrap();
        // Three more calls while open — none should reach the inner mock.
        for _ in 0..3 {
            let _ = cb.get_latest_ledger().await;
        }
        assert_eq!(*count.lock().unwrap(), before);
    }
}
