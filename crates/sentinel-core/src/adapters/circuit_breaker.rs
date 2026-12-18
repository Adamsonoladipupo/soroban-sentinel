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
//! Exactly one concurrent request is allowed to perform the recovery probe
//! while the circuit is in `HalfOpen` state.  All other concurrent callers
//! are rejected until that probe completes.  If the probe future is dropped
//! before it resolves, the flag is cleared by the guard returned from
//! [`Inner::try_acquire_probe`], so the circuit never becomes permanently stuck.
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
    /// True while a half-open probe request is in flight.
    ///
    /// Set to `true` when a probe is dispatched; cleared to `false` on both
    /// success and failure so the circuit never sticks in `HalfOpen`.
    probe_in_flight: bool,
}

impl Inner {
    fn new() -> Self {
        Self {
            state: State::Closed,
            consecutive_failures: 0,
            opened_at: None,
            probe_in_flight: false,
        }
    }

    /// Decide whether the caller may proceed and, if so, what kind of call it is.
    ///
    /// Returns `Ok(true)` when the caller is the designated half-open probe.
    /// Returns `Ok(false)` when the circuit is closed (normal path).
    /// Returns `Err(CircuitBreakerOpen)` when the request must be rejected.
    fn try_acquire(&mut self, cooldown: Duration, cooldown_secs: u64) -> SentinelResult<bool> {
        match self.state {
            State::Closed => Ok(false),

            State::Open => {
                if let Some(opened_at) = self.opened_at {
                    if opened_at.elapsed() >= cooldown {
                        // Cooldown elapsed — promote to HalfOpen and let this
                        // caller be the probe.
                        self.state = State::HalfOpen;
                        self.probe_in_flight = true;
                        Ok(true)
                    } else {
                        Err(SentinelError::CircuitBreakerOpen { cooldown_secs })
                    }
                } else {
                    Err(SentinelError::CircuitBreakerOpen { cooldown_secs })
                }
            }

            State::HalfOpen => {
                if self.probe_in_flight {
                    // Another probe is already running; reject this caller.
                    Err(SentinelError::CircuitBreakerOpen { cooldown_secs })
                } else {
                    // No probe in flight (e.g. previous probe future was
                    // dropped); allow this caller to retry.
                    self.probe_in_flight = true;
                    Ok(true)
                }
            }
        }
    }

    fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.state = State::Closed;
        self.opened_at = None;
        self.probe_in_flight = false;
    }

    fn record_failure(&mut self, threshold: u32) {
        self.probe_in_flight = false;
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        if self.state == State::HalfOpen || self.consecutive_failures >= threshold {
            self.state = State::Open;
            self.opened_at = Some(Instant::now());
        }
    }

    /// Release the probe reservation without counting as a success or failure.
    ///
    /// Called when the caller holding the probe was cancelled (future dropped).
    fn release_probe(&mut self) {
        if self.state == State::HalfOpen && self.probe_in_flight {
            self.probe_in_flight = false;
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

    /// Acquire permission to make a request.
    ///
    /// Returns `Ok(true)` when the caller is the half-open probe.
    /// Returns `Ok(false)` when the circuit is closed.
    /// Returns `Err` when rejected.
    ///
    /// The `Mutex` guard is **dropped before any await point** — only the
    /// returned `bool` crosses the await.
    fn acquire(&self) -> SentinelResult<bool> {
        self.state
            .lock()
            .unwrap()
            .try_acquire(self.config.cooldown, self.cooldown_secs())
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

    fn on_cancel_probe(&self) {
        self.state.lock().unwrap().release_probe();
    }
}

/// RAII guard that releases the half-open probe reservation on drop.
///
/// Created when `is_probe` is `true`.  When the future holding this guard
/// is cancelled before `.resolve()` is called, `Drop` clears `probe_in_flight`
/// so the circuit does not remain permanently stuck.
struct ProbeGuard<'a, R: LedgerReader> {
    cb: &'a CircuitBreakerReader<R>,
    resolved: bool,
}

impl<'a, R: LedgerReader> ProbeGuard<'a, R> {
    fn new(cb: &'a CircuitBreakerReader<R>) -> Self {
        Self {
            cb,
            resolved: false,
        }
    }

    /// Mark the guard as resolved so `Drop` does not release the probe.
    fn resolve(&mut self) {
        self.resolved = true;
    }
}

impl<R: LedgerReader> Drop for ProbeGuard<'_, R> {
    fn drop(&mut self) {
        if !self.resolved {
            self.cb.on_cancel_probe();
        }
    }
}

/// Execute a request through the circuit breaker.
///
/// This macro avoids repeating the acquire → optional guard → await → record
/// pattern for each of the four `LedgerReader` methods.
macro_rules! cb_call {
    ($self:expr, $fut:expr) => {{
        let is_probe = $self.acquire()?;
        // The guard is only constructed (and thus only dropped) for probe calls.
        // For normal closed-circuit calls the Option is None, so cancellation of
        // normal calls has no special handling needed.
        let mut guard = if is_probe {
            Some(ProbeGuard::new($self))
        } else {
            None
        };
        match $fut.await {
            Ok(result) => {
                if let Some(ref mut g) = guard {
                    g.resolve();
                }
                $self.on_success();
                Ok(result)
            }
            Err(err) => {
                if let Some(ref mut g) = guard {
                    g.resolve();
                }
                $self.on_failure();
                Err(err)
            }
        }
    }};
}

#[async_trait]
impl<R: LedgerReader> LedgerReader for CircuitBreakerReader<R> {
    async fn get_latest_ledger(&self) -> SentinelResult<LatestLedgerInfo> {
        cb_call!(self, self.inner.get_latest_ledger())
    }

    async fn get_ledger_entries(
        &self,
        keys_xdr_base64: &[String],
    ) -> SentinelResult<Vec<RawLedgerEntry>> {
        cb_call!(self, self.inner.get_ledger_entries(keys_xdr_base64))
    }

    async fn get_ledger_close_velocity(&self, latest_ledger: u32) -> SentinelResult<Option<f64>> {
        cb_call!(self, self.inner.get_ledger_close_velocity(latest_ledger))
    }

    async fn get_ledger_close_samples(
        &self,
        latest_ledger: u32,
        sample_window: u32,
    ) -> SentinelResult<Option<Vec<LedgerCloseSample>>> {
        cb_call!(
            self,
            self.inner
                .get_ledger_close_samples(latest_ledger, sample_window)
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::ports::reader::LatestLedgerInfo;

    // ── helpers ──────────────────────────────────────────────────────────────

    /// Configurable mock that records every call that reaches it.
    struct ControlledMock {
        call_count: Arc<Mutex<u32>>,
        /// Calls to `get_latest_ledger` block until this latch is signalled
        /// (used to hold a half-open probe in flight).
        latch: Arc<tokio::sync::Barrier>,
        fail: bool,
    }

    impl ControlledMock {
        /// Create a mock that never blocks (barrier with capacity 1 releases
        /// the single waiter immediately).
        fn new(fail: bool) -> (Self, Arc<Mutex<u32>>) {
            let count = Arc::new(Mutex::new(0u32));
            (
                Self {
                    call_count: count.clone(),
                    latch: Arc::new(tokio::sync::Barrier::new(1)),
                    fail,
                },
                count,
            )
        }

        /// Create a mock whose calls block until a second party also calls
        /// `barrier.wait()`, making it easy to hold a probe in flight.
        fn with_latch(fail: bool) -> (Self, Arc<Mutex<u32>>, Arc<tokio::sync::Barrier>) {
            let count = Arc::new(Mutex::new(0u32));
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            (
                Self {
                    call_count: count.clone(),
                    latch: barrier.clone(),
                    fail,
                },
                count,
                barrier,
            )
        }
    }

    #[async_trait]
    impl LedgerReader for ControlledMock {
        async fn get_latest_ledger(&self) -> SentinelResult<LatestLedgerInfo> {
            *self.call_count.lock().unwrap() += 1;
            self.latch.wait().await;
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
            self.latch.wait().await;
            if self.fail {
                Err(SentinelError::RpcConnectionTimeout("mock".into()))
            } else {
                Ok(vec![])
            }
        }
    }

    /// Drive `inner` to `Open` state by exhausting `threshold` failures.
    async fn trip_open(cb: &CircuitBreakerReader<ControlledMock>, threshold: u32) {
        for _ in 0..threshold {
            let _ = cb.get_latest_ledger().await;
        }
        assert_eq!(cb.state.lock().unwrap().state, State::Open);
    }

    // ── tests ─────────────────────────────────────────────────────────────────

    /// Closed circuit: requests pass through and succeed.
    #[tokio::test]
    async fn closed_circuit_passes_through() {
        let (mock, _count) = ControlledMock::new(false);
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(3, Duration::from_secs(30)),
        );
        assert!(cb.get_latest_ledger().await.is_ok());
    }

    /// Circuit opens after `threshold` consecutive failures.
    #[tokio::test]
    async fn circuit_opens_after_threshold_failures() {
        let (mock, count) = ControlledMock::new(true);
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(3, Duration::from_secs(30)),
        );
        trip_open(&cb, 3).await;
        // 4th call must be blocked.
        let result = cb.get_latest_ledger().await;
        assert!(matches!(
            result,
            Err(SentinelError::CircuitBreakerOpen { .. })
        ));
        // Exactly 3 calls reached the mock, not 4.
        assert_eq!(*count.lock().unwrap(), 3);
    }

    /// Open circuit rejects requests before cooldown expires.
    #[tokio::test]
    async fn open_circuit_rejects_before_cooldown() {
        let (mock, _) = ControlledMock::new(true);
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(1, Duration::from_secs(60)),
        );
        let _ = cb.get_latest_ledger().await; // trip open
        let result = cb.get_latest_ledger().await;
        assert!(matches!(
            result,
            Err(SentinelError::CircuitBreakerOpen { .. })
        ));
    }

    /// After cooldown, exactly one probe is allowed through.
    #[tokio::test]
    async fn exactly_one_probe_after_cooldown() {
        // Barrier-2: probe blocks until we signal it; lets us verify the
        // second concurrent call is rejected before the probe completes.
        let (mock, count, barrier) = ControlledMock::with_latch(false);
        let cb = Arc::new(CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(1, Duration::from_millis(1)),
        ));

        // Trip to Open.
        {
            // We need a non-blocking mock for the initial failure.
            // Use direct state manipulation instead.
            let mut s = cb.state.lock().unwrap();
            s.state = State::Open;
            s.consecutive_failures = 1;
            s.opened_at = Some(Instant::now() - Duration::from_secs(3600));
        }

        // Spawn the probe — it will call get_latest_ledger and block at the barrier.
        let cb_probe = cb.clone();
        let probe_handle = tokio::spawn(async move { cb_probe.get_latest_ledger().await });

        // Give the probe task a moment to acquire the state and reach the barrier.
        tokio::task::yield_now().await;

        // A second concurrent call must be rejected while probe is in flight.
        let rejected = cb.get_latest_ledger().await;
        assert!(
            matches!(rejected, Err(SentinelError::CircuitBreakerOpen { .. })),
            "expected rejection while probe in flight, got: {:?}",
            rejected
        );

        // Release the probe.
        barrier.wait().await;
        let probe_result = probe_handle.await.unwrap();
        assert!(probe_result.is_ok(), "probe should succeed");

        // State must be closed after a successful probe.
        assert_eq!(cb.state.lock().unwrap().state, State::Closed);
        // Exactly 1 call reached the inner mock.
        assert_eq!(*count.lock().unwrap(), 1);
    }

    /// A failing probe re-opens the circuit and restarts the cooldown.
    #[tokio::test]
    async fn failed_probe_reopens_circuit() {
        let (mock, _) = ControlledMock::new(true);
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(1, Duration::from_secs(60)),
        );

        // Set state to HalfOpen with no probe in flight.
        {
            let mut s = cb.state.lock().unwrap();
            s.state = State::HalfOpen;
            s.probe_in_flight = false;
            s.consecutive_failures = 1;
            s.opened_at = Some(Instant::now() - Duration::from_secs(3600));
        }

        let result = cb.get_latest_ledger().await;
        assert!(result.is_err());
        // State must be Open again.
        assert_eq!(cb.state.lock().unwrap().state, State::Open);
        // A fresh opened_at was recorded.
        assert!(cb.state.lock().unwrap().opened_at.is_some());
    }

    /// Open circuit does not invoke the inner reader.
    #[tokio::test]
    async fn open_circuit_does_not_call_inner() {
        let (mock, count) = ControlledMock::new(true);
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(2, Duration::from_secs(60)),
        );
        // Trip the circuit.
        for _ in 0..2 {
            let _ = cb.get_latest_ledger().await;
        }
        let before = *count.lock().unwrap();
        // Three more calls while open — none must reach the inner mock.
        for _ in 0..3 {
            let _ = cb.get_latest_ledger().await;
        }
        assert_eq!(*count.lock().unwrap(), before);
    }

    /// Successful probe closes the circuit and resets the failure counter.
    #[tokio::test]
    async fn successful_probe_closes_circuit() {
        let (mock, _) = ControlledMock::new(false);
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(1, Duration::from_millis(1)),
        );
        // Set to Open with elapsed cooldown.
        {
            let mut s = cb.state.lock().unwrap();
            s.state = State::Open;
            s.consecutive_failures = 1;
            s.opened_at = Some(Instant::now() - Duration::from_secs(3600));
        }

        let result = cb.get_latest_ledger().await;
        assert!(result.is_ok());
        let s = cb.state.lock().unwrap();
        assert_eq!(s.state, State::Closed);
        assert_eq!(s.consecutive_failures, 0);
        assert!(!s.probe_in_flight);
    }

    /// Cancellation recovery: dropping the probe future clears `probe_in_flight`.
    #[tokio::test]
    async fn cancelled_probe_clears_in_flight_flag() {
        let (mock, _, barrier) = ControlledMock::with_latch(false);
        let cb = Arc::new(CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(1, Duration::from_millis(1)),
        ));

        // Set to Open with elapsed cooldown.
        {
            let mut s = cb.state.lock().unwrap();
            s.state = State::Open;
            s.consecutive_failures = 1;
            s.opened_at = Some(Instant::now() - Duration::from_secs(3600));
        }

        let cb_probe = cb.clone();
        let probe_handle = tokio::spawn(async move { cb_probe.get_latest_ledger().await });

        // Let the probe enter the mock and set probe_in_flight.
        tokio::task::yield_now().await;

        // Cancel the probe.
        probe_handle.abort();
        let _ = probe_handle.await;

        // Release the barrier so the mock doesn't hang (barrier capacity is 2,
        // but probe was aborted before reaching wait — just let the barrier go).
        // The barrier is owned here; dropping it is fine.
        drop(barrier);

        // After cancellation, probe_in_flight must be false.
        // The ProbeGuard Drop impl clears it.
        // Give the runtime a moment to run the destructor.
        tokio::task::yield_now().await;

        let s = cb.state.lock().unwrap();
        assert!(
            !s.probe_in_flight,
            "probe_in_flight should be cleared after cancellation"
        );
    }

    /// Circuit recovers after cooldown: state transitions Closed → Open → HalfOpen → Closed.
    #[tokio::test]
    async fn circuit_recovers_after_cooldown() {
        let (mock, count) = ControlledMock::new(false);
        let cb = CircuitBreakerReader::with_config(
            mock,
            CircuitBreakerConfig::new(1, Duration::from_millis(1)),
        );
        {
            let mut s = cb.state.lock().unwrap();
            s.state = State::Open;
            s.opened_at = Some(Instant::now() - Duration::from_millis(100));
        }
        // After cooldown, a probe should be allowed.
        let result = cb.get_latest_ledger().await;
        assert!(result.is_ok());
        assert_eq!(*count.lock().unwrap(), 1);
        assert_eq!(cb.state.lock().unwrap().state, State::Closed);
    }
}
