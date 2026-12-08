use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::RwLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open,
    HalfOpen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitPermission {
    Allow,
    Probe,
    Denied,
}

#[derive(Debug, Clone)]
pub struct CircuitBreakerConfig {
    pub consecutive_failure_threshold: u32,
    pub cooloff_duration: Duration,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            consecutive_failure_threshold: 5,
            cooloff_duration: Duration::from_secs(15),
        }
    }
}

pub struct WasmCircuitBreaker {
    config: CircuitBreakerConfig,
    failures: AtomicU32,
    state: RwLock<CircuitState>,
    last_tripped_at: RwLock<Option<Instant>>,
    probing: AtomicBool,
}

impl WasmCircuitBreaker {
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            failures: AtomicU32::new(0),
            state: RwLock::new(CircuitState::Closed),
            last_tripped_at: RwLock::new(None),
            probing: AtomicBool::new(false),
        }
    }

    pub fn can_execute(&self) -> CircuitPermission {
        let current_state = *self.state.read().unwrap_or_else(|e| e.into_inner());
        match current_state {
            CircuitState::Closed => CircuitPermission::Allow,
            CircuitState::Open => {
                let tripped_at = *self.last_tripped_at.read().unwrap_or_else(|e| e.into_inner());
                if let Some(t) = tripped_at {
                    if t.elapsed() >= self.config.cooloff_duration {
                        let mut state_lock = self.state.write().unwrap_or_else(|e| e.into_inner());
                        if *state_lock == CircuitState::Open {
                            *state_lock = CircuitState::HalfOpen;
                            self.probing.store(true, Ordering::SeqCst);
                            return CircuitPermission::Probe;
                        }
                    }
                }
                CircuitPermission::Denied
            }
            CircuitState::HalfOpen => {
                if self
                    .probing
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    CircuitPermission::Probe
                } else {
                    CircuitPermission::Denied
                }
            }
        }
    }

    pub fn record_success(&self) {
        self.failures.store(0, Ordering::Relaxed);
        self.probing.store(false, Ordering::SeqCst);
        let mut state_lock = self.state.write().unwrap_or_else(|e| e.into_inner());
        *state_lock = CircuitState::Closed;
    }

    pub fn record_failure(&self) {
        self.probing.store(false, Ordering::SeqCst);
        let prev = self.failures.fetch_add(1, Ordering::Relaxed);
        let failures = prev + 1;
        let mut state_lock = self.state.write().unwrap_or_else(|e| e.into_inner());
        if *state_lock == CircuitState::HalfOpen
            || failures >= self.config.consecutive_failure_threshold
        {
            *state_lock = CircuitState::Open;
            let mut tripped_lock = self.last_tripped_at.write().unwrap_or_else(|e| e.into_inner());
            *tripped_lock = Some(Instant::now());
        }
    }

    pub fn is_open(&self) -> bool {
        *self.state.read().unwrap_or_else(|e| e.into_inner()) == CircuitState::Open
    }

    pub fn state(&self) -> CircuitState {
        let current = *self.state.read().unwrap_or_else(|e| e.into_inner());
        if current == CircuitState::Open {
            let tripped_at = *self.last_tripped_at.read().unwrap_or_else(|e| e.into_inner());
            if let Some(t) = tripped_at {
                if t.elapsed() >= self.config.cooloff_duration {
                    return CircuitState::HalfOpen;
                }
            }
        }
        current
    }
}

