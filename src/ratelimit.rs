use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct RateLimitDecision {
    pub retry_after_secs: u64,
}

pub struct RateLimiter {
    default_per_minute: u32,
    max_per_session: u32,
    tool_limits: HashMap<String, u32>,
    state: Mutex<HashMap<String, VecDeque<Instant>>>,
    session_calls: AtomicU32,
}

impl RateLimiter {
    pub fn new(default_per_minute: u32, max_per_session: u32, tool_limits: HashMap<String, u32>) -> Self {
        Self {
            default_per_minute,
            max_per_session,
            tool_limits,
            state: Mutex::new(HashMap::new()),
            session_calls: AtomicU32::new(0),
        }
    }

    pub fn check(&self, tool: &str) -> Result<(), RateLimitDecision> {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let limit = self.tool_limits.get(tool).copied().unwrap_or(self.default_per_minute);

        if limit > 0 {
            let mut state = self.state.lock().expect("rate limiter poisoned");
            let entries = state.entry(tool.to_string()).or_default();
            while entries
                .front()
                .map(|instant| now.duration_since(*instant) > window)
                .unwrap_or(false)
            {
                entries.pop_front();
            }

            if entries.len() as u32 >= limit {
                let retry_after_secs = entries
                    .front()
                    .map(|instant| {
                        let elapsed = now.duration_since(*instant);
                        window.saturating_sub(elapsed).as_secs().max(1)
                    })
                    .unwrap_or(60);
                return Err(RateLimitDecision { retry_after_secs });
            }

            entries.push_back(now);
        }

        if self.max_per_session > 0 {
            let calls = self.session_calls.fetch_add(1, Ordering::Relaxed) + 1;
            if calls > self.max_per_session {
                return Err(RateLimitDecision {
                    retry_after_secs: 60,
                });
            }
        }

        Ok(())
    }
}