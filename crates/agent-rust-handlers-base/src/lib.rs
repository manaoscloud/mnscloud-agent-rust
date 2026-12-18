use serde_json::Value;
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};

/// Generic handler failure code of the Deno Agent (main.ts patch lane and job runner).
pub const JOB_FAILED_ERROR: &str = "AGENT_JOB_FAILED";
/// New in the Rust Agent: the Deno Agent has no graceful-stop failure; the API stores error codes as text.
pub const SHUTDOWN_JOB_ERROR: &str = "AGENT_SHUTDOWN_INTERRUPTED";
pub type HandlerFuture = Pin<Box<dyn Future<Output = Result<Value, HandlerError>> + Send>>;
#[derive(Debug, Clone)]
pub struct HandlerJob {
    pub job_uuid: String,
    pub lease_token: Option<String>,
    pub payload: Value,
    pub product: Option<String>,
    pub target_ref: Option<String>,
    pub target_version: Option<String>,
    pub target_build_ref: Option<String>,
}
pub trait ProgressReporter: Send + Sync {
    fn report(&self, step: &str, percent: u8, message: Option<&str>) -> HandlerFuture;
}
pub trait CapabilityHandler: Send + Sync {
    fn id(&self) -> &'static str;
    fn capability(&self) -> &'static str {
        self.id()
    }
    fn execute(&self, job: HandlerJob, progress: Arc<dyn ProgressReporter>) -> HandlerFuture;
}
#[derive(Debug, Clone, thiserror::Error)]
pub enum HandlerError {
    #[error("{0}")]
    Message(String),
    #[error("handler interrupted")]
    Interrupted,
}
#[derive(Default)]
pub struct HandlerRegistry {
    handlers: Vec<Arc<dyn CapabilityHandler>>,
}
impl HandlerRegistry {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(&mut self, handler: Arc<dyn CapabilityHandler>) {
        self.handlers.push(handler);
    }
    pub fn find(&self, id: &str) -> Option<Arc<dyn CapabilityHandler>> {
        self.handlers.iter().find(|h| h.id() == id).cloned()
    }
    pub fn capabilities(&self) -> Vec<String> {
        self.handlers
            .iter()
            .map(|h| h.capability().to_owned())
            .collect()
    }
    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }
}
pub fn full_jitter_backoff(attempt: u32, random_unit: f64) -> Duration {
    let shift = attempt.min(6);
    let ceiling = 1u64 << shift;
    let upper = ceiling.min(60);
    let unit = random_unit.clamp(0.0, 0.999_999);
    // Full jitter over [0, ceiling), floored at 1 s so a failing API is never hammered.
    Duration::from_secs_f64((unit * upper as f64).max(1.0))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn jitter_is_bounded_and_exponential() {
        assert_eq!(full_jitter_backoff(0, 0.999), Duration::from_secs(1));
        assert_eq!(full_jitter_backoff(6, 0.999), Duration::from_millis(59_940));
        assert_eq!(full_jitter_backoff(20, 0.0), Duration::from_secs(1));
        assert!(full_jitter_backoff(u32::MAX, 0.999_999) < Duration::from_secs(60));
    }
}
