pub trait CapabilityHandler {
    fn id() -> &'static str
    where
        Self: Sized;
    fn handle(&self, payload: &[u8]) -> Result<Vec<u8>, String>;
}

#[derive(Default)]
pub struct CapabilityRegistry {
    handlers: Vec<Box<dyn CapabilityHandler + Send + Sync>>,
}

impl CapabilityRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.handlers.is_empty()
    }
}
