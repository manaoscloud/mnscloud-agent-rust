use std::sync::Arc;

// ring does not provide post-quantum key exchange support; aws-lc-rs is not
// used here so the agent remains straightforward to build for musl/CentOS 7.
#[allow(deprecated)]
pub(crate) fn ring_crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}

pub(crate) fn provider_arc() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(ring_crypto_provider())
}
