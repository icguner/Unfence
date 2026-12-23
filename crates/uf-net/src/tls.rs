//! One rustls configuration for all outbound TLS: ring crypto and the Windows
//! certificate store (platform verifier), so a corporate or user-installed root
//! is trusted exactly as WinHTTP trusted it.

use std::sync::{Arc, OnceLock};

use rustls::ClientConfig;
use rustls_platform_verifier::BuilderVerifierExt;

pub fn client_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut config = ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("ring supports the default protocol versions")
                .with_platform_verifier()
                .expect("platform certificate verifier")
                .with_no_client_auth();
            // reqwest offers no ALPN of its own on a preconfigured TLS config:
            // without this every request falls back to HTTP/1.1, one
            // connection (and TLS handshake) per concurrent DNS query.
            config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            Arc::new(config)
        })
        .clone()
}

#[cfg(test)]
mod tests {
    #[test]
    fn offers_http2_first() {
        assert_eq!(super::client_config().alpn_protocols[0], b"h2");
    }
}
