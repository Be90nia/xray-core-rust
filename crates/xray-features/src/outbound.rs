//! Outbound dialer contract (destination-oriented, Rust-specific).
//!
//! This is NOT Go's `features/outbound.Handler`: it only establishes/resolves a
//! destination dial and does not consume a bidirectional `transport.Link` or
//! expose SenderSettings/ProxySettings. The Go-compatible handler facade lives
//! in `xray-app-proxyman::outbound::OutboundHandler` (typed settings + Link
//! dispatch), and production Link dispatch is owned by
//! `xray-app-dispatcher::DispatchHandler`.

use async_trait::async_trait;
use xray_common::{net::destination::Destination, session::Session};

/// Feature type identifier for Outbound.
pub const FEATURE_OUTBOUND: &str = "outbound";

/// Outbound dialer trait for proxying connections to a destination.
///
/// Rust-specific dial contract, NOT Go `features/outbound.Handler`
/// (`Dispatch(ctx, *transport.Link)`). It decides whether this dialer handles a
/// destination and performs the destination-oriented dial; Link forwarding and
/// settings inspection live in the proxy/manager layer.
#[async_trait]
pub trait OutboundDialer: Send + Sync {
    /// Get the dialer tag (unique identifier).
    fn tag(&self) -> &str;

    /// Dial/proxy a connection to the given destination.
    async fn dial(&self, destination: &Destination, session: &Session)
    -> Result<(), OutboundError>;

    /// Check if this dialer can handle the given destination.
    fn can_handle(&self, destination: &Destination) -> bool;
}

/// Outbound handler error.
#[derive(Debug, Clone)]
pub enum OutboundError {
    /// No available outbound handler for the destination.
    NoOutbound(String),
    /// Connection to the destination failed.
    ConnectionFailed(String),
    /// Connection timed out.
    Timeout(String),
}

impl std::fmt::Display for OutboundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OutboundError::NoOutbound(dest) => {
                write!(f, "no available outbound for destination: {}", dest)
            },
            OutboundError::ConnectionFailed(msg) => {
                write!(f, "outbound connection failed: {}", msg)
            },
            OutboundError::Timeout(msg) => write!(f, "outbound timeout: {}", msg),
        }
    }
}

impl std::error::Error for OutboundError {}

#[cfg(test)]
mod tests {
    use xray_common::net::{address::Address, network::Network, port::Port};

    use super::*;

    #[test]
    fn test_feature_outbound_constant() {
        assert_eq!(FEATURE_OUTBOUND, "outbound");
    }

    #[test]
    fn test_outbound_error_display() {
        assert_eq!(
            format!("{}", OutboundError::NoOutbound("blocked".to_string())),
            "no available outbound for destination: blocked"
        );
        assert_eq!(
            format!("{}", OutboundError::ConnectionFailed("refused".to_string())),
            "outbound connection failed: refused"
        );
        assert_eq!(
            format!("{}", OutboundError::Timeout("30s".to_string())),
            "outbound timeout: 30s"
        );
    }

    #[test]
    fn test_outbound_error_is_std_error() {
        let err = OutboundError::ConnectionFailed("test".to_string());
        let _: &dyn std::error::Error = &err;
    }

    /// Compile-time fixture proving the outbound dial contract and object safety.
    struct MockOutboundDialer {
        tag: String,
    }

    impl MockOutboundDialer {
        fn new(tag: &str) -> Self {
            Self { tag: tag.to_string() }
        }
    }

    #[async_trait]
    impl OutboundDialer for MockOutboundDialer {
        fn tag(&self) -> &str {
            &self.tag
        }

        async fn dial(
            &self,
            _destination: &Destination,
            _session: &Session,
        ) -> Result<(), OutboundError> {
            Ok(())
        }

        fn can_handle(&self, _destination: &Destination) -> bool {
            true
        }
    }

    #[test]
    fn outbound_dialer_fixture_is_object_safe() {
        let dialer: std::sync::Arc<dyn OutboundDialer> =
            std::sync::Arc::new(MockOutboundDialer::new("direct"));
        assert_eq!(dialer.tag(), "direct");
    }

    #[tokio::test]
    async fn test_mock_outbound_dial() {
        let dialer = MockOutboundDialer::new("direct");
        assert_eq!(dialer.tag(), "direct");

        let dest = Destination::new(
            Address::Domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        let session = Session::new();
        assert!(dialer.dial(&dest, &session).await.is_ok());
    }

    #[test]
    fn test_mock_outbound_can_handle() {
        let dialer = MockOutboundDialer::new("proxy");
        let dest = Destination::new(
            Address::Domain("example.com".to_string()),
            Port::new(443),
            Network::TCP,
        );
        assert!(dialer.can_handle(&dest));
    }
}
