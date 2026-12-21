//! Inbound listener lifecycle contract (Rust-specific).
//!
//! This is NOT Go's `features/inbound.Handler`: it owns only listener runtime
//! lifecycle (bind/start/close) and the bound endpoint. It exposes no
//! ReceiverSettings/ProxySettings accessors and does not consume a
//! `transport.Link`. The Go-compatible handler facade lives in
//! `xray-app-proxyman::inbound::InboundHandler` (typed settings), while
//! production Link dispatch is owned by `xray-app-dispatcher::DispatchHandler`.

use async_trait::async_trait;

/// Feature type identifier for Inbound.
pub const FEATURE_INBOUND: &str = "inbound";

/// Inbound listener trait for accepting incoming connections.
///
/// Rust-specific listener runtime contract, NOT Go `features/inbound.Handler`.
/// Responsibilities:
/// - [`start`](Self::start): bind the inbound endpoint and begin accepting;
/// - [`close`](Self::close): stop listeners and release the bound endpoint;
/// - [`port`](Self::port): return the bound port (0 when not applicable/not started).
///
/// Receiver/Proxy settings and Link dispatch belong to the proxy/manager layer.
#[async_trait]
pub trait InboundListener: Send + Sync {
    /// Get the listener tag (unique identifier).
    fn tag(&self) -> &str;

    /// Bind/start the listener, accepting incoming connections.
    async fn start(&self) -> Result<(), InboundError>;

    /// Close the listener, stopping all listeners and releasing the bound endpoint.
    async fn close(&self) -> Result<(), InboundError>;

    /// Get the bound listening port (0 if not applicable or not started).
    fn port(&self) -> u16;
}

/// Inbound handler error.
#[derive(Debug, Clone)]
pub enum InboundError {
    /// Handler is already started.
    AlreadyStarted(String),
    /// Handler is closed.
    Closed(String),
    /// Error while listening.
    ListenError(String),
    /// Error while accepting connections.
    AcceptError(String),
}

impl std::fmt::Display for InboundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            InboundError::AlreadyStarted(tag) => {
                write!(f, "inbound handler already started: {}", tag)
            },
            InboundError::Closed(tag) => write!(f, "inbound handler closed: {}", tag),
            InboundError::ListenError(msg) => write!(f, "inbound listen error: {}", msg),
            InboundError::AcceptError(msg) => write!(f, "inbound accept error: {}", msg),
        }
    }
}

impl std::error::Error for InboundError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_feature_inbound_constant() {
        assert_eq!(FEATURE_INBOUND, "inbound");
    }

    #[test]
    fn test_inbound_error_display() {
        assert_eq!(
            format!("{}", InboundError::AlreadyStarted("http".to_string())),
            "inbound handler already started: http"
        );
        assert_eq!(
            format!("{}", InboundError::Closed("socks".to_string())),
            "inbound handler closed: socks"
        );
        assert_eq!(
            format!("{}", InboundError::ListenError("port in use".to_string())),
            "inbound listen error: port in use"
        );
        assert_eq!(
            format!("{}", InboundError::AcceptError("eof".to_string())),
            "inbound accept error: eof"
        );
    }

    #[test]
    fn test_inbound_error_is_std_error() {
        let err = InboundError::Closed("test".to_string());
        let _: &dyn std::error::Error = &err;
    }

    /// Compile-time fixture proving the listener lifecycle contract and object safety.
    struct MockInboundListener {
        tag: String,
        port: u16,
        started: std::sync::atomic::AtomicBool,
    }

    impl MockInboundListener {
        fn new(tag: &str, port: u16) -> Self {
            Self { tag: tag.to_string(), port, started: std::sync::atomic::AtomicBool::new(false) }
        }
    }

    #[async_trait]
    impl InboundListener for MockInboundListener {
        fn tag(&self) -> &str {
            &self.tag
        }

        async fn start(&self) -> Result<(), InboundError> {
            if self.started.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return Err(InboundError::AlreadyStarted(self.tag.clone()));
            }
            Ok(())
        }

        async fn close(&self) -> Result<(), InboundError> {
            self.started.store(false, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        }

        fn port(&self) -> u16 {
            self.port
        }
    }

    #[test]
    fn inbound_listener_fixture_is_object_safe() {
        let listener: std::sync::Arc<dyn InboundListener> =
            std::sync::Arc::new(MockInboundListener::new("http", 8080));
        assert_eq!(listener.tag(), "http");
        assert_eq!(listener.port(), 8080);
    }

    #[tokio::test]
    async fn test_mock_inbound_start_close() {
        let listener = MockInboundListener::new("http", 8080);
        assert_eq!(listener.tag(), "http");
        assert_eq!(listener.port(), 8080);

        assert!(listener.start().await.is_ok());
        assert!(listener.start().await.is_err());

        assert!(listener.close().await.is_ok());
        assert!(listener.start().await.is_ok());
    }
}
