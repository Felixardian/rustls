//! Opt-in first-flight controls for fresh TLS 1.3-capable TCP connections.
//! Use disabled resumption for repeatable offers. ECH, QUIC and active
//! resumption are rejected while hooks are installed.

use alloc::vec::Vec;
use core::fmt;

use crate::msgs::codec::Codec;
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{
    ClientHelloPayload, HandshakeMessagePayload, HandshakePayload, SessionId,
};
use crate::sync::Arc;
use crate::{Error, NamedGroup};

/// Optional controls on a client configuration. Each unset field uses rustls defaults.
#[derive(Debug, Default)]
pub struct ClientHelloHooks {
    /// Exact ordered TLS extension codes. Values are encoded by rustls.
    /// A preset may omit OCSP and an empty session ticket request. All other
    /// enabled fields must be listed exactly once. An HRR cookie is automatic.
    pub extensions: Option<Vec<u16>>,
    /// Initial shares, in provider supported_groups order, overriding the selector.
    /// An empty list requests a retry. HRR group selection remains with rustls.
    pub key_shares: Option<Vec<Share>>,
    /// Supply the 32-byte legacy session ID before transcript hashing.
    pub binding: Option<Arc<dyn SessionIdBinding>>,
}

/// A share in a single ClientHello. Material never crosses connections.
#[derive(Clone, Copy, Debug)]
pub enum Share {
    /// Start a fresh exchange, even if a hybrid can supply the same group.
    Independent(NamedGroup),
    /// Offer the classical component of another independent hybrid share.
    Reuse {
        /// Classical group, for example X25519.
        group: NamedGroup,
        /// Hybrid source, for example X25519MLKEM768.
        from: NamedGroup,
    },
}

impl Share {
    pub(super) fn group(self) -> NamedGroup {
        match self {
            Self::Independent(group) | Self::Reuse { group, .. } => group,
        }
    }
}

/// A per-flight authentication payload and its application-defined binding.
/// Implementations must be safe for concurrent connections and redact Debug output.
/// The callback sees public wire data only. No secret is exported by rustls.
pub trait SessionIdBinding: fmt::Debug + Send + Sync {
    /// Create the 16-byte payload for this connection.
    fn auth_payload(&self) -> Result<[u8; 16], Error>;

    /// Bind the payload to the complete encoded handshake (including the
    /// handshake header, without record framing, with 32 zero session ID bytes).
    /// Return the final authenticated ID. Errors abort before any bytes are sent.
    fn session_id(&self, hello: &[u8], payload: [u8; 16]) -> Result<[u8; 32], Error>;
}

impl ClientHelloHooks {
    pub(super) fn apply(&self, hello: &mut ClientHelloPayload, retry: bool) -> Result<(), Error> {
        if let Some(codes) = &self.extensions {
            let exts = &mut hello.extensions;
            let mut order: Vec<_> = codes
                .iter()
                .copied()
                .map(ExtensionType::from)
                .collect();
            if !order.contains(&ExtensionType::StatusRequest) {
                exts.certificate_status_request = None;
            }
            if !order.contains(&ExtensionType::SessionTicket) {
                exts.session_ticket = None;
            }
            if exts.cookie.is_some() {
                order.push(ExtensionType::Cookie);
            }
            // Exact set equality also excludes duplicate and unsolicited codes.
            let used = exts.collect_used();
            if order.len() != used.len() || !used.iter().all(|ty| order.contains(ty)) {
                return Err(Error::General("invalid ClientHello extension list".into()));
            }
            exts.contiguous_extensions = order;
        }

        if let (false, Some(binding)) = (retry, &self.binding) {
            hello.session_id = SessionId::fixed([0; 32]);
            let wire = HandshakeMessagePayload(HandshakePayload::ClientHello(hello.clone()))
                .get_encoding();
            let payload = binding.auth_payload()?;
            hello.session_id = SessionId::fixed(binding.session_id(&wire, payload)?);
        }
        Ok(())
    }
}
