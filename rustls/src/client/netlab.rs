//! Opt-in first-flight controls for fresh TLS 1.3-capable TCP connections.
//! Use disabled resumption for repeatable offers. ECH, QUIC and active
//! resumption are rejected while hooks are installed.

use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::crypto::{ActiveKeyExchange, SupportedKxGroup};
use crate::msgs::base::PayloadU8;
use crate::msgs::codec::Codec;
use crate::msgs::enums::ExtensionType;
use crate::msgs::handshake::{
    ClientHelloPayload, ClientSessionTicket, HandshakeMessagePayload, HandshakePayload,
    KeyShareEntry, SessionId,
};
use crate::sync::Arc;
use crate::{CipherSuite, Error, NamedGroup, SignatureScheme};

/// Optional controls on a client configuration. Each unset field uses rustls defaults.
#[derive(Debug, Default)]
pub struct ClientHelloHooks {
    /// Exact ordered TLS extension codes. Values are encoded by rustls.
    /// A preset may omit OCSP and an empty session ticket request. All other
    /// enabled fields must be listed exactly once. An HRR cookie is automatic.
    pub extensions: Option<Vec<u16>>,
    /// Optional wire layout for a fresh TLS 1.3-only connection. Requires an exact order.
    pub profile: Option<WireProfile>,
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
    /// Start an independent exchange in an explicit first-flight share plan.
    /// The default uses the configured provider unchanged. A binding which
    /// needs the same exchange for authentication can supply its own provider
    /// implementation here. It must use fresh material per connection and
    /// complete the requested group. Reuse entries do not start an exchange.
    fn start_key_exchange(
        &self,
        group: &dyn SupportedKxGroup,
    ) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        group.start()
    }

    /// Create the 16-byte payload for this connection.
    fn auth_payload(&self) -> Result<[u8; 16], Error>;

    /// Bind the payload to the complete encoded handshake (including the
    /// handshake header, without record framing, with 32 zero session ID bytes).
    /// Return the final authenticated ID. Errors abort before any bytes are sent.
    fn session_id(&self, hello: &[u8], payload: [u8; 16]) -> Result<[u8; 32], Error>;
}

impl ClientHelloHooks {
    pub(super) fn apply(
        &self,
        hello: &mut ClientHelloPayload,
        retry: bool,
        selected_group: bool,
    ) -> Result<(), Error> {
        if let Some(profile) = &self.profile {
            let order = self
                .extensions
                .as_deref()
                .ok_or_else(invalid_profile)?;
            profile.prepare(hello, order, selected_group)?;
        }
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
            let mut used = exts.collect_used();
            used.extend(
                exts.profile_fields
                    .iter()
                    .map(|(ty, _)| *ty)
                    .filter(|ty| *ty != ExtensionType::SupportedVersions),
            );
            if self.profile.is_some() && codes.contains(&21) {
                used.push(ExtensionType::from(21));
            }
            if order.len() != used.len() || !used.iter().all(|ty| order.contains(ty)) {
                return Err(Error::General("invalid ClientHello extension list".into()));
            }
            exts.contiguous_extensions = order;
            if self.profile.is_some() {
                // Measure the actual encoding including the handshake header,
                // after HRR has replaced the shares and/or appended a cookie.
                let len = 4 + hello.get_encoding().len();
                if len > 16384 {
                    return Err(invalid_profile());
                }
                if codes.contains(&21) {
                    let ty = ExtensionType::from(21);
                    if (256..512).contains(&len) {
                        let padding = 508usize.saturating_sub(len).max(1);
                        hello
                            .profile_fields
                            .push((ty, vec![0; padding]));
                    } else {
                        hello
                            .contiguous_extensions
                            .retain(|code| *code != ty);
                    }
                }
            }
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

/// Public, single-flight catalogue fields, stable across HelloRetryRequest.
/// Requires TLS 1.3-only negotiation. Legacy identifiers are sent for
/// compatibility only and never added to the provider or protocol configuration.
#[derive(Debug, Default)]
pub struct WireProfile {
    /// Ordered wire identifiers, including the provider's TLS 1.3 suites.
    pub cipher_suites: Vec<u16>,
    /// Ordered signature identifiers (including legacy compatibility entries).
    pub signature_schemes: Vec<u16>,
    /// Optional GREASE value shared by supported_groups and the first dummy share.
    pub grease_group: Option<u16>,
    /// Optional GREASE version before TLS 1.3.
    pub grease_version: Option<u16>,
    /// Include the TLS 1.2 compatibility identifier after TLS 1.3.
    pub advertise_tls12: bool,
    /// Append the two historical FFDHE identifiers (no active key exchanges).
    pub ffdhe_tail: bool,
    /// Send-only SCT, record limit, delegated credentials, ALPS, dummy
    /// outer ECH, empty Channel ID (30032), trust anchor IDs and GREASE.
    /// These do not configure a signing identity or change certificate trust.
    /// Cannot override a rustls extension.
    pub extra_extensions: Vec<(u16, Vec<u8>)>,
}

fn invalid_profile() -> Error {
    Error::General("invalid ClientHello wire profile".into())
}

fn is_grease(value: u16) -> bool {
    let [a, b] = value.to_be_bytes();
    a == b && a & 15 == 10
}

// The catalogue uses a nonempty vec16 of nonempty vec8 identifiers.
// Bound the entire field before walking it, and reject truncated tails.
fn valid_anchor_ids(body: &[u8]) -> bool {
    if !(4..=256).contains(&body.len())
        || usize::from(u16::from_be_bytes([body[0], body[1]])) != body.len() - 2
    {
        return false;
    }
    let mut ids = &body[2..];
    while let Some((&len, rest)) = ids.split_first() {
        if len == 0 || usize::from(len) > rest.len() {
            return false;
        }
        ids = &rest[usize::from(len)..];
    }
    true
}

impl WireProfile {
    fn prepare(
        &self,
        hello: &mut ClientHelloPayload,
        order: &[u16],
        selected_group: bool,
    ) -> Result<(), Error> {
        let exts = &mut hello.extensions;
        // Keep the negotiated set exactly the provider's. In particular
        // advertising legacy identifiers never enables TLS 1.2 or a CBC suite.
        if !matches!(exts.supported_versions, Some(v) if v.tls13 && !v.tls12)
            || order.len() > 64
            || self.cipher_suites.len() > 128
            || self.signature_schemes.is_empty()
            || self.signature_schemes.len() > 128
            || self.extra_extensions.len() > 12
            || self
                .grease_group
                .is_some_and(|g| !is_grease(g))
            || self
                .grease_version
                .is_some_and(|v| !is_grease(v))
            || self
                .cipher_suites
                .iter()
                .enumerate()
                .any(|(i, &suite)| {
                    self.cipher_suites[..i].contains(&suite)
                        || (suite >> 8 == 0x13
                            && !hello
                                .cipher_suites
                                .contains(&CipherSuite::from(suite)))
                })
            || !hello
                .cipher_suites
                .iter()
                .filter(|c| u16::from(**c) >> 8 == 0x13)
                .all(|c| {
                    self.cipher_suites
                        .contains(&u16::from(*c))
                })
        {
            return Err(invalid_profile());
        }
        hello.cipher_suites = self
            .cipher_suites
            .iter()
            .copied()
            .map(CipherSuite::from)
            .collect();
        exts.signature_schemes = Some(
            self.signature_schemes
                .iter()
                .copied()
                .map(SignatureScheme::from)
                .collect(),
        );
        // Generated profiles can omit the compatibility-only EMS request.
        // The TLS 1.3-only check above is mandatory for this path.
        if !order.contains(&23) {
            exts.extended_master_secret_request = None;
        }
        if order.contains(&65281) {
            exts.renegotiation_info = Some(PayloadU8::empty());
        }
        if order.contains(&35) {
            exts.session_ticket = Some(ClientSessionTicket::Request);
        }
        if !order.contains(&45) {
            exts.preshared_key_modes = None;
        }
        let groups = exts
            .named_groups
            .as_mut()
            .ok_or_else(invalid_profile)?;
        if self.ffdhe_tail {
            groups.extend([NamedGroup::from(256), NamedGroup::from(257)]);
        }
        if let Some(code) = self.grease_group {
            let group = NamedGroup::from(code);
            groups.insert(0, group);
            if !selected_group {
                exts.key_shares
                    .as_mut()
                    .ok_or_else(invalid_profile)?
                    .insert(0, KeyShareEntry::new(group, [0]));
            }
        }
        let mut versions = vec![0];
        if let Some(g) = self.grease_version {
            g.encode(&mut versions);
        }
        0x0304u16.encode(&mut versions);
        if self.advertise_tls12 {
            0x0303u16.encode(&mut versions);
        }
        versions[0] = (versions.len() - 1) as u8;
        exts.profile_fields
            .push((ExtensionType::SupportedVersions, versions));
        for (code, body) in &self.extra_extensions {
            let ty = ExtensionType::from(*code);
            let valid = match *code {
                18 | 30032 => body.is_empty(),
                0xca34 => valid_anchor_ids(body),
                28 => body == &[0x40, 1],
                34 | 17513 | 17613 => {
                    body.len() >= 3
                        && body.len() <= 256
                        && usize::from(u16::from_be_bytes([body[0], body[1]])) + 2 == body.len()
                }
                0xfe0d => {
                    (42..=512).contains(&body.len())
                        && body[0] == 0
                        && body[6..8] == [0, 32]
                        && usize::from(u16::from_be_bytes([body[40], body[41]])) + 42 == body.len()
                }
                _ => is_grease(*code) && (body.is_empty() || body == &[0]),
            };
            if !valid
                || exts
                    .profile_fields
                    .iter()
                    .any(|(other, _)| *other == ty)
            {
                return Err(invalid_profile());
            }
            exts.profile_fields
                .push((ty, body.clone()));
        }
        Ok(())
    }
}
