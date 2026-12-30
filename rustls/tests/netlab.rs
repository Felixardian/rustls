//! First-flight controls, tested with the AWS-LC provider and in-memory peers.

use std::sync::{Arc, Mutex};

use rustls::client::Resumption;
use rustls::client::netlab::{ClientHelloHooks, SessionIdBinding, Share};
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::version::TLS13;
use rustls::{
    ClientConfig, ClientConnection, Error, HandshakeKind, NamedGroup, ProtocolVersion,
    RootCertStore,
};
use rustls_test::{
    ErrorFromPeer, KeyType, do_handshake, do_handshake_until_error,
    make_client_config_with_versions, make_pair_for_configs, make_server_config_with_kx_groups,
    server_name,
};

const H: NamedGroup = NamedGroup::X25519MLKEM768;
const X: NamedGroup = NamedGroup::X25519;
const REUSE: Share = Share::Reuse { group: X, from: H };
// Deliberately omit status_request.
const ORDER: &[u16] = &[51, 0, 16, 13, 43, 10, 11, 23, 45];

#[derive(Debug, Default)]
struct Binding(Mutex<Vec<u8>>);

impl SessionIdBinding for Binding {
    fn auth_payload(&self) -> Result<[u8; 16], Error> {
        Ok([0xa5; 16])
    }

    fn session_id(&self, hello: &[u8], payload: [u8; 16]) -> Result<[u8; 32], Error> {
        assert_eq!(payload, [0xa5; 16]);
        let mut saved = self.0.lock().unwrap();
        assert!(saved.is_empty(), "binding ran twice");
        saved.extend_from_slice(hello);
        Ok([0x5a; 32])
    }
}

fn config(plan: Vec<Share>, binding: Arc<Binding>) -> ClientConfig {
    let mut p = default_provider();
    p.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
    ];
    let mut c = make_client_config_with_versions(KeyType::Rsa2048, &[&TLS13], &p);
    c.resumption = Resumption::disabled();
    c.cert_decompressors.clear();
    c.alpn_protocols = vec![b"h2".to_vec()];
    c.hello_hooks = Some(Arc::new(ClientHelloHooks {
        extensions: Some(ORDER.to_vec()),
        key_shares: Some(plan),
        binding: Some(binding),
        profile: None,
    }));
    c
}

fn client(c: ClientConfig) -> Result<ClientConnection, Error> {
    ClientConnection::new(c.into(), server_name("localhost"))
}

// Parse the wire independently of rustls' extension and key-share collections.
fn fields(mut bytes: &[u8]) -> Vec<(u16, &[u8])> {
    let mut result = Vec::new();
    while !bytes.is_empty() {
        let ty = u16::from_be_bytes([bytes[0], bytes[1]]);
        let len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
        result.push((ty, &bytes[4..4 + len]));
        bytes = &bytes[4 + len..];
    }
    result
}

fn vector(bytes: &[u8]) -> &[u8] {
    assert_eq!(
        u16::from_be_bytes([bytes[0], bytes[1]]) as usize,
        bytes.len() - 2
    );
    &bytes[2..]
}

#[test]
fn first_flight_matches_binding_and_plan() {
    for second in [REUSE, Share::Independent(X)] {
        let binding = Arc::new(Binding::default());
        let mut conn =
            client(config(vec![Share::Independent(H), second], binding.clone())).unwrap();
        let mut record = Vec::new();
        conn.write_tls(&mut record).unwrap();
        assert_eq!(record[0], 22);
        let wire = vector(&record[3..]);
        assert_eq!(wire[0], 1);
        assert_eq!(
            u32::from_be_bytes([0, wire[1], wire[2], wire[3]]) as usize,
            wire.len() - 4
        );
        assert_eq!(wire[38], 32);
        assert_eq!(&wire[39..71], &[0x5a; 32]);
        let mut zeroed = wire.to_vec();
        zeroed[39..71].fill(0);
        assert_eq!(*binding.0.lock().unwrap(), zeroed);
        let compression = 73 + u16::from_be_bytes([wire[71], wire[72]]) as usize;
        let extensions = fields(vector(
            &wire[compression + 1 + wire[compression] as usize..],
        ));
        assert_eq!(
            extensions
                .iter()
                .map(|e| e.0)
                .collect::<Vec<_>>(),
            ORDER
        );
        let shares = fields(vector(extensions[0].1));
        assert_eq!(shares.len(), 2);
        assert_eq!((shares[0].0, shares[0].1.len()), (u16::from(H), 1216));
        assert_eq!((shares[1].0, shares[1].1.len()), (u16::from(X), 32));
        assert_eq!(
            &shares[0].1[1184..] == shares[1].1,
            matches!(second, Share::Reuse { .. })
        );
    }
}

#[test]
fn handshake_completes_for_both_choices_and_retry() {
    for second in [REUSE, Share::Independent(X)] {
        for group in [
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
        ] {
            let c = config(vec![Share::Independent(H), second], Arc::default());
            let mut s = make_server_config_with_kx_groups(
                KeyType::Rsa2048,
                vec![group],
                &default_provider(),
            );
            s.alpn_protocols = c.alpn_protocols.clone();
            let (mut client, mut server) = make_pair_for_configs(c, s);
            do_handshake(&mut client, &mut server);
            assert_eq!(client.protocol_version(), Some(ProtocolVersion::TLSv1_3));
            assert_eq!(client.alpn_protocol(), Some(&b"h2"[..]));
            assert_eq!(
                client
                    .negotiated_key_exchange_group()
                    .unwrap()
                    .name(),
                group.name()
            );
            assert_eq!(
                client
                    .negotiated_cipher_suite()
                    .unwrap()
                    .suite(),
                server
                    .negotiated_cipher_suite()
                    .unwrap()
                    .suite()
            );
            assert_eq!(
                client.handshake_kind(),
                Some(if group.name() == NamedGroup::secp256r1 {
                    HandshakeKind::FullWithHelloRetryRequest
                } else {
                    HandshakeKind::Full
                })
            );
        }
    }
}

#[test]
fn invalid_plans_fail_before_binding() {
    let binding = Arc::new(Binding::default());
    for plan in [
        vec![REUSE],
        vec![Share::Independent(X), Share::Independent(X)],
        vec![Share::Independent(X), Share::Independent(H)],
        vec![Share::Independent(NamedGroup::Unknown(0xfefe))],
        vec![
            Share::Independent(H),
            Share::Reuse {
                group: NamedGroup::secp256r1,
                from: H,
            },
        ],
    ] {
        assert!(client(config(plan, binding.clone())).is_err());
    }
    for code in [0, 41, 0xffff] {
        let mut c = config(vec![Share::Independent(X)], binding.clone());
        let h = Arc::get_mut(c.hello_hooks.as_mut().unwrap()).unwrap();
        h.extensions.as_mut().unwrap()[0] = code;
        assert!(client(c).is_err());
    }
    assert!(binding.0.lock().unwrap().is_empty());
}

#[test]
fn untrusted_server_is_still_rejected() {
    let mut c = ClientConfig::builder_with_provider(default_provider().into())
        .with_protocol_versions(&[&TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    c.hello_hooks = Some(Arc::new(ClientHelloHooks {
        binding: Some(Arc::new(Binding::default())),
        ..Default::default()
    }));
    let s = make_server_config_with_kx_groups(
        KeyType::Rsa2048,
        vec![kx_group::X25519],
        &default_provider(),
    );
    let (mut client, mut server) = make_pair_for_configs(c, s);
    assert!(matches!(
        do_handshake_until_error(&mut client, &mut server),
        Err(ErrorFromPeer::Client(Error::InvalidCertificate(_)))
    ));
}

#[test]
fn binding_failure_is_propagated() {
    #[derive(Debug)]
    struct Reject;

    impl SessionIdBinding for Reject {
        fn auth_payload(&self) -> Result<[u8; 16], Error> {
            Ok([0; 16])
        }

        fn session_id(&self, _: &[u8], _: [u8; 16]) -> Result<[u8; 32], Error> {
            Err(Error::General("binding failed".into()))
        }
    }

    let mut c = config(vec![Share::Independent(X)], Arc::default());
    Arc::get_mut(c.hello_hooks.as_mut().unwrap())
        .unwrap()
        .binding = Some(Arc::new(Reject));
    assert!(matches!(client(c), Err(Error::General(reason)) if reason == "binding failed"));
}

#[test]
fn incompatible_modes_do_not_run_the_binding() {
    use rustls::client::{EchGreaseConfig, EchMode};
    use rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES;
    use rustls::quic;

    let binding = Arc::new(Binding::default());
    let c = config(vec![Share::Independent(X)], binding.clone());
    let hooks = c.hello_hooks.clone();
    let result = quic::ClientConnection::new(
        c.into(),
        quic::Version::V1,
        server_name("localhost"),
        vec![],
    );
    assert!(matches!(result, Err(Error::General(_))));

    let suite = ALL_SUPPORTED_SUITES[0];
    let (public, _) = suite.generate_key_pair().unwrap();
    let mut ech = ClientConfig::builder_with_provider(default_provider().into())
        .with_ech(EchMode::Grease(EchGreaseConfig::new(suite, public)))
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    ech.hello_hooks = hooks.clone();
    assert!(matches!(client(ech), Err(Error::General(_))));

    #[cfg(feature = "tls12")]
    {
        let mut tls12 = make_client_config_with_versions(
            KeyType::Rsa2048,
            &[&rustls::version::TLS12],
            &default_provider(),
        );
        tls12.hello_hooks = hooks;
        assert!(matches!(client(tls12), Err(Error::General(_))));
    }
    assert!(binding.0.lock().unwrap().is_empty());
}

#[test]
fn a_cached_ticket_cannot_be_rebound() {
    let mut c = config(vec![Share::Independent(X)], Arc::default());
    c.resumption = Resumption::in_memory_sessions(2);
    let s = make_server_config_with_kx_groups(
        KeyType::Rsa2048,
        vec![kx_group::X25519],
        &default_provider(),
    );
    let (mut first, mut server) = make_pair_for_configs(c.clone(), s);
    do_handshake(&mut first, &mut server);
    assert!(matches!(client(c), Err(Error::General(reason)) if reason.contains("fresh")));
}

#[test]
fn wire_profile_is_send_only_and_checked_before_binding() {
    use rustls::client::netlab::WireProfile;
    let binding = Arc::new(Binding::default());
    let make = || {
        let mut c = config(vec![Share::Independent(X)], binding.clone());
        let h = Arc::get_mut(c.hello_hooks.as_mut().unwrap()).unwrap();
        h.extensions
            .as_mut()
            .unwrap()
            .extend([18, 21, 65281]);
        h.profile = Some(WireProfile {
            cipher_suites: vec![0x1a1a, 0x1301, 0x1302, 0x1303, 0xc02f],
            signature_schemes: vec![0x0403, 0x0804],
            grease_group: Some(0x2a2a),
            grease_version: Some(0x3a3a),
            advertise_tls12: true,
            extra_extensions: vec![(18, vec![])],
            ..Default::default()
        });
        c
    };
    for bad in [0, 41, 43, 51, 0xffff] {
        let mut c = make();
        let h = Arc::get_mut(c.hello_hooks.as_mut().unwrap()).unwrap();
        *h.extensions
            .as_mut()
            .unwrap()
            .iter_mut()
            .find(|t| **t == 18)
            .unwrap() = bad;
        h.profile
            .as_mut()
            .unwrap()
            .extra_extensions[0]
            .0 = bad;
        assert!(client(c).is_err());
    }
    let mut c = make();
    let h = Arc::get_mut(c.hello_hooks.as_mut().unwrap()).unwrap();
    h.profile
        .as_mut()
        .unwrap()
        .cipher_suites
        .retain(|t| *t != 0x1301);
    assert!(client(c).is_err());
    assert!(binding.0.lock().unwrap().is_empty());
    client(make()).unwrap();
    assert!(!binding.0.lock().unwrap().is_empty());
}

#[test]
fn bound_exchange_must_match_plan_and_is_not_restarted_for_reuse() {
    use rustls::crypto::{ActiveKeyExchange, SupportedKxGroup};

    #[derive(Debug, Default)]
    struct Starts(Mutex<Vec<NamedGroup>>);
    impl SessionIdBinding for Starts {
        fn start_key_exchange(
            &self,
            group: &dyn SupportedKxGroup,
        ) -> Result<Box<dyn ActiveKeyExchange>, Error> {
            self.0
                .lock()
                .unwrap()
                .push(group.name());
            match group.name() {
                NamedGroup::X25519 => kx_group::SECP256R1.start(),
                NamedGroup::secp256r1 => Err(Error::General("start failed".into())),
                _ => group.start(),
            }
        }
        fn auth_payload(&self) -> Result<[u8; 16], Error> {
            assert_eq!(*self.0.lock().unwrap(), [H]);
            Ok([0; 16])
        }
        fn session_id(&self, _: &[u8], _: [u8; 16]) -> Result<[u8; 32], Error> {
            Ok([1; 32])
        }
    }
    let start = |plan| {
        let mut c = config(plan, Arc::default());
        let starts = Arc::new(Starts::default());
        Arc::get_mut(c.hello_hooks.as_mut().unwrap())
            .unwrap()
            .binding = Some(starts.clone());
        (client(c), starts)
    };
    let (result, starts) = start(vec![Share::Independent(H), REUSE]);
    result.unwrap();
    assert_eq!(*starts.0.lock().unwrap(), [H]);
    let (result, starts) = start(vec![Share::Independent(H), Share::Independent(X)]);
    assert!(matches!(result, Err(Error::General(s)) if s == "invalid bound key share"));
    assert_eq!(*starts.0.lock().unwrap(), [H, X]);
    let (result, _) = start(vec![Share::Independent(NamedGroup::secp256r1)]);
    assert!(matches!(result, Err(Error::General(s)) if s == "start failed"));
}

#[test]
fn catalogue_compatibility_fields_are_bounded_before_binding() {
    use rustls::client::netlab::WireProfile;
    let binding = Arc::new(Binding::default());
    let make = |fields: Vec<(u16, Vec<u8>)>| {
        let mut c = config(vec![Share::Independent(X)], binding.clone());
        let h = Arc::get_mut(c.hello_hooks.as_mut().unwrap()).unwrap();
        let order = h.extensions.as_mut().unwrap();
        order.retain(|code| *code != 23);
        order.extend(fields.iter().map(|(id, _)| *id));
        h.profile = Some(WireProfile {
            cipher_suites: vec![0x1301, 0x1302, 0x1303],
            signature_schemes: vec![0x0403, 0x0804],
            extra_extensions: fields,
            ..Default::default()
        });
        c
    };
    for body in [
        vec![],
        vec![0, 0],
        vec![0, 1, 0],
        vec![0, 2, 1],
        vec![0, 2, 2, 1],
        vec![0, 3, 1, 1, 0],
        vec![0, 3, 1, 1, 2],
        vec![0, 1, 1, 1],
        [vec![0, 255, 254], vec![1; 254]].concat(),
    ] {
        assert!(client(make(vec![(0xca34, body)])).is_err());
    }
    for fields in [
        vec![(30031, vec![])],
        vec![(30032, vec![0])],
        vec![(30032, vec![]), (30032, vec![])],
        vec![(0xca34, vec![0, 2, 1, 1]), (0xca34, vec![0, 2, 1, 2])],
    ] {
        assert!(client(make(fields)).is_err());
    }
    assert!(binding.0.lock().unwrap().is_empty());
    client(make(vec![
        (30032, vec![]),
        (0xca34, vec![0, 5, 1, 1, 2, 2, 3]),
    ]))
    .unwrap();
    let wire = std::mem::take(&mut *binding.0.lock().unwrap());
    assert!(
        wire.windows(4)
            .any(|w| w == [0x75, 0x50, 0, 0])
    );
    assert!(
        wire.windows(11)
            .any(|w| w == [0xca, 0x34, 0, 7, 0, 5, 1, 1, 2, 2, 3])
    );
    client(make(vec![(
        0xca34,
        [vec![0, 254, 253], vec![1; 253]].concat(),
    )]))
    .unwrap();
    assert!(!binding.0.lock().unwrap().is_empty());
}
