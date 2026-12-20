//! Outbound factory routing `XoProxySpec` into concrete `XoOutbound` instances.
//!
//! Tier 1 and Tier 2 protocols (`VMess AEAD`, `TUIC v5`, `AnyTLS`, `WireGuard` via
//! `gotatun 0.11.0`) are routed here. Public plaintext `Trojan`/`VLESS`/`VMess(none)`
//! without an outer encryption envelope are rejected with `XoError::InsecurePlaintext`.

pub mod anytls;
pub mod direct;
pub mod hysteria2;
pub mod reject;
pub mod shadowsocks;
pub mod socks5;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;
pub mod wireguard;

use std::sync::Arc;

use xo_core::{
    XoBuiltinAction, XoError, XoProtocolSpec, XoProxyNodeIR, XoSecuritySpec, XoTransportSpec,
};

use crate::addr::XoEndpoint;
use crate::error::is_private_or_loopback_host;
use crate::security::build_security;
use crate::traits::XoOutbound;
use crate::transport::XoTcpTransport;

pub use anytls::XoAnyTlsOutbound;
pub use direct::XoDirectOutbound;
pub use reject::XoRejectOutbound;
pub use shadowsocks::XoShadowsocksOutbound;
pub use socks5::XoSocks5Outbound;
pub use trojan::XoTrojanOutbound;
pub use tuic::XoTuicOutbound;
pub use vless::XoVlessOutbound;
pub use vmess::XoVmessOutbound;
pub use wireguard::XoWireGuardOutbound;

/// Build a concrete Tier 1 `XoOutbound` from a normalized `XoProxyNodeIR`.
pub fn build_outbound(node: &XoProxyNodeIR) -> Result<Arc<dyn XoOutbound>, XoError> {
    let endpoint = XoEndpoint::new(node.server.clone(), node.port);
    let tcp_transport: Arc<dyn crate::traits::XoTransport> = Arc::new(XoTcpTransport::default());

    match &node.spec.protocol {
        XoProtocolSpec::Direct => Ok(Arc::new(XoDirectOutbound::new(node.name.clone()))),
        XoProtocolSpec::Reject { drop } => Ok(Arc::new(XoRejectOutbound::new(if *drop {
            XoBuiltinAction::RejectDrop
        } else {
            XoBuiltinAction::Reject
        }))),
        XoProtocolSpec::Socks5 {
            username, password, ..
        } => Ok(Arc::new(XoSocks5Outbound::new(
            node.name.clone(),
            endpoint,
            username.clone(),
            password.clone(),
            tcp_transport,
        ))),
        XoProtocolSpec::Shadowsocks {
            cipher,
            password,
            plugin,
            ..
        } => {
            if let Some(p) = plugin {
                return Err(XoError::UnsupportedPlugin(p.name.clone()));
            }
            if !matches!(node.spec.transport, XoTransportSpec::Tcp | XoTransportSpec::Udp) {
                return Err(XoError::FeatureDeferred(format!(
                    "Shadowsocks transport '{}' deferred to Phase 2B",
                    node.spec.transport.tag()
                )));
            }
            Ok(Arc::new(XoShadowsocksOutbound::new(
                node.name.clone(),
                endpoint,
                cipher,
                password,
                tcp_transport,
            )?))
        }
        XoProtocolSpec::Trojan { password, .. } => {
            if matches!(node.spec.security, XoSecuritySpec::None)
                && !is_private_or_loopback_host(&node.server)
            {
                return Err(XoError::InsecurePlaintext(format!(
                    "Trojan node '{}' targets non-private host '{}' without TLS",
                    node.name, node.server
                )));
            }
            if !matches!(node.spec.transport, XoTransportSpec::Tcp) {
                return Err(XoError::FeatureDeferred(format!(
                    "Trojan transport '{}' deferred to Phase 2B",
                    node.spec.transport.tag()
                )));
            }
            let security: Arc<dyn crate::traits::XoSecurity> =
                Arc::from(build_security(&node.spec.security)?);
            Ok(Arc::new(XoTrojanOutbound::new(
                node.name.clone(),
                endpoint,
                password,
                tcp_transport,
                security,
            )))
        }
        XoProtocolSpec::Vless {
            uuid,
            encryption,
            flow,
            ..
        } => {
            if matches!(node.spec.security, XoSecuritySpec::None)
                && encryption.eq_ignore_ascii_case("none")
                && !is_private_or_loopback_host(&node.server)
            {
                return Err(XoError::InsecurePlaintext(format!(
                    "VLESS node '{}' targets non-private host '{}' without TLS/REALITY or VLESS Encryption",
                    node.name, node.server
                )));
            }
            let is_xhttp = matches!(node.spec.transport, XoTransportSpec::XHttp { .. });
            let effective_security = match &node.spec.security {
                XoSecuritySpec::Tls {
                    sni,
                    alpn,
                    fingerprint,
                    skip_cert_verify,
                    ech_config,
                    pin_sha256,
                } if is_xhttp && alpn.is_empty() => XoSecuritySpec::Tls {
                    sni: sni.clone(),
                    alpn: vec!["h2".into(), "http/1.1".into()],
                    fingerprint: fingerprint.clone(),
                    skip_cert_verify: *skip_cert_verify,
                    ech_config: ech_config.clone(),
                    pin_sha256: pin_sha256.clone(),
                },
                other => other.clone(),
            };
            let security: Arc<dyn crate::traits::XoSecurity> =
                Arc::from(build_security(&effective_security)?);
            let mut outbound = XoVlessOutbound::new(
                node.name.clone(),
                endpoint,
                uuid,
                encryption,
                flow.clone(),
                tcp_transport,
                security,
            )?;
            if let XoTransportSpec::XHttp {
                mode,
                path,
                host,
                extra,
            } = &node.spec.transport
            {
                outbound = outbound.with_xhttp(crate::transport::xhttp::XoXHttpConfig {
                    mode: *mode,
                    path: path.clone(),
                    host: host.clone(),
                    extra: extra.clone(),
                    is_reality: matches!(node.spec.security, XoSecuritySpec::Reality { .. }),
                });
            } else if !matches!(node.spec.transport, XoTransportSpec::Tcp) {
                return Err(XoError::FeatureDeferred(format!(
                    "VLESS transport '{}' is not wired yet",
                    node.spec.transport.tag()
                )));
            }
            Ok(Arc::new(outbound))
        }
        XoProtocolSpec::Hysteria2 { .. } => Err(XoError::FeatureDeferred(
            "Hysteria2 outbound lands in Phase 2B".into(),
        )),
        XoProtocolSpec::Http { .. } => Err(XoError::FeatureDeferred(
            "HTTP outbound lands in Phase 2B".into(),
        )),
        // Tier 2 protocols wired in Phase 8A
        XoProtocolSpec::Vmess {
            uuid,
            alter_id,
            security_cipher,
            ..
        } => {
            if matches!(node.spec.security, XoSecuritySpec::None)
                && security_cipher.eq_ignore_ascii_case("none")
                && !is_private_or_loopback_host(&node.server)
            {
                return Err(XoError::InsecurePlaintext(format!(
                    "VMess node '{}' targets non-private host '{}' without encryption",
                    node.name, node.server
                )));
            }
            let security: Arc<dyn crate::traits::XoSecurity> =
                Arc::from(build_security(&node.spec.security)?);
            Ok(Arc::new(XoVmessOutbound::new(
                node.name.clone(),
                endpoint,
                uuid,
                *alter_id,
                security_cipher,
                tcp_transport,
                security,
            )?))
        }
        XoProtocolSpec::Tuic { uuid, password, .. } => Ok(Arc::new(XoTuicOutbound::new(
            node.name.clone(),
            endpoint,
            uuid,
            password.clone(),
        )?)),
        XoProtocolSpec::AnyTls {
            password,
            min_idle_session,
            ..
        } => {
            let security: Arc<dyn crate::traits::XoSecurity> =
                Arc::from(build_security(&node.spec.security)?);
            Ok(Arc::new(XoAnyTlsOutbound::new(
                node.name.clone(),
                endpoint,
                password.clone(),
                min_idle_session.unwrap_or(0),
                tcp_transport,
                security,
            )))
        }
        XoProtocolSpec::WireGuard {
            private_key,
            peer_public_key,
            pre_shared_key,
            local_addresses,
            mtu,
            reserved,
        } => Ok(Arc::new(XoWireGuardOutbound::new(
            node.name.clone(),
            endpoint,
            private_key,
            peer_public_key,
            pre_shared_key.as_deref(),
            local_addresses.clone(),
            *mtu,
            *reserved,
        )?)),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use xo_core::{XoNodeKey, XoProxySpec};

    fn dummy_node(server: &str, protocol: XoProtocolSpec, security: XoSecuritySpec) -> XoProxyNodeIR {
        let spec = XoProxySpec {
            protocol,
            security,
            transport: XoTransportSpec::Tcp,
        };
        let key = XoNodeKey::compute(None, server, 443, &spec, "test");
        XoProxyNodeIR {
            name: "test".into(),
            key,
            server: server.into(),
            port: 443,
            spec,
            dialer_proxy: None,
        }
    }

    #[test]
    fn tier2_protocols_construct_and_legacy_vmess_or_naked_public_refused() {
        use base64::Engine;
        let wg_key = base64::engine::general_purpose::STANDARD.encode([7u8; 32]);
        let ok_cases = [
            (
                XoProtocolSpec::Vmess {
                    uuid: "11111111-1111-4111-8111-111111111111".into(),
                    alter_id: 0,
                    security_cipher: "auto".into(),
                    packet_encoding: None,
                    udp: true,
                },
                XoSecuritySpec::None,
            ),
            (
                XoProtocolSpec::Tuic {
                    uuid: "11111111-1111-4111-8111-111111111111".into(),
                    password: "pw".into(),
                    congestion_controller: None,
                    udp_relay_mode: None,
                    reduce_rtt: false,
                    udp: true,
                },
                XoSecuritySpec::None,
            ),
            (
                XoProtocolSpec::AnyTls {
                    password: "pw".into(),
                    idle_session_check_interval_secs: None,
                    idle_session_timeout_secs: None,
                    min_idle_session: None,
                },
                XoSecuritySpec::None,
            ),
            (
                XoProtocolSpec::WireGuard {
                    private_key: wg_key.clone(),
                    peer_public_key: wg_key,
                    pre_shared_key: None,
                    local_addresses: vec!["10.0.0.2/32".into()],
                    mtu: Some(1420),
                    reserved: Some([1, 2, 3]),
                },
                XoSecuritySpec::Noise,
            ),
        ];
        for (proto, sec) in ok_cases {
            assert!(build_outbound(&dummy_node("example.com", proto, sec)).is_ok());
        }

        // Legacy VMess alterId > 0 explicitly rejected.
        let err_legacy = build_outbound(&dummy_node(
            "example.com",
            XoProtocolSpec::Vmess {
                uuid: "11111111-1111-4111-8111-111111111111".into(),
                alter_id: 4,
                security_cipher: "auto".into(),
                packet_encoding: None,
                udp: true,
            },
            XoSecuritySpec::None,
        ))
        .err()
        .unwrap();
        assert_eq!(err_legacy.code(), "XO_INVALID_CONFIG");

        let err_plain = build_outbound(&dummy_node(
            "public.example.com",
            XoProtocolSpec::Trojan {
                password: "pw".into(),
                udp: true,
            },
            XoSecuritySpec::None,
        ))
        .err()
        .unwrap();
        assert_eq!(err_plain.code(), "XO_INSECURE_PLAINTEXT");
    }
}
