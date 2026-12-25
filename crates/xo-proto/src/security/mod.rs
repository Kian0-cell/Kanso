//! Layer 2 security envelope wrappers (`None`, `Tls`, `Reality` deferred to 2B).

use xo_core::{XoError, XoSecuritySpec};
use xo_tls::{
    XoRealityConfig, XoTlsConnectOptions, XoTlsProfile, connect_reality, connect_tls_fragmented,
};

use crate::traits::{XoBoxFuture, XoSecuredStream, XoSecurity, XoStream};

/// Plaintext passthrough security wrapper (allowed only for loopback/private or inner-encrypted layers).
#[derive(Debug, Default, Clone, Copy)]
pub struct XoPlainSecurity;

impl XoSecurity for XoPlainSecurity {
    fn wrap<'a>(
        &'a self,
        stream: Box<dyn XoStream>,
        _target_sni: &'a str,
    ) -> XoBoxFuture<'a, Result<XoSecuredStream, XoError>> {
        Box::pin(async move {
            Ok(XoSecuredStream {
                stream,
                alpn: None,
                is_tls13: false,
            })
        })
    }
}

/// Standard TLS wrapper backed by `xo-tls` (`rustls` + `aws-lc-rs`).
#[derive(Debug, Clone)]
pub struct XoStandardTlsSecurity {
    /// Default SNI override.
    pub sni_override: Option<String>,
    /// ALPN preference list.
    pub alpn: Vec<String>,
    /// Data-driven browser profile.
    pub profile: XoTlsProfile,
    /// Explicit opt-in certificate verification skip.
    pub skip_cert_verify: bool,
}

impl XoSecurity for XoStandardTlsSecurity {
    fn wrap<'a>(
        &'a self,
        stream: Box<dyn XoStream>,
        target_sni: &'a str,
    ) -> XoBoxFuture<'a, Result<XoSecuredStream, XoError>> {
        let sni = self
            .sni_override
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| target_sni.to_owned());
        let opts = XoTlsConnectOptions {
            sni,
            alpn: self.alpn.clone(),
            profile: self.profile.clone(),
            skip_cert_verify: self.skip_cert_verify,
            ech_config: None,
        };
        Box::pin(async move {
            let secured = connect_tls_fragmented(stream, &opts).await?;
            Ok(XoSecuredStream {
                stream: Box::new(secured.stream),
                alpn: secured.alpn,
                is_tls13: secured.is_tls13,
            })
        })
    }
}

/// XTLS-REALITY TLS 1.3 security wrapper (with `X25519MLKEM768` support).
#[derive(Debug, Clone)]
pub struct XoRealitySecurity {
    /// Parsed REALITY config (`sni`, `server_public_key`, `short_id`, `support_x25519_mlkem768`).
    pub config: XoRealityConfig,
    /// Optional ALPN list override for carrier framing (`["h2"]`, `["http/1.1"]`, etc.).
    pub alpn: Vec<String>,
}

impl XoSecurity for XoRealitySecurity {
    fn wrap<'a>(
        &'a self,
        stream: Box<dyn XoStream>,
        _target_sni: &'a str,
    ) -> XoBoxFuture<'a, Result<XoSecuredStream, XoError>> {
        let cfg = self.config.clone();
        let alpn = self.alpn.clone();
        Box::pin(async move {
            let secured = connect_reality(stream, &cfg, &alpn).await?;
            Ok(XoSecuredStream {
                stream: Box::new(secured.stream),
                alpn: secured.alpn,
                is_tls13: true,
            })
        })
    }
}

/// Build an `XoSecurity` implementation from `XoSecuritySpec`.
pub fn build_security(spec: &XoSecuritySpec) -> Result<Box<dyn XoSecurity>, XoError> {
    match spec {
        XoSecuritySpec::None => Ok(Box::new(XoPlainSecurity)),
        XoSecuritySpec::Tls {
            sni,
            alpn,
            fingerprint,
            skip_cert_verify,
            ..
        } => {
            let profile = fingerprint
                .as_deref()
                .map(XoTlsProfile::by_name)
                .unwrap_or_else(XoTlsProfile::chrome_latest);
            Ok(Box::new(XoStandardTlsSecurity {
                sni_override: sni.clone(),
                alpn: alpn.clone(),
                profile,
                skip_cert_verify: *skip_cert_verify,
            }))
        }
        XoSecuritySpec::Reality {
            sni,
            fingerprint,
            public_key,
            short_id,
            spider_x,
            support_x25519_mlkem768,
        } => {
            let cfg = XoRealityConfig::from_strings(
                sni,
                public_key,
                short_id,
                fingerprint.as_deref(),
                *support_x25519_mlkem768,
                spider_x.clone(),
            )?;
            Ok(Box::new(XoRealitySecurity {
                config: cfg,
                alpn: Vec::new(),
            }))
        }
        XoSecuritySpec::Noise => Err(XoError::ProtocolDeferred("Noise/WireGuard".into())),
    }
}
