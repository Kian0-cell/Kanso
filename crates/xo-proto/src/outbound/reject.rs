//! Reject outbound implementing `REJECT`, `REJECT-DROP`, and synthetic HTTP responses.

use xo_core::{XoBuiltinAction, XoError};

use crate::traits::{XoBoxFuture, XoDialContext, XoOutbound, XoStream, XoUdpRelay};

/// Terminal rejection outbound.
#[derive(Debug, Clone)]
pub struct XoRejectOutbound {
    label: String,
    action: XoBuiltinAction,
}

impl XoRejectOutbound {
    /// Construct a reject outbound for the given action variant.
    #[must_use]
    pub fn new(action: XoBuiltinAction) -> Self {
        Self {
            label: action.as_label().to_owned(),
            action,
        }
    }

    /// Return the configured rejection action.
    #[must_use]
    pub const fn action(&self) -> XoBuiltinAction {
        self.action
    }

    /// Return an optional synthetic HTTP response body for HTTP proxy contexts.
    #[must_use]
    pub const fn synthetic_http_response(&self) -> Option<&'static [u8]> {
        match self.action {
            XoBuiltinAction::Reject200 => Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            XoBuiltinAction::RejectDict => Some(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"),
            XoBuiltinAction::RejectArray => Some(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]"),
            XoBuiltinAction::RejectImg => Some(b"HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: 43\r\nConnection: close\r\n\r\nGIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff!\xf9\x04\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;"),
            _ => None,
        }
    }
}

impl XoOutbound for XoRejectOutbound {
    fn label(&self) -> &str {
        &self.label
    }

    fn dial_tcp<'a>(
        &'a self,
        _ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoStream>, XoError>> {
        let code = self.action.as_label();
        Box::pin(async move {
            Err(XoError::TransportError(format!("rejected by policy ({code})")))
        })
    }

    fn dial_udp<'a>(
        &'a self,
        _ctx: &'a mut XoDialContext,
    ) -> XoBoxFuture<'a, Result<Box<dyn XoUdpRelay>, XoError>> {
        let code = self.action.as_label();
        Box::pin(async move {
            Err(XoError::TransportError(format!("udp rejected by policy ({code})")))
        })
    }
}
