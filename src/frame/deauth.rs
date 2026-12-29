// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, EncodeErrorKind,
    ErrorContext, Parseable,
};

use super::header::parse_mgmt_frame;
use crate::{
    bytes::append_u16_le, element::parse_complete_elements, Ieee80211Element,
    Ieee80211FrameTypeMgmt, Ieee80211MgmtHeader, Ieee80211ReasonCode,
};

/// A Deauthentication management frame (IEEE 802.11-2024 9.3.3.12,
/// `Table 9-72`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211DeauthFrame {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Reason Code field.
    pub reason_code: Ieee80211ReasonCode,
    /// Elements following the Reason Code field.
    pub elements: Vec<Ieee80211Element>,
}

impl Ieee80211DeauthFrame {
    /// Create a Deauthentication frame without elements.
    pub fn new(
        header: Ieee80211MgmtHeader,
        reason_code: Ieee80211ReasonCode,
    ) -> Self {
        Self {
            header,
            reason_code,
            elements: Vec::new(),
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211DeauthFrame {
    /// Parse a full Deauthentication management frame.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let data = buf.as_ref();
        let (header, body) = parse_mgmt_frame(data)?;
        if header.subtype != Ieee80211FrameTypeMgmt::Deauth {
            return Err(DecodeError::from(format!(
                "not a Deauthentication frame: subtype {:?}",
                header.subtype
            )));
        }
        let [reason0, reason1, rest @ ..] = body else {
            return Err(DecodeError::buffer_too_small(body.len(), 2));
        };
        let reason_code = u16::from_le_bytes([*reason0, *reason1]).into();
        let mut frame = Self::new(header, reason_code);
        frame.elements = parse_complete_elements(rest)
            .context("Invalid Deauthentication frame elements")?;
        Ok(frame)
    }
}

impl Emitable for Ieee80211DeauthFrame {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if self.header.subtype != Ieee80211FrameTypeMgmt::Deauth {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "not a Deauthentication frame: subtype {:?}",
                    self.header.subtype
                ),
            ));
        }
        self.header.emit_nested(out)?;
        append_u16_le(out, u16::from(self.reason_code));
        for element in &self.elements {
            element.emit_nested(out)?;
        }
        Ok(())
    }
}
