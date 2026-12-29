// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::IntoBytes;

use super::header::{
    Ieee80211EapolHeaderBuffer, EAPOL_PACKET_TYPE_LOGOFF,
    EAPOL_PROTOCOL_VERSION_2,
};

/// An EAPOL-Logoff PDU (IEEE 802.1X-2020 11.3): an EAPOL header of Packet
/// Type 2 with an empty Packet Body field, sent by a Supplicant to log off.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211EapolLogoffFrame {
    /// Protocol Version field of the EAPOL header: 1 for IEEE 802.1X-2001,
    /// 2 for IEEE 802.1X-2004, 3 for IEEE 802.1X-2010 and later.
    pub protocol_version: u8,
}

impl Ieee80211EapolLogoffFrame {
    /// An EAPOL-Logoff PDU of Protocol Version 2.
    pub fn new() -> Self {
        Self {
            protocol_version: EAPOL_PROTOCOL_VERSION_2,
        }
    }
}

impl Default for Ieee80211EapolLogoffFrame {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211EapolLogoffFrame {
    /// Parse an EAPOL-Logoff PDU.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (header, body) = Ieee80211EapolHeaderBuffer::split(buf.as_ref())?;
        if header.packet_type != EAPOL_PACKET_TYPE_LOGOFF {
            return Err(DecodeError::from(format!(
                "Not an EAPOL-Logoff PDU: Packet Type {}",
                header.packet_type
            )));
        }
        if !body.is_empty() {
            return Err(DecodeError::from(format!(
                "Invalid EAPOL-Logoff PDU: Packet Body has {} octets instead \
                 of none",
                body.len()
            )));
        }
        Ok(Self {
            protocol_version: header.protocol_version,
        })
    }
}

impl Emitable for Ieee80211EapolLogoffFrame {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let header = Ieee80211EapolHeaderBuffer::new(
            self.protocol_version,
            EAPOL_PACKET_TYPE_LOGOFF,
            0,
        )?;
        out.extend_from_slice(header.as_bytes());
        Ok(())
    }
}
