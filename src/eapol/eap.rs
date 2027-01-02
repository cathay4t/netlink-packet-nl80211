// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::IntoBytes;

use super::header::{
    Ieee80211EapolHeaderBuffer, EAPOL_PACKET_TYPE_EAP, EAPOL_PROTOCOL_VERSION_2,
};

/// An EAPOL-EAP PDU (IEEE 802.1X-2020 11.3), from its Protocol Version
/// field to the end of its Packet Body field: an EAP packet (IETF RFC 3748)
/// in the NL80211_ATTR_FRAME of an NL80211_CMD_CONTROL_PORT_FRAME.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211EapolEapFrame {
    /// Protocol Version field of the EAPOL header: 1 for IEEE 802.1X-2001,
    /// 2 for IEEE 802.1X-2004, 3 for IEEE 802.1X-2010 and later.
    /// Unknown versions are retained.
    pub protocol_version: u8,
    /// Opaque EAP packet. The EAP consumer, not this EAPOL codec, is
    /// responsible for checking its Code and inner Length fields.
    pub payload: Vec<u8>,
}

impl Ieee80211EapolEapFrame {
    /// An EAPOL-EAP PDU of Protocol Version 2 carrying the EAP packet
    /// `payload`.
    pub fn new(payload: Vec<u8>) -> Self {
        Self {
            protocol_version: EAPOL_PROTOCOL_VERSION_2,
            payload,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211EapolEapFrame {
    /// Check the EAPOL Packet Type and Packet Body Length. Octets after
    /// the declared body are ignored.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (header, body) = Ieee80211EapolHeaderBuffer::split(buf.as_ref())?;
        if header.packet_type != EAPOL_PACKET_TYPE_EAP {
            return Err(DecodeError::from(format!(
                "Not an EAPOL-EAP PDU: Packet Type {}",
                header.packet_type
            )));
        }
        Ok(Self {
            protocol_version: header.protocol_version,
            payload: body.to_vec(),
        })
    }
}

impl Emitable for Ieee80211EapolEapFrame {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let header = Ieee80211EapolHeaderBuffer::new(
            self.protocol_version,
            EAPOL_PACKET_TYPE_EAP,
            self.payload.len(),
        )?;
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(&self.payload);
        Ok(())
    }
}
