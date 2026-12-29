// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};

use super::{
    eap::Ieee80211EapolEapFrame,
    header::{
        Ieee80211EapolHeaderBuffer, EAPOL_PACKET_TYPE_EAP,
        EAPOL_PACKET_TYPE_KEY, EAPOL_PACKET_TYPE_LOGOFF,
    },
    key::Ieee80211EapolKeyFrame,
    logoff::Ieee80211EapolLogoffFrame,
};

/// An EAPOL PDU (IEEE 802.1X-2020 11.3), from its Protocol Version field
/// on, in the NL80211_ATTR_FRAME of an NL80211_CMD_CONTROL_PORT_FRAME: the
/// frame has no Ethernet or IEEE 802.11 MAC header.
///
/// Other Packet Types, such as EAPOL-Start, EAPOL-Key PDUs of other Key
/// Descriptor Types, and malformed EAPOL-EAP, EAPOL-Key and EAPOL-Logoff
/// PDUs are kept as received in [`Other`](Self::Other) instead of being
/// dropped. Parsing fails only on data shorter than the EAPOL header. The
/// octets after the Packet Body field of an EAPOL-EAP or EAPOL-Key PDU
/// are not kept.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211EapolFrame {
    /// EAPOL-EAP PDU, of Packet Type 0.
    Eap(Ieee80211EapolEapFrame),
    /// EAPOL-Key PDU, of Packet Type 3, with the IEEE 802.11 Key Descriptor.
    Key(Ieee80211EapolKeyFrame),
    /// EAPOL-Logoff PDU, of Packet Type 2.
    Logoff(Ieee80211EapolLogoffFrame),
    /// Any other EAPOL PDU, such as an EAPOL-Start PDU, kept as received.
    Other(Vec<u8>),
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211EapolFrame {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let header = Ieee80211EapolHeaderBuffer::parse(buf)?;
        let typed = match header.packet_type {
            EAPOL_PACKET_TYPE_EAP => {
                Ieee80211EapolEapFrame::parse(buf).ok().map(Self::Eap)
            }
            EAPOL_PACKET_TYPE_KEY => {
                Ieee80211EapolKeyFrame::parse(buf).ok().map(Self::Key)
            }
            EAPOL_PACKET_TYPE_LOGOFF => {
                Ieee80211EapolLogoffFrame::parse(buf).ok().map(Self::Logoff)
            }
            _ => None,
        };
        Ok(typed.unwrap_or_else(|| Self::Other(buf.to_vec())))
    }
}

impl Emitable for Ieee80211EapolFrame {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Eap(frame) => frame.emit_nested(out),
            Self::Key(frame) => frame.emit_nested(out),
            Self::Logoff(frame) => frame.emit_nested(out),
            Self::Other(pdu) => {
                out.extend_from_slice(pdu);
                Ok(())
            }
        }
    }
}
