// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{DecodeError, EncodeError};
use zerocopy::{
    byteorder::big_endian::U16, FromBytes, Immutable, IntoBytes, KnownLayout,
    Unaligned,
};

/// Protocol Version of IEEE 802.1X-2004, the default of hostapd.
pub(super) const EAPOL_PROTOCOL_VERSION_2: u8 = 2;
/// Packet Type of an EAPOL-EAP PDU.
pub(super) const EAPOL_PACKET_TYPE_EAP: u8 = 0;
/// Packet Type of an EAPOL-Logoff PDU.
pub(super) const EAPOL_PACKET_TYPE_LOGOFF: u8 = 2;
/// Packet Type of an EAPOL-Key PDU.
pub(super) const EAPOL_PACKET_TYPE_KEY: u8 = 3;

/// The Protocol Version, Packet Type and Packet Body Length fields that
/// start every EAPOL PDU (IEEE 802.1X-2020 11.3).
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
pub(super) struct Ieee80211EapolHeaderBuffer {
    pub(super) protocol_version: u8,
    pub(super) packet_type: u8,
    body_length: U16,
}

impl Ieee80211EapolHeaderBuffer {
    const LEN: usize = size_of::<Self>();

    /// The header of an EAPOL PDU whose Packet Body field is `body_length`
    /// octets long.
    pub(super) fn new(
        protocol_version: u8,
        packet_type: u8,
        body_length: usize,
    ) -> Result<Self, EncodeError> {
        let body_length = u16::try_from(body_length).map_err(|_| {
            EncodeError::too_large(format!(
                "EAPOL Packet Body of {body_length} octets does not fit in \
                 its Packet Body Length field"
            ))
        })?;
        Ok(Self {
            protocol_version,
            packet_type,
            body_length: U16::new(body_length),
        })
    }

    /// The header at the start of an EAPOL PDU.
    pub(super) fn parse(buf: &[u8]) -> Result<&Self, DecodeError> {
        Self::ref_from_prefix(buf)
            .map(|(header, _)| header)
            .map_err(|_| DecodeError::buffer_too_small(buf.len(), Self::LEN))
    }

    /// Split an EAPOL PDU into its header and its Packet Body field. The
    /// octets after the Packet Body field are not part of the PDU.
    pub(super) fn split(buf: &[u8]) -> Result<(&Self, &[u8]), DecodeError> {
        let header = Self::parse(buf)?;
        let rest = &buf[Self::LEN..];
        let body_length = usize::from(header.body_length.get());
        let body = rest.get(..body_length).ok_or_else(|| {
            DecodeError::from(format!(
                "Truncated EAPOL PDU: Packet Body Length {body_length}, got \
                 {} octets of Packet Body",
                rest.len()
            ))
        })?;
        Ok((header, body))
    }
}
