// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    append_bytes, DecodeError, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorContext, Parseable,
};
use zerocopy::{
    byteorder::little_endian::U16, FromBytes, Immutable, IntoBytes,
    KnownLayout, Unaligned,
};

use super::{
    capability::Ieee80211CapabilityInfo, header::Ieee80211MgmtHeaderBuffer,
};
use crate::{
    element::parse_complete_elements_from, Ieee80211Element,
    Ieee80211FrameTypeMgmt, Ieee80211MgmtHeader, Ieee80211SenderRole,
    Ieee80211StatusCode,
};

/// The MAC header and the fixed fields of the frame body of an Association
/// Response or Reassociation Response frame.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct Ieee80211AssocRespFrameBuffer {
    header: Ieee80211MgmtHeaderBuffer,
    capability: U16,
    status_code: U16,
    aid: U16,
}

/// An IEEE 802.11 Association Response or Reassociation Response
/// management frame (IEEE 802.11-2024 9.3.3.6 `Table 9-65` and 9.3.3.8
/// `Table 9-67`), as delivered in the `NL80211_ATTR_FRAME` of an
/// `NL80211_CMD_ASSOCIATE` event. Both frames share this frame body; the
/// subtype of the MAC header tells them apart.
///
/// The frame body of an S1G STA has no AID field, and is not supported:
/// parsing it takes the first two octets of its first element as the AID
/// field.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211AssocRespFrame {
    /// MAC header, of subtype [`Ieee80211FrameTypeMgmt::AssocResp`] or
    /// [`Ieee80211FrameTypeMgmt::ReassocResp`].
    pub header: Ieee80211MgmtHeader,
    /// Capability Information field.
    pub capability: Ieee80211CapabilityInfo,
    /// Status Code field.
    pub status_code: Ieee80211StatusCode,
    /// AID field as carried in the frame (IEEE 802.11-2024 9.4.1.8): the
    /// AID of a non-DMG STA, 1 to 2007, in its 14 LSBs with its two MSBs
    /// set to 1, or the AID of a DMG STA, 1 to 254, in its 8 LSBs.
    pub aid: u16,
    /// The elements that follow the AID field, starting with the Supported
    /// Rates and BSS Membership Selectors element.
    pub elements: Vec<Ieee80211Element>,
}

impl Ieee80211AssocRespFrame {
    /// Create a frame without elements. It emits only if the subtype of
    /// `header` is [`Ieee80211FrameTypeMgmt::AssocResp`] or
    /// [`Ieee80211FrameTypeMgmt::ReassocResp`].
    pub fn new(
        header: Ieee80211MgmtHeader,
        capability: Ieee80211CapabilityInfo,
        status_code: Ieee80211StatusCode,
        aid: u16,
    ) -> Self {
        Self {
            header,
            capability,
            status_code,
            aid,
            elements: Vec::new(),
        }
    }

    /// Emit the information elements that follow the fixed fields as raw
    /// octets.
    pub fn elements_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        for element in &self.elements {
            element.emit(&mut out)?;
        }
        Ok(out)
    }
}

fn is_assoc_resp(subtype: Ieee80211FrameTypeMgmt) -> bool {
    matches!(
        subtype,
        Ieee80211FrameTypeMgmt::AssocResp | Ieee80211FrameTypeMgmt::ReassocResp
    )
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211AssocRespFrame {
    /// Parse a full Association Response or Reassociation Response frame.
    ///
    /// Fails on a frame of another subtype, or when trailing octets do not
    /// hold a complete element.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let data = buf.as_ref();
        let (raw, rest) = Ieee80211AssocRespFrameBuffer::ref_from_prefix(data)
            .map_err(|_| {
                DecodeError::buffer_too_small(
                    data.len(),
                    size_of::<Ieee80211AssocRespFrameBuffer>(),
                )
            })?;
        let header = Ieee80211MgmtHeader::try_from(&raw.header)?;
        if !is_assoc_resp(header.subtype) {
            return Err(DecodeError::from(format!(
                "not a management (Re)Association Response frame: subtype {:?}",
                header.subtype
            )));
        }
        let mut frame = Self::new(
            header,
            Ieee80211CapabilityInfo::from_bits_retain(raw.capability.get()),
            Ieee80211StatusCode::from(raw.status_code.get()),
            raw.aid.get(),
        );
        frame.elements =
            parse_complete_elements_from(rest, Ieee80211SenderRole::Ap)
                .context("Invalid (Re)Association Response elements")?;
        Ok(frame)
    }
}

impl Emitable for Ieee80211AssocRespFrame {
    /// Fails unless the subtype of the MAC header is
    /// [`Ieee80211FrameTypeMgmt::AssocResp`] or
    /// [`Ieee80211FrameTypeMgmt::ReassocResp`].
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        if !is_assoc_resp(self.header.subtype) {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "not a management (Re)Association Response frame: subtype \
                     {:?}",
                    self.header.subtype
                ),
            ));
        }
        let raw = Ieee80211AssocRespFrameBuffer {
            header: Ieee80211MgmtHeaderBuffer::try_from(&self.header)?,
            capability: U16::new(self.capability.bits()),
            status_code: U16::new(u16::from(self.status_code)),
            aid: U16::new(self.aid),
        };
        append_bytes(out, raw.as_bytes());
        for element in &self.elements {
            element.emit_nested(out)?;
        }
        Ok(())
    }
}
