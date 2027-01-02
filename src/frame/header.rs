// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, EncodeErrorKind, Parseable,
};
use zerocopy::{
    byteorder::little_endian::U16, FromBytes, Immutable, IntoBytes,
    KnownLayout, Unaligned,
};

use super::Ieee80211FrameTypeMgmt;

const MGMT_HEADER_LEN: usize = size_of::<Ieee80211MgmtHeaderBuffer>();

/// Protocol Version and Type subfields of the Frame Control field.
const FRAME_CTRL_VERSION_TYPE_MASK: u16 = 0x000F;
/// Protocol Version 0 and Type 0 (Management).
const FRAME_CTRL_PV0_MGMT: u16 = 0x0000;
/// Subtype subfield of the Frame Control field.
const FRAME_CTRL_SUBTYPE_MASK: u16 = 0x00F0;
const FRAME_CTRL_FLAGS_SHIFT: u16 = 8;

bitflags::bitflags! {
    /// The flag subfields, bits B8 to B15, of the Frame Control field of a
    /// management frame (IEEE Std 802.11-2024 §9.2.4.1.1, Figure 9-3).
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct Ieee80211FrameControlFlags: u8 {
        /// To DS (B8).
        const ToDs = 1 << 0;
        /// From DS (B9).
        const FromDs = 1 << 1;
        /// More Fragments (B10).
        const MoreFragments = 1 << 2;
        /// Retry (B11).
        const Retry = 1 << 3;
        /// Power Management (B12).
        const PowerManagement = 1 << 4;
        /// More Data (B13).
        const MoreData = 1 << 5;
        /// Protected Frame (B14).
        const ProtectedFrame = 1 << 6;
        /// +HTC (B15): an HT Control field follows the MAC header.
        const Htc = 1 << 7;
        const _ = !0;
    }
}

/// Raw little-endian wire layout of the MAC header of a management frame.
#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    Copy,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
pub(crate) struct Ieee80211MgmtHeaderBuffer {
    frame_control: U16,
    duration: U16,
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    seq_ctrl: U16,
}

/// The MAC header fields present in every IEEE 802.11 management frame
/// (IEEE Std 802.11-2024 §9.3.3.1, Figure 9-128). The HT Control field that
/// follows them when [`Ieee80211FrameControlFlags::Htc`] is set is not
/// modelled: mac80211 strips it from received frames, and cfg80211 refuses
/// to transmit a management frame with +HTC set.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211MgmtHeader {
    /// Subtype subfield of the Frame Control field.
    pub subtype: Ieee80211FrameTypeMgmt,
    /// Flag subfields of the Frame Control field.
    pub flags: Ieee80211FrameControlFlags,
    /// Duration.
    pub duration: u16,
    /// Address 1 (DA).
    pub da: [u8; 6],
    /// Address 2 (SA).
    pub sa: [u8; 6],
    /// Address 3 (BSSID).
    pub bssid: [u8; 6],
    /// Sequence Control.
    pub seq_ctrl: u16,
}

impl Ieee80211MgmtHeader {
    /// Create the MAC header of a management frame of the given subtype,
    /// with no Frame Control flag set and a zero Duration and Sequence
    /// Control.
    pub fn new(
        subtype: Ieee80211FrameTypeMgmt,
        da: [u8; 6],
        sa: [u8; 6],
        bssid: [u8; 6],
    ) -> Self {
        Self {
            subtype,
            flags: Ieee80211FrameControlFlags::empty(),
            duration: 0,
            da,
            sa,
            bssid,
            seq_ctrl: 0,
        }
    }

    /// The individual STA opposite the BSSID in an infrastructure BSS.
    /// Group-addressed frames and frames without a unique peer return `None`.
    pub fn sta_mac(&self) -> Option<[u8; 6]> {
        if self.bssid[0] & 1 != 0 || self.da == self.sa {
            return None;
        }
        let sta = if self.da == self.bssid {
            self.sa
        } else if self.sa == self.bssid {
            self.da
        } else {
            return None;
        };
        (sta[0] & 1 == 0).then_some(sta)
    }
}

impl TryFrom<&Ieee80211MgmtHeaderBuffer> for Ieee80211MgmtHeader {
    type Error = DecodeError;

    fn try_from(raw: &Ieee80211MgmtHeaderBuffer) -> Result<Self, Self::Error> {
        let frame_control = raw.frame_control.get();
        if frame_control & FRAME_CTRL_VERSION_TYPE_MASK != FRAME_CTRL_PV0_MGMT {
            return Err(DecodeError::from(format!(
                "not a management frame: frame control {frame_control:#06x}"
            )));
        }
        Ok(Self {
            subtype: Ieee80211FrameTypeMgmt::from(
                frame_control & FRAME_CTRL_SUBTYPE_MASK,
            ),
            flags: Ieee80211FrameControlFlags::from_bits_retain(
                (frame_control >> FRAME_CTRL_FLAGS_SHIFT) as u8,
            ),
            duration: raw.duration.get(),
            da: raw.da,
            sa: raw.sa,
            bssid: raw.bssid,
            seq_ctrl: raw.seq_ctrl.get(),
        })
    }
}

impl TryFrom<&Ieee80211MgmtHeader> for Ieee80211MgmtHeaderBuffer {
    type Error = EncodeError;

    fn try_from(header: &Ieee80211MgmtHeader) -> Result<Self, Self::Error> {
        let subtype = u16::from(header.subtype);
        if subtype & !FRAME_CTRL_SUBTYPE_MASK != 0 {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!("invalid management frame subtype {subtype:#06x}"),
            ));
        }
        let flags = u16::from(header.flags.bits()) << FRAME_CTRL_FLAGS_SHIFT;
        Ok(Self {
            frame_control: U16::new(FRAME_CTRL_PV0_MGMT | subtype | flags),
            duration: U16::new(header.duration),
            da: header.da,
            sa: header.sa,
            bssid: header.bssid,
            seq_ctrl: U16::new(header.seq_ctrl),
        })
    }
}

/// Parse the MAC header of a management frame, returning it together with
/// the frame body that follows.
pub(crate) fn parse_mgmt_frame(
    data: &[u8],
) -> Result<(Ieee80211MgmtHeader, &[u8]), DecodeError> {
    let (raw, body) = Ieee80211MgmtHeaderBuffer::ref_from_prefix(data)
        .map_err(|_| {
            DecodeError::buffer_too_small(data.len(), MGMT_HEADER_LEN)
        })?;
    Ok((Ieee80211MgmtHeader::try_from(raw)?, body))
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211MgmtHeader {
    /// Parse the MAC header at the start of a management frame, whatever
    /// its subtype.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (header, _) = parse_mgmt_frame(buf.as_ref())?;
        Ok(header)
    }
}

impl Emitable for Ieee80211MgmtHeader {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = Ieee80211MgmtHeaderBuffer::try_from(self)?;
        out.extend_from_slice(raw.as_bytes());
        Ok(())
    }
}
