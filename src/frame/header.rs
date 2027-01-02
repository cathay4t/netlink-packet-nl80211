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
const HT_CONTROL_LEN: usize = 4;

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
        /// +HTC (B15): the MAC header includes an HT Control field.
        const Htc = 1 << 7;
        const _ = !0;
    }
}

/// Fixed part of the MAC header of a management frame.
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
struct Ieee80211MgmtHeaderBuffer {
    frame_control: U16,
    duration: U16,
    da: [u8; 6],
    sa: [u8; 6],
    bssid: [u8; 6],
    seq_ctrl: U16,
}

/// The MAC header of an IEEE 802.11 management frame (IEEE Std 802.11-2024
/// §9.3.3.1, Figure 9-128): 24 octets, or 28 with HT Control.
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
    /// HT Control in wire order, present exactly when
    /// [`Ieee80211FrameControlFlags::Htc`] is set.
    pub ht_control: Option<[u8; HT_CONTROL_LEN]>,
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
            ht_control: None,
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

impl TryFrom<&Ieee80211MgmtHeader> for Ieee80211MgmtHeaderBuffer {
    type Error = EncodeError;

    fn try_from(header: &Ieee80211MgmtHeader) -> Result<Self, Self::Error> {
        if header.flags.contains(Ieee80211FrameControlFlags::Htc)
            != header.ht_control.is_some()
        {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                "+HTC flag does not match the presence of HT Control",
            ));
        }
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
    let frame_control = raw.frame_control.get();
    if frame_control & FRAME_CTRL_VERSION_TYPE_MASK != FRAME_CTRL_PV0_MGMT {
        return Err(DecodeError::from(format!(
            "not a management frame: frame control {frame_control:#06x}"
        )));
    }
    let flags = Ieee80211FrameControlFlags::from_bits_retain(
        (frame_control >> FRAME_CTRL_FLAGS_SHIFT) as u8,
    );
    let (ht_control, body) = if flags.contains(Ieee80211FrameControlFlags::Htc)
    {
        let (control, body) =
            body.split_first_chunk::<HT_CONTROL_LEN>().ok_or_else(|| {
                DecodeError::buffer_too_small(
                    data.len(),
                    MGMT_HEADER_LEN + HT_CONTROL_LEN,
                )
            })?;
        (Some(*control), body)
    } else {
        (None, body)
    };
    let header = Ieee80211MgmtHeader {
        subtype: Ieee80211FrameTypeMgmt::from(
            frame_control & FRAME_CTRL_SUBTYPE_MASK,
        ),
        flags,
        duration: raw.duration.get(),
        da: raw.da,
        sa: raw.sa,
        bssid: raw.bssid,
        seq_ctrl: raw.seq_ctrl.get(),
        ht_control,
    };
    Ok((header, body))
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
        if let Some(control) = &self.ht_control {
            out.extend_from_slice(control);
        }
        Ok(())
    }
}
