// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, Parseable,
};
use zerocopy::{
    byteorder::little_endian::U16, FromBytes, Immutable, IntoBytes,
    KnownLayout, Unaligned,
};

use super::Ieee80211FrameTypeMgmt;

const MGMT_HEADER_LEN: usize = size_of::<Ieee80211MgmtHeaderBuffer>();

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
/// follows them when the +HTC subfield of the Frame Control field is set is
/// not modelled: mac80211 strips it from received frames, and cfg80211
/// refuses to transmit a management frame with +HTC set.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211MgmtHeader {
    /// Frame Control.
    pub frame_control: u16,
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
            frame_control: u16::from(subtype),
            duration: 0,
            da,
            sa,
            bssid,
            seq_ctrl: 0,
        }
    }

    /// The STA MAC address in an infrastructure BSS: the source address of
    /// a frame sent to the BSSID, the destination address otherwise.
    pub fn sta_mac(&self) -> [u8; 6] {
        if self.da == self.bssid {
            self.sa
        } else {
            self.da
        }
    }
}

impl From<&Ieee80211MgmtHeaderBuffer> for Ieee80211MgmtHeader {
    fn from(raw: &Ieee80211MgmtHeaderBuffer) -> Self {
        Self {
            frame_control: raw.frame_control.get(),
            duration: raw.duration.get(),
            da: raw.da,
            sa: raw.sa,
            bssid: raw.bssid,
            seq_ctrl: raw.seq_ctrl.get(),
        }
    }
}

impl From<&Ieee80211MgmtHeader> for Ieee80211MgmtHeaderBuffer {
    fn from(header: &Ieee80211MgmtHeader) -> Self {
        Self {
            frame_control: U16::new(header.frame_control),
            duration: U16::new(header.duration),
            da: header.da,
            sa: header.sa,
            bssid: header.bssid,
            seq_ctrl: U16::new(header.seq_ctrl),
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211MgmtHeader {
    /// Parse the MAC header at the start of a management frame, whatever
    /// its subtype.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let data = buf.as_ref();
        let (raw, _) = Ieee80211MgmtHeaderBuffer::ref_from_prefix(data)
            .map_err(|_| {
                DecodeError::buffer_too_small(data.len(), MGMT_HEADER_LEN)
            })?;
        Ok(Self::from(raw))
    }
}

impl Emitable for Ieee80211MgmtHeader {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        out.extend_from_slice(Ieee80211MgmtHeaderBuffer::from(self).as_bytes());
        Ok(())
    }
}
