// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{DecodeError, EmitWriter};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{frame::header::Ieee80211MgmtHeaderBuffer, Ieee80211MgmtHeader};

/// Frame Control type/subtype mask (802.11-2020 §9.2.4.1.3, bits 2-7).
pub(crate) const FRAME_CTRL_TYPE_SUBTYPE_MASK: u16 = 0x00FC;
/// Frame Control type/subtype of a management Action frame.
pub(crate) const FRAME_CTRL_MGMT_ACTION: u16 = 0x00D0;
/// Fixed 26 bytes of a management Action frame: 24-byte MAC header plus the
/// category and action octets.
pub(crate) const ACTION_FRAME_FIXED_LEN: usize =
    size_of::<Ieee80211ActionFrameBuffer>();

/// Raw little-endian wire layout of the fixed part of an Action frame. The
/// remaining Action body is variable length and is kept separately.
#[derive(
    Debug,
    PartialEq,
    Eq,
    Clone,
    FromBytes,
    IntoBytes,
    KnownLayout,
    Immutable,
    Unaligned,
)]
#[repr(C, packed)]
struct Ieee80211ActionFrameBuffer {
    header: Ieee80211MgmtHeaderBuffer,
    category: u8,
    action: u8,
}

/// Decoded fixed fields shared by every IEEE 802.11 Action frame.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) struct Ieee80211ActionFrameFixed {
    pub(crate) header: Ieee80211MgmtHeader,
    pub(crate) category: u8,
    pub(crate) action: u8,
}

/// Parse and validate the fixed part of an IEEE 802.11 Action frame.
pub(crate) fn parse_action_frame(
    data: &[u8],
) -> Result<(Ieee80211ActionFrameFixed, &[u8]), DecodeError> {
    let (raw, body) = Ieee80211ActionFrameBuffer::ref_from_prefix(data)
        .map_err(|_| {
            DecodeError::buffer_too_small(data.len(), ACTION_FRAME_FIXED_LEN)
        })?;

    let header = Ieee80211MgmtHeader::from(&raw.header);
    let frame_control = header.frame_control;
    if frame_control & FRAME_CTRL_TYPE_SUBTYPE_MASK != FRAME_CTRL_MGMT_ACTION {
        return Err(DecodeError::from(format!(
            "not a management Action frame: frame control {frame_control:#06x}"
        )));
    }

    Ok((
        Ieee80211ActionFrameFixed {
            header,
            category: raw.category,
            action: raw.action,
        },
        body,
    ))
}

/// Emit the fixed part plus `body` into `out`.
pub(crate) fn emit_action_frame(
    fixed: &Ieee80211ActionFrameFixed,
    body: &[u8],
    out: &mut EmitWriter<'_>,
) {
    let raw = Ieee80211ActionFrameBuffer::from(fixed);
    out.extend_from_slice(raw.as_bytes());
    out.extend_from_slice(body);
}

impl From<&Ieee80211ActionFrameFixed> for Ieee80211ActionFrameBuffer {
    fn from(fixed: &Ieee80211ActionFrameFixed) -> Self {
        Self {
            header: Ieee80211MgmtHeaderBuffer::from(&fixed.header),
            category: fixed.category,
            action: fixed.action,
        }
    }
}
