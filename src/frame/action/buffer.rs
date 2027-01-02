// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, EncodeErrorKind,
};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use crate::{
    frame::header::parse_mgmt_frame, Ieee80211FrameTypeMgmt,
    Ieee80211MgmtHeader,
};

/// Fixed fields of an Action frame body, after the MAC header.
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
    let (header, body) = parse_mgmt_frame(data)?;
    if header.subtype != Ieee80211FrameTypeMgmt::Action {
        return Err(DecodeError::from(format!(
            "not a management Action frame: subtype {:?}",
            header.subtype
        )));
    }

    let (raw, body) = Ieee80211ActionFrameBuffer::ref_from_prefix(body)
        .map_err(|_| {
            DecodeError::buffer_too_small(
                body.len(),
                size_of::<Ieee80211ActionFrameBuffer>(),
            )
        })?;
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
) -> Result<(), EncodeError> {
    let raw = Ieee80211ActionFrameBuffer::try_from(fixed)?;
    fixed.header.emit_nested(out)?;
    out.extend_from_slice(raw.as_bytes());
    out.extend_from_slice(body);
    Ok(())
}

impl TryFrom<&Ieee80211ActionFrameFixed> for Ieee80211ActionFrameBuffer {
    type Error = EncodeError;

    fn try_from(
        fixed: &Ieee80211ActionFrameFixed,
    ) -> Result<Self, Self::Error> {
        if fixed.header.subtype != Ieee80211FrameTypeMgmt::Action {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "not a management Action frame: subtype {:?}",
                    fixed.header.subtype
                ),
            ));
        }
        Ok(Self {
            category: fixed.category,
            action: fixed.action,
        })
    }
}
