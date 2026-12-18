// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, EncodeError, EncodeErrorKind,
};
use zerocopy::{
    byteorder::little_endian::U16, FromBytes, Immutable, IntoBytes,
    KnownLayout, Unaligned,
};

use crate::{
    frame::header::Ieee80211MgmtHeaderBuffer, Ieee80211FrameTypeMgmt,
    Ieee80211MgmtHeader, Ieee80211StatusCode,
};

/// Fixed 30 bytes of a management Authentication frame: 24-byte MAC header
/// plus the Authentication algorithm, transaction sequence number and status
/// code fields.
pub(crate) const AUTH_FRAME_FIXED_LEN: usize =
    size_of::<Ieee80211AuthFrameBuffer>();

/// Raw little-endian wire layout of the fixed part of an Authentication
/// frame. The remaining body is variable length and is kept separately.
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
pub(crate) struct Ieee80211AuthFrameBuffer {
    header: Ieee80211MgmtHeaderBuffer,
    auth_alg: U16,
    transaction: U16,
    status_code: U16,
}

/// Decoded fixed fields shared by every 802.11 Authentication frame.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) struct Ieee80211AuthFrameFixed {
    pub(crate) header: Ieee80211MgmtHeader,
    pub(crate) auth_alg: u16,
    pub(crate) transaction: u16,
    pub(crate) status_code: Ieee80211StatusCode,
}

/// Parse and validate the fixed part of an 802.11 Authentication frame.
///
/// When `expected_alg` is `Some`, the Authentication Algorithm Number must
/// match it exactly.
pub(crate) fn parse_auth_frame(
    data: &[u8],
    expected_alg: Option<u16>,
) -> Result<(Ieee80211AuthFrameFixed, &[u8]), DecodeError> {
    let (raw, payload) = Ieee80211AuthFrameBuffer::ref_from_prefix(data)
        .map_err(|_| {
            DecodeError::buffer_too_small(data.len(), AUTH_FRAME_FIXED_LEN)
        })?;

    let header = Ieee80211MgmtHeader::try_from(&raw.header)?;
    if header.subtype != Ieee80211FrameTypeMgmt::Auth {
        return Err(DecodeError::from(format!(
            "not a management Authentication frame: subtype {:?}",
            header.subtype
        )));
    }

    let auth_alg = raw.auth_alg.get();
    if let Some(expected_alg) = expected_alg {
        if auth_alg != expected_alg {
            return Err(DecodeError::from(format!(
                "unexpected Authentication algorithm {auth_alg}, expected \
                 {expected_alg}"
            )));
        }
    }

    Ok((
        Ieee80211AuthFrameFixed {
            header,
            auth_alg,
            transaction: raw.transaction.get(),
            status_code: Ieee80211StatusCode::from(raw.status_code.get()),
        },
        payload,
    ))
}

/// Emit the fixed part plus `payload` into `out`.
pub(crate) fn emit_auth_frame(
    fixed: &Ieee80211AuthFrameFixed,
    payload: &[u8],
    out: &mut EmitWriter<'_>,
) -> Result<(), EncodeError> {
    let raw = Ieee80211AuthFrameBuffer::try_from(fixed)?;
    out.extend_from_slice(raw.as_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

impl TryFrom<&Ieee80211AuthFrameFixed> for Ieee80211AuthFrameBuffer {
    type Error = EncodeError;

    fn try_from(fixed: &Ieee80211AuthFrameFixed) -> Result<Self, Self::Error> {
        if fixed.header.subtype != Ieee80211FrameTypeMgmt::Auth {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "not a management Authentication frame: subtype {:?}",
                    fixed.header.subtype
                ),
            ));
        }
        Ok(Self {
            header: Ieee80211MgmtHeaderBuffer::try_from(&fixed.header)?,
            auth_alg: U16::new(fixed.auth_alg),
            transaction: U16::new(fixed.transaction),
            status_code: U16::new(u16::from(fixed.status_code)),
        })
    }
}
