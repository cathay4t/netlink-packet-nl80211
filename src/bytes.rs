// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, EmitSink};

pub(crate) fn append_u16<S: EmitSink + ?Sized>(out: &mut S, value: u16) {
    out.append_bytes(&value.to_ne_bytes());
}

pub(crate) fn append_u16_le<S: EmitSink + ?Sized>(out: &mut S, value: u16) {
    out.append_bytes(&value.to_le_bytes());
}

pub(crate) fn append_u32<S: EmitSink + ?Sized>(out: &mut S, value: u32) {
    out.append_bytes(&value.to_ne_bytes());
}

pub(crate) fn append_u32_le<S: EmitSink + ?Sized>(out: &mut S, value: u32) {
    out.append_bytes(&value.to_le_bytes());
}

pub(crate) fn append_u32_be<S: EmitSink + ?Sized>(out: &mut S, value: u32) {
    out.append_bytes(&value.to_be_bytes());
}

/// The `pos` is index from bit 0.
pub(crate) fn get_bit(data: &[u8], pos: usize) -> bool {
    let index: usize = pos / 8;
    let bit_pos: usize = pos % 8;
    if data.len() < index {
        panic!("BUG: get_bit(): out of index: got data {data:?} pos {pos}");
    }
    (data[index] & 1u8 << bit_pos) >= 1
}

/// The `start` is index from bit 0.
pub(crate) fn get_bits_as_u8(data: &[u8], start: usize, end: usize) -> u8 {
    if (end - start) >= 8 {
        panic!(
            "BUG: get_bits_as_u8(): more than 8 bits defined by \
             start({start}) and end({end})"
        );
    }

    let mut ret = 0u8;
    for pos in start..(end + 1) {
        if get_bit(data, pos) {
            ret |= 1 << (pos - start);
        }
    }
    ret
}

pub(crate) fn parse_u16_le(payload: &[u8]) -> Result<u16, DecodeError> {
    if payload.len() < 2 {
        return Err(format!("Invalid payload for u16: {payload:?}").into());
    }
    Ok(u16::from_le_bytes([payload[0], payload[1]]))
}

/// Returns the first `N` octets of `payload`, or an error naming `field`
/// when `payload` is shorter.
pub(crate) fn parse_array<const N: usize>(
    payload: &[u8],
    field: &str,
) -> Result<[u8; N], DecodeError> {
    payload.first_chunk().copied().ok_or_else(|| {
        format!("Invalid {field}, expecting {N} octets, but got {payload:?}")
            .into()
    })
}
