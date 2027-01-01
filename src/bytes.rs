// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_u32, DecodeError, EmitSink, EmitWriter, Emitable, EncodeError, Nla,
    NlasIterator, NLA_TYPE_MASK,
};

pub(crate) fn append_u16_le<S: EmitSink + ?Sized>(out: &mut S, value: u16) {
    out.append_bytes(&value.to_le_bytes());
}

pub(crate) fn append_u32_le<S: EmitSink + ?Sized>(out: &mut S, value: u32) {
    out.append_bytes(&value.to_le_bytes());
}

/// The `pos` is index from bit 0.
pub(crate) fn get_bit(data: &[u8], pos: usize) -> bool {
    let index: usize = pos / 8;
    let bit_pos: usize = pos % 8;
    if data.len() <= index {
        panic!("BUG: get_bit(): out of index: got data {data:?} pos {pos}");
    }
    (data[index] & 1u8 << bit_pos) >= 1
}

/// The `start` is index from bit 0.
pub(crate) fn get_bits_as_u8(data: &[u8], start: usize, end: usize) -> u8 {
    if end < start || end - start >= 8 {
        panic!(
            "BUG: get_bits_as_u8(): invalid bit range defined by \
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

/// Value of an entry of an indexed array, see [`emit_indexed_array`].
pub(crate) trait IndexedEntry {
    fn emit_entry(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError>;
}

impl<T: Nla> IndexedEntry for [T] {
    fn emit_entry(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.emit_nested(out)
    }
}

impl IndexedEntry for u32 {
    fn emit_entry(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u32(out, *self);
        Ok(())
    }
}

impl<const N: usize> IndexedEntry for [u8; N] {
    fn emit_entry(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        out.extend_from_slice(self);
        Ok(())
    }
}

struct IndexedNla<'a, V: ?Sized> {
    kind: u16,
    value: &'a V,
}

impl<V: IndexedEntry + ?Sized> Nla for IndexedNla<'_, V> {
    fn kind(&self) -> u16 {
        self.kind
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.value.emit_entry(out)
    }
}

/// Emits `entries` as an indexed array: each entry is an attribute whose
/// type is its position in the array, counted from `first`, ORed with
/// `flags`.
pub(crate) fn emit_indexed_array<'a, V: IndexedEntry + ?Sized + 'a>(
    out: &mut EmitWriter<'_>,
    entries: impl IntoIterator<Item = &'a V>,
    first: u16,
    flags: u16,
) -> Result<(), EncodeError> {
    for (i, value) in entries.into_iter().enumerate() {
        let index = u16::try_from(i)
            .ok()
            .and_then(|i| i.checked_add(first))
            .filter(|i| *i <= NLA_TYPE_MASK)
            .ok_or_else(|| {
                EncodeError::too_large("too many entries in an indexed array")
            })?;
        IndexedNla {
            kind: index | flags,
            value,
        }
        .emit_nested(out)?;
    }
    Ok(())
}

/// Parses the entry values of an indexed array, see [`emit_indexed_array`].
/// The entry numbers are not kept.
pub(crate) fn parse_indexed_array<T>(
    payload: &[u8],
    parse: impl Fn(&[u8]) -> Result<T, DecodeError>,
) -> Result<Vec<T>, DecodeError> {
    NlasIterator::new(payload)?
        .map(|nla| parse(nla.value()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{get_bit, get_bits_as_u8};

    #[test]
    fn get_bit_reads_last_bit() {
        assert!(get_bit(&[0x80], 7));
        assert!(!get_bit(&[0x7f], 7));
    }

    #[test]
    #[should_panic(expected = "BUG: get_bit(): out of index")]
    fn get_bit_rejects_index_equal_to_length() {
        let _ = get_bit(&[0xff], 8);
    }

    #[test]
    #[should_panic(expected = "BUG: get_bit(): out of index")]
    fn get_bit_rejects_empty_data() {
        let _ = get_bit(&[], 0);
    }

    #[test]
    fn get_bits_as_u8_extracts_inclusive_range() {
        assert_eq!(get_bits_as_u8(&[0b1011_0100], 2, 5), 0b1101);
    }

    #[test]
    #[should_panic(expected = "BUG: get_bits_as_u8(): invalid bit range")]
    fn get_bits_as_u8_rejects_reversed_range() {
        let _ = get_bits_as_u8(&[0xff], 4, 2);
    }

    #[test]
    #[should_panic(expected = "BUG: get_bits_as_u8(): invalid bit range")]
    fn get_bits_as_u8_rejects_more_than_eight_bits() {
        let _ = get_bits_as_u8(&[0xff, 0xff], 0, 8);
    }
}
