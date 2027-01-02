// SPDX-License-Identifier: MIT

use std::mem::size_of;

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, EncodeErrorKind, Parseable,
    ParseableParametrized,
};
use zerocopy::{
    byteorder::big_endian::{U16, U64},
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
};

use super::header::{
    Ieee80211EapolHeaderBuffer, EAPOL_PACKET_TYPE_KEY, EAPOL_PROTOCOL_VERSION_2,
};

/// Descriptor Type of the IEEE 802.11 Key Descriptor.
const KEY_DESCRIPTOR_TYPE_IEEE80211: u8 = 2;
const KEY_NONCE_LEN: usize = 32;
const KEY_IV_LEN: usize = 16;
const KEY_RSC_LEN: usize = 8;
const KEY_RESERVED_LEN: usize = 8;
/// Size of the Key MIC field for most AKMs (IEEE 802.11-2024 Table 12-11).
const KEY_MIC_LEN_16: usize = 16;
/// Sizes of the Key MIC field of the AKMs using one (IEEE 802.11-2024 Table
/// 12-11), most common first.
const KEY_MIC_LENS: [usize; 3] = [KEY_MIC_LEN_16, 24, 32];
const KEY_DATA_LENGTH_LEN: usize = size_of::<u16>();

/// Key Descriptor Version subfield of the Key Information field.
const KEY_INFO_DESCRIPTOR_VERSION_MASK: u16 = 0b111;
/// Key MIC Present subfield of the Key Information field.
const KEY_INFO_KEY_MIC_PRESENT_MASK: u16 = 1 << 8;
const KEY_DESCRIPTOR_VERSION_AKM_DEFINED: u8 = 0;
const KEY_DESCRIPTOR_VERSION_HMAC_MD5_ARC4: u8 = 1;
const KEY_DESCRIPTOR_VERSION_HMAC_SHA1_AES_KEY_WRAP: u8 = 2;
const KEY_DESCRIPTOR_VERSION_AES_CMAC_AES_KEY_WRAP: u8 = 3;

/// Key Descriptor Version subfield, bits B0 to B2, of the Key Information
/// field of an EAPOL-Key PDU (IEEE 802.11-2024 12.7.2): the MIC and key
/// wrap algorithms of the PDU.
#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211EapolKeyDescriptorVersion {
    /// 0: the algorithms IEEE 802.11-2024 Table 12-11 gives for the
    /// negotiated AKM, such as SAE.
    #[default]
    AkmDefined,
    /// 1: ARC4 encryption with HMAC-MD5, for AKM 00-0F-AC:1 or 00-0F-AC:2
    /// with the TKIP pairwise cipher. Deprecated.
    HmacMd5Arc4,
    /// 2: NIST AES key wrap with HMAC-SHA-1-128, for AKM 00-0F-AC:1 or
    /// 00-0F-AC:2 with a pairwise or group cipher other than TKIP.
    HmacSha1AesKeyWrap,
    /// 3: NIST AES key wrap with AES-128-CMAC, for AKMs 00-0F-AC:3 to
    /// 00-0F-AC:6.
    AesCmacAesKeyWrap,
    /// A reserved value.
    Other(u8),
}

impl From<u8> for Ieee80211EapolKeyDescriptorVersion {
    fn from(d: u8) -> Self {
        match d {
            KEY_DESCRIPTOR_VERSION_AKM_DEFINED => Self::AkmDefined,
            KEY_DESCRIPTOR_VERSION_HMAC_MD5_ARC4 => Self::HmacMd5Arc4,
            KEY_DESCRIPTOR_VERSION_HMAC_SHA1_AES_KEY_WRAP => {
                Self::HmacSha1AesKeyWrap
            }
            KEY_DESCRIPTOR_VERSION_AES_CMAC_AES_KEY_WRAP => {
                Self::AesCmacAesKeyWrap
            }
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211EapolKeyDescriptorVersion> for u8 {
    fn from(v: Ieee80211EapolKeyDescriptorVersion) -> u8 {
        match v {
            Ieee80211EapolKeyDescriptorVersion::AkmDefined => {
                KEY_DESCRIPTOR_VERSION_AKM_DEFINED
            }
            Ieee80211EapolKeyDescriptorVersion::HmacMd5Arc4 => {
                KEY_DESCRIPTOR_VERSION_HMAC_MD5_ARC4
            }
            Ieee80211EapolKeyDescriptorVersion::HmacSha1AesKeyWrap => {
                KEY_DESCRIPTOR_VERSION_HMAC_SHA1_AES_KEY_WRAP
            }
            Ieee80211EapolKeyDescriptorVersion::AesCmacAesKeyWrap => {
                KEY_DESCRIPTOR_VERSION_AES_CMAC_AES_KEY_WRAP
            }
            Ieee80211EapolKeyDescriptorVersion::Other(d) => d,
        }
    }
}

bitflags::bitflags! {
    /// The flag subfields, bits B3 to B15, of the Key Information field of
    /// an EAPOL-Key PDU (IEEE 802.11-2024 12.7.2, Figure 12-36), at their
    /// position in that field.
    #[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct Ieee80211EapolKeyInfoFlags: u16 {
        /// Key Type (B3): set for Pairwise, in the PDUs of a 4-way
        /// handshake deriving a PTK, clear for Group.
        const Pairwise = 1 << 3;
        /// Install (B6): with Key Type Pairwise, the temporal key derived
        /// from the PDU is to be configured into the MAC.
        const Install = 1 << 6;
        /// Key Ack (B7): set in the PDUs of the Authenticator.
        const KeyAck = 1 << 7;
        /// Key MIC Present (B8): the Key MIC field holds a MIC.
        const KeyMicPresent = 1 << 8;
        /// Secure (B9): the Authenticator and the Supplicant share a PTKSA.
        const Secure = 1 << 9;
        /// Error (B10): the Supplicant reports a TKIP MIC failure.
        const Error = 1 << 10;
        /// Request (B11): the Supplicant requests a 4-way or group key
        /// handshake, or reports a TKIP MIC failure.
        const Request = 1 << 11;
        /// Encrypted Key Data (B12): the Key Data field is encrypted.
        const EncryptedKeyData = 1 << 12;
        const _ = !KEY_INFO_DESCRIPTOR_VERSION_MASK;
    }
}

/// The fixed-size fields of the IEEE 802.11 Key Descriptor, from the
/// Descriptor Type field to the Reserved field.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct Ieee80211EapolKeyBuffer {
    descriptor_type: u8,
    key_info: U16,
    key_length: U16,
    replay_counter: U64,
    key_nonce: [u8; KEY_NONCE_LEN],
    key_iv: [u8; KEY_IV_LEN],
    key_rsc: [u8; KEY_RSC_LEN],
    reserved: [u8; KEY_RESERVED_LEN],
}

const EAPOL_KEY_LEN: usize = size_of::<Ieee80211EapolKeyBuffer>();

/// An EAPOL-Key PDU carrying the IEEE 802.11 Key Descriptor (IEEE
/// 802.11-2024 12.7.2, Figure 12-35), from the Protocol Version field of
/// its EAPOL header (IEEE 802.1X-2020 11.3) to the end of its Key Data
/// field. This is the NL80211_ATTR_FRAME of an
/// NL80211_CMD_CONTROL_PORT_FRAME, which carries the peer address and the
/// EtherType in other attributes.
///
/// The Key MIC is computed over the PDU with a zero Key MIC of the size the
/// negotiated AKM gives. To send a PDU, emit it with such a zero
/// [`key_mic`](Self::key_mic), compute the MIC over the emitted octets, set
/// `key_mic` to it and emit the PDU again. To check the Key MIC of a
/// received PDU, compute the MIC over the PDU emitted with a zero `key_mic`:
/// unlike the received octets, it has no padding after the Packet Body
/// field.
///
/// The Key Data field is kept as sent: once decrypted when
/// [`key_info`](Self::key_info) has
/// [`EncryptedKeyData`](Ieee80211EapolKeyInfoFlags::EncryptedKeyData) set,
/// it parses as [`Ieee80211KeyData`](crate::Ieee80211KeyData).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Ieee80211EapolKeyFrame {
    /// Protocol Version field of the EAPOL header: 1 for IEEE 802.1X-2001,
    /// 2 for IEEE 802.1X-2004, 3 for IEEE 802.1X-2010 and later.
    pub protocol_version: u8,
    /// Key Descriptor Version subfield of the Key Information field.
    pub descriptor_version: Ieee80211EapolKeyDescriptorVersion,
    /// The other subfields of the Key Information field.
    pub key_info: Ieee80211EapolKeyInfoFlags,
    /// Key Length field: the length in octets of the temporal key.
    pub key_length: u16,
    /// Key Replay Counter field.
    pub replay_counter: u64,
    /// Key Nonce field: the ANonce or the SNonce.
    pub key_nonce: [u8; KEY_NONCE_LEN],
    /// EAPOL-Key IV field.
    pub key_iv: [u8; KEY_IV_LEN],
    /// RSC field: the receive sequence counter of the GTK, least
    /// significant octet first.
    pub key_rsc: [u8; KEY_RSC_LEN],
    /// Reserved field.
    pub reserved: [u8; KEY_RESERVED_LEN],
    /// Key MIC field, empty for AEAD or 16, 24 or 32 octets for other
    /// AKMs. When Key MIC Present is clear, a nonempty field is all zero.
    pub key_mic: Vec<u8>,
    /// Key Data field, encrypted when [`key_info`](Self::key_info) has
    /// [`EncryptedKeyData`](Ieee80211EapolKeyInfoFlags::EncryptedKeyData)
    /// set.
    pub key_data: Vec<u8>,
}

impl Default for Ieee80211EapolKeyFrame {
    fn default() -> Self {
        Self {
            protocol_version: EAPOL_PROTOCOL_VERSION_2,
            descriptor_version: Ieee80211EapolKeyDescriptorVersion::default(),
            key_info: Ieee80211EapolKeyInfoFlags::empty(),
            key_length: 0,
            replay_counter: 0,
            key_nonce: [0; KEY_NONCE_LEN],
            key_iv: [0; KEY_IV_LEN],
            key_rsc: [0; KEY_RSC_LEN],
            reserved: [0; KEY_RESERVED_LEN],
            key_mic: vec![0; KEY_MIC_LEN_16],
            key_data: Vec::new(),
        }
    }
}

impl Ieee80211EapolKeyFrame {
    /// An EAPOL-Key PDU of Protocol Version 2 with a zero 16-octet Key
    /// MIC, no Key Data and every other field zero.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse an EAPOL-Key PDU whose Key MIC field is `mic_len` octets long,
    /// or infer the size from the Key Data Length when `mic_len` is `None`.
    fn parse_with_mic_len(
        buf: &[u8],
        mic_len: Option<usize>,
    ) -> Result<Self, DecodeError> {
        let (header, body) = Ieee80211EapolHeaderBuffer::split(buf)?;
        if header.packet_type != EAPOL_PACKET_TYPE_KEY {
            return Err(DecodeError::from(format!(
                "Not an EAPOL-Key PDU: Packet Type {}",
                header.packet_type
            )));
        }
        let (key, rest) = Ieee80211EapolKeyBuffer::ref_from_prefix(body)
            .map_err(|_| {
                DecodeError::buffer_too_small(body.len(), EAPOL_KEY_LEN)
            })?;
        if key.descriptor_type != KEY_DESCRIPTOR_TYPE_IEEE80211 {
            return Err(DecodeError::from(format!(
                "Not an IEEE 802.11 Key Descriptor: Descriptor Type {}",
                key.descriptor_type
            )));
        }
        let key_info = key.key_info.get();
        let mic_present = key_info & KEY_INFO_KEY_MIC_PRESENT_MASK != 0;
        let (key_mic, key_data) = match mic_len {
            Some(len) => split_key_mic(rest, len, mic_present)?,
            None => infer_key_mic(rest, mic_present)?,
        };
        Ok(Self {
            protocol_version: header.protocol_version,
            descriptor_version: Ieee80211EapolKeyDescriptorVersion::from(
                (key_info & KEY_INFO_DESCRIPTOR_VERSION_MASK) as u8,
            ),
            key_info: Ieee80211EapolKeyInfoFlags::from_bits_retain(
                key_info & !KEY_INFO_DESCRIPTOR_VERSION_MASK,
            ),
            key_length: key.key_length.get(),
            replay_counter: key.replay_counter.get(),
            key_nonce: key.key_nonce,
            key_iv: key.key_iv,
            key_rsc: key.key_rsc,
            reserved: key.reserved,
            key_mic: key_mic.to_vec(),
            key_data: key_data.to_vec(),
        })
    }

    /// The Key Information field.
    fn key_information(&self) -> Result<u16, EncodeError> {
        let version = u16::from(u8::from(self.descriptor_version));
        if version & !KEY_INFO_DESCRIPTOR_VERSION_MASK != 0 {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "Key Descriptor Version {version} does not fit in the \
                     3-bit Key Descriptor Version subfield"
                ),
            ));
        }
        let flags = self.key_info.bits();
        if flags & KEY_INFO_DESCRIPTOR_VERSION_MASK != 0 {
            return Err(EncodeError::new(
                EncodeErrorKind::InvalidValue,
                format!(
                    "Key Information flags {flags:#06x} overlap the Key \
                     Descriptor Version subfield"
                ),
            ));
        }
        Ok(version | flags)
    }
}

fn check_key_mic(mic: &[u8], present: bool) -> Result<(), &'static str> {
    if mic.is_empty() {
        if present {
            return Err("Missing EAPOL-Key MIC with Key MIC Present set");
        }
    } else if !KEY_MIC_LENS.contains(&mic.len()) {
        return Err("Expected a 16-, 24- or 32-octet EAPOL-Key MIC field");
    } else if !present && mic.iter().any(|&byte| byte != 0) {
        return Err("Nonzero EAPOL-Key MIC with Key MIC Present clear");
    }
    Ok(())
}

fn infer_key_mic(
    buf: &[u8],
    mic_present: bool,
) -> Result<(&[u8], &[u8]), DecodeError> {
    // A zero-filled MIC starts with what also looks like a zero Key Data
    // Length. Do not discard real Key Data as driver padding.
    let mut padded = None;
    let aead = (!mic_present).then_some(0);
    for len in aead.into_iter().chain(KEY_MIC_LENS) {
        if let Ok(fields) = split_key_mic(buf, len, mic_present) {
            if len + KEY_DATA_LENGTH_LEN + fields.1.len() == buf.len() {
                return Ok(fields);
            }
            padded.get_or_insert(fields);
        }
    }
    padded.ok_or_else(|| {
        DecodeError::from("No valid EAPOL-Key MIC and Key Data Length layout")
    })
}

/// Split the octets after the Reserved field of an EAPOL-Key PDU into its
/// Key MIC field of `mic_len` octets and its Key Data field.
fn split_key_mic(
    buf: &[u8],
    mic_len: usize,
    mic_present: bool,
) -> Result<(&[u8], &[u8]), DecodeError> {
    let truncated = || {
        DecodeError::from(format!(
            "Truncated EAPOL-Key PDU: expecting at least {} octets after the \
             Reserved field with a {mic_len}-octet Key MIC, got {}",
            mic_len.saturating_add(KEY_DATA_LENGTH_LEN),
            buf.len()
        ))
    };
    let key_mic = buf.get(..mic_len).ok_or_else(truncated)?;
    check_key_mic(key_mic, mic_present)?;
    let (key_data_length, key_data) = buf[mic_len..]
        .split_first_chunk::<KEY_DATA_LENGTH_LEN>()
        .ok_or_else(truncated)?;
    let key_data_length = usize::from(u16::from_be_bytes(*key_data_length));
    let available = key_data.len();
    if key_data_length > available {
        return Err(DecodeError::from(format!(
            "Key Data Length {key_data_length} of the EAPOL-Key PDU exceeds \
             the {available} octets after a {mic_len}-octet Key MIC"
        )));
    }
    let (key_data, padding) = key_data.split_at(key_data_length);
    if (mic_present && !padding.is_empty()) || padding.iter().any(|&b| b != 0) {
        return Err(DecodeError::from(format!(
            "Key Data Length {key_data_length} of the EAPOL-Key PDU does not \
             match the {available} octets after a {mic_len}-octet Key MIC"
        )));
    }
    Ok((key_mic, key_data))
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211EapolKeyFrame {
    /// Infer the MIC field size from the Key Data Length. With Key MIC
    /// Present clear, try an absent field and zero-filled fields. Prefer an
    /// exact fit to one with trailing driver zero padding. Octets after the
    /// Packet Body are ignored.
    ///
    /// The Key MIC field of a PDU sent with a 24- or 32-octet MIC can pass
    /// that test for a shorter size, which a random Key MIC does up to about
    /// once in 32768 PDUs. Parse with [`ParseableParametrized`] and the size
    /// of the Key MIC field of the negotiated AKM when it is known.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        Self::parse_with_mic_len(buf.as_ref(), None)
    }
}

impl<T: AsRef<[u8]> + ?Sized> ParseableParametrized<T, usize>
    for Ieee80211EapolKeyFrame
{
    /// Parse an EAPOL-Key PDU whose Key MIC field is `mic_len` octets long:
    /// the size IEEE 802.11-2024 Table 12-11 gives for the negotiated AKM,
    /// or 0 with an AEAD cipher. This size applies even when Key MIC Present
    /// is clear. In that case driver zero padding after Key Data is ignored.
    fn parse_with_param(buf: &T, mic_len: usize) -> Result<Self, DecodeError> {
        if mic_len != 0 && !KEY_MIC_LENS.contains(&mic_len) {
            return Err(DecodeError::from(format!(
                "Unsupported EAPOL-Key MIC length {mic_len}: expected 0, 16, \
                 24, or 32 octets"
            )));
        }
        Self::parse_with_mic_len(buf.as_ref(), Some(mic_len))
    }
}

impl Emitable for Ieee80211EapolKeyFrame {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let key_info = self.key_information()?;
        check_key_mic(
            &self.key_mic,
            key_info & KEY_INFO_KEY_MIC_PRESENT_MASK != 0,
        )
        .map_err(|msg| EncodeError::new(EncodeErrorKind::InvalidValue, msg))?;
        let key_data_length =
            u16::try_from(self.key_data.len()).map_err(|_| {
                EncodeError::too_large(format!(
                    "Key Data of {} octets does not fit in its Key Data \
                     Length field",
                    self.key_data.len()
                ))
            })?;
        let header = Ieee80211EapolHeaderBuffer::new(
            self.protocol_version,
            EAPOL_PACKET_TYPE_KEY,
            EAPOL_KEY_LEN
                + self.key_mic.len()
                + KEY_DATA_LENGTH_LEN
                + self.key_data.len(),
        )?;
        let key = Ieee80211EapolKeyBuffer {
            descriptor_type: KEY_DESCRIPTOR_TYPE_IEEE80211,
            key_info: U16::new(key_info),
            key_length: U16::new(self.key_length),
            replay_counter: U64::new(self.replay_counter),
            key_nonce: self.key_nonce,
            key_iv: self.key_iv,
            key_rsc: self.key_rsc,
            reserved: self.reserved,
        };
        out.extend_from_slice(header.as_bytes());
        out.extend_from_slice(key.as_bytes());
        out.extend_from_slice(&self.key_mic);
        out.extend_from_slice(&key_data_length.to_be_bytes());
        out.extend_from_slice(&self.key_data);
        Ok(())
    }
}
