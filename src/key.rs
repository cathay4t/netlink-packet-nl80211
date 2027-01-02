// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    append_bytes, append_u32, append_u8, parse_u32, parse_u8, DecodeError,
    DefaultNla, EmitWriter, Emitable, EncodeError, ErrorContext, Nla,
    NlaBuffer, Parseable,
};

const NL80211_KEYTYPE_GROUP: u32 = 0;
const NL80211_KEYTYPE_PAIRWISE: u32 = 1;
const NL80211_KEYTYPE_PEERKEY: u32 = 2;
const NL80211_KEYTYPE_CIGTK: u32 = 3;

/// Key type, used as the `NL80211_KEY_TYPE` sub-attribute.
///
/// Mirrors the kernel `enum nl80211_key_type`.
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum Nl80211KeyType {
    /// Group (broadcast/multicast) key.
    #[default]
    Group,
    /// Pairwise (unicast) key.
    Pairwise,
    /// PeerKey for Direct Link Setup (DLS).
    PeerKey,
    /// Control Integrity Group Temporal Key.
    Cigtk,
    /// Any other / kernel-version-specific value.
    Other(u32),
}

impl From<u32> for Nl80211KeyType {
    fn from(d: u32) -> Self {
        match d {
            NL80211_KEYTYPE_GROUP => Self::Group,
            NL80211_KEYTYPE_PAIRWISE => Self::Pairwise,
            NL80211_KEYTYPE_PEERKEY => Self::PeerKey,
            NL80211_KEYTYPE_CIGTK => Self::Cigtk,
            _ => Self::Other(d),
        }
    }
}

impl From<Nl80211KeyType> for u32 {
    fn from(v: Nl80211KeyType) -> u32 {
        match v {
            Nl80211KeyType::Group => NL80211_KEYTYPE_GROUP,
            Nl80211KeyType::Pairwise => NL80211_KEYTYPE_PAIRWISE,
            Nl80211KeyType::PeerKey => NL80211_KEYTYPE_PEERKEY,
            Nl80211KeyType::Cigtk => NL80211_KEYTYPE_CIGTK,
            Nl80211KeyType::Other(d) => d,
        }
    }
}

const NL80211_KEY_DATA: u16 = 1;
const NL80211_KEY_IDX: u16 = 2;
const NL80211_KEY_CIPHER: u16 = 3;
const NL80211_KEY_SEQ: u16 = 4;
const NL80211_KEY_DEFAULT: u16 = 5;
const NL80211_KEY_DEFAULT_MGMT: u16 = 6;
const NL80211_KEY_TYPE: u16 = 7;
const NL80211_KEY_DEFAULT_TYPES: u16 = 8;
const NL80211_KEY_MODE: u16 = 9;
const NL80211_KEY_DEFAULT_BEACON: u16 = 10;

const NL80211_KEY_DEFAULT_TYPE_UNICAST: u8 = 1;
const NL80211_KEY_DEFAULT_TYPE_MULTICAST: u8 = 2;

/// Key default type, used as a sub-attribute within
/// `NL80211_KEY_DEFAULT_TYPES`.
///
/// Mirrors the kernel `enum nl80211_key_default_types`.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Nl80211KeyDefaultType {
    /// Key should be used as default unicast key.
    Unicast,
    /// Key should be used as default multicast key.
    Multicast,
    /// Any other / kernel-version-specific value.
    Other(u8),
}

impl From<u8> for Nl80211KeyDefaultType {
    fn from(d: u8) -> Self {
        match d {
            NL80211_KEY_DEFAULT_TYPE_UNICAST => Self::Unicast,
            NL80211_KEY_DEFAULT_TYPE_MULTICAST => Self::Multicast,
            _ => Self::Other(d),
        }
    }
}

impl From<Nl80211KeyDefaultType> for u8 {
    fn from(v: Nl80211KeyDefaultType) -> u8 {
        match v {
            Nl80211KeyDefaultType::Unicast => NL80211_KEY_DEFAULT_TYPE_UNICAST,
            Nl80211KeyDefaultType::Multicast => {
                NL80211_KEY_DEFAULT_TYPE_MULTICAST
            }
            Nl80211KeyDefaultType::Other(d) => d,
        }
    }
}

impl Nla for Nl80211KeyDefaultType {
    fn kind(&self) -> u16 {
        u8::from(*self) as u16
    }

    fn emit_value(&self, _out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211KeyDefaultType {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let kind = buf.kind_bare();
        let kind = u8::try_from(kind).map_err(|_| {
            DecodeError::from(format!(
                "Invalid NL80211_KEY_DEFAULT_TYPES entry {kind}: does not fit \
                 in a u8"
            ))
        })?;
        Ok(Nl80211KeyDefaultType::from(kind))
    }
}

/// Key sub-attribute within the nested `NL80211_ATTR_KEY` attribute, used to
/// install a key with `NL80211_CMD_NEW_KEY` / `NL80211_CMD_SET_KEY`.
///
/// Mirrors the kernel `enum nl80211_key_attributes`.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211KeyAttr {
    /// Key material (e.g. the 16-byte CCMP temporal key).
    Data(Vec<u8>),
    /// Key index (0 for the pairwise key, 1-3 for group keys, etc.).
    Idx(u8),
    /// Cipher suite selector in the kernel-native encoding (e.g. `0x000FAC04`
    /// for CCMP-128).
    Cipher(u32),
    /// Receive sequence counter / packet number (RSC) for the key.
    Seq(Vec<u8>),
    /// Flag marking the key as the default (TX) key.
    Default,
    /// Flag marking the key as the default management-frame (BIP) key.
    DefaultMgmt,
    /// Flag marking the key as the default Beacon frame key.
    DefaultBeacon,
    /// Key type (`NL80211_KEY_TYPE`).
    Type(Nl80211KeyType),
    /// Key mode (see kernel `enum nl80211_key_mode`).
    Mode(u8),
    /// Nested attribute specifying what traffic types this key is the
    /// default for (see `Nl80211KeyDefaultType`).
    DefaultTypes(Vec<Nl80211KeyDefaultType>),
    /// Any other / kernel-version-specific sub-attribute.
    Other(DefaultNla),
}

impl Nla for Nl80211KeyAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Data(_) => NL80211_KEY_DATA,
            Self::Idx(_) => NL80211_KEY_IDX,
            Self::Cipher(_) => NL80211_KEY_CIPHER,
            Self::Seq(_) => NL80211_KEY_SEQ,
            Self::Default => NL80211_KEY_DEFAULT,
            Self::DefaultMgmt => NL80211_KEY_DEFAULT_MGMT,
            Self::DefaultBeacon => NL80211_KEY_DEFAULT_BEACON,
            Self::Type(_) => NL80211_KEY_TYPE,
            Self::DefaultTypes(_) => NL80211_KEY_DEFAULT_TYPES,
            Self::Mode(_) => NL80211_KEY_MODE,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Data(v) | Self::Seq(v) => append_bytes(out, v),
            Self::Idx(d) | Self::Mode(d) => append_u8(out, *d),
            Self::Cipher(d) => append_u32(out, *d),
            Self::Type(d) => append_u32(out, u32::from(*d)),
            Self::Default | Self::DefaultMgmt | Self::DefaultBeacon => (),
            Self::DefaultTypes(types) => types.as_slice().emit_nested(out)?,
            Self::Other(attr) => append_bytes(out, attr.value()),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211KeyAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            NL80211_KEY_DATA => Self::Data(payload.to_vec()),
            NL80211_KEY_SEQ => Self::Seq(payload.to_vec()),
            NL80211_KEY_IDX => Self::Idx(
                parse_u8(payload).context("Invalid NL80211_KEY_IDX value")?,
            ),
            NL80211_KEY_MODE => Self::Mode(
                parse_u8(payload).context("Invalid NL80211_KEY_MODE value")?,
            ),
            NL80211_KEY_CIPHER => Self::Cipher(
                parse_u32(payload)
                    .context("Invalid NL80211_KEY_CIPHER value")?,
            ),
            NL80211_KEY_TYPE => Self::Type(
                parse_u32(payload)
                    .context("Invalid NL80211_KEY_TYPE value")?
                    .into(),
            ),
            NL80211_KEY_DEFAULT => Self::Default,
            NL80211_KEY_DEFAULT_MGMT => Self::DefaultMgmt,
            NL80211_KEY_DEFAULT_BEACON => Self::DefaultBeacon,
            NL80211_KEY_DEFAULT_TYPES => Self::DefaultTypes(
                Vec::parse(payload)
                    .context("Invalid NL80211_KEY_DEFAULT_TYPES")?,
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}
