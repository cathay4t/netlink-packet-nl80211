// SPDX-License-Identifier: MIT

use netlink_packet_core::{DecodeError, EmitWriter, EncodeError};

use crate::bytes::IndexedEntry;

/// IEEE 802.11 SSID octets.
///
/// SSIDs contain 0 to 32 arbitrary octets. [`as_str`](Self::as_str)
/// provides a UTF-8 view when one exists.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Nl80211Ssid(Vec<u8>);

impl Nl80211Ssid {
    /// Construct an SSID, rejecting values longer than 32 octets.
    pub fn new(value: impl AsRef<[u8]>) -> Result<Self, DecodeError> {
        let value = value.as_ref();
        Self::check_len(value.len())?;
        Ok(Self(value.to_vec()))
    }

    fn check_len(len: usize) -> Result<(), DecodeError> {
        if len > 32 {
            return Err(format!("SSID has {len} octets, maximum is 32").into());
        }
        Ok(())
    }

    pub fn as_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8]> for Nl80211Ssid {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl TryFrom<Vec<u8>> for Nl80211Ssid {
    type Error = DecodeError;

    fn try_from(value: Vec<u8>) -> Result<Self, Self::Error> {
        Self::check_len(value.len())?;
        Ok(Self(value))
    }
}

impl TryFrom<&[u8]> for Nl80211Ssid {
    type Error = DecodeError;

    fn try_from(value: &[u8]) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<String> for Nl80211Ssid {
    type Error = DecodeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::try_from(value.into_bytes())
    }
}

impl TryFrom<&str> for Nl80211Ssid {
    type Error = DecodeError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl std::str::FromStr for Nl80211Ssid {
    type Err = DecodeError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::new(value)
    }
}

impl From<Nl80211Ssid> for Vec<u8> {
    fn from(value: Nl80211Ssid) -> Self {
        value.0
    }
}

// An entry of NL80211_ATTR_SCAN_SSIDS.
impl IndexedEntry for Nl80211Ssid {
    fn emit_entry(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        out.extend_from_slice(&self.0);
        Ok(())
    }
}

const NL80211_HIDDEN_SSID_NOT_IN_USE: u32 = 0;
const NL80211_HIDDEN_SSID_ZERO_LEN: u32 = 1;
const NL80211_HIDDEN_SSID_ZERO_CONTENTS: u32 = 2;

/// How an access point hides its SSID in its Beacon frames
/// (`enum nl80211_hidden_ssid`).
#[derive(Debug, PartialEq, Eq, Clone, Copy, Default)]
#[non_exhaustive]
pub enum Nl80211HiddenSsid {
    /// The SSID is not hidden.
    #[default]
    NotInUse,
    /// The SSID element is empty.
    ZeroLen,
    /// The SSID element keeps the length of the SSID, with every octet
    /// zeroed.
    ZeroContents,
    /// Any other value.
    Other(u32),
}

impl From<u32> for Nl80211HiddenSsid {
    fn from(d: u32) -> Self {
        match d {
            NL80211_HIDDEN_SSID_NOT_IN_USE => Self::NotInUse,
            NL80211_HIDDEN_SSID_ZERO_LEN => Self::ZeroLen,
            NL80211_HIDDEN_SSID_ZERO_CONTENTS => Self::ZeroContents,
            _ => Self::Other(d),
        }
    }
}

impl From<Nl80211HiddenSsid> for u32 {
    fn from(v: Nl80211HiddenSsid) -> u32 {
        match v {
            Nl80211HiddenSsid::NotInUse => NL80211_HIDDEN_SSID_NOT_IN_USE,
            Nl80211HiddenSsid::ZeroLen => NL80211_HIDDEN_SSID_ZERO_LEN,
            Nl80211HiddenSsid::ZeroContents => {
                NL80211_HIDDEN_SSID_ZERO_CONTENTS
            }
            Nl80211HiddenSsid::Other(d) => d,
        }
    }
}
