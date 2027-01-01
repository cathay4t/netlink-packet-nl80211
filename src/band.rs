// SPDX-License-Identifier: MIT

//! Channel / operating-class helpers used to turn neighbor-report
//! entries (802.11k / BTM candidate lists) into frequencies for quick
//! roaming scans.
//!
//! The `Channel Number` field of a Neighbor Report element is the
//! *primary* channel of the AP, so the center-frequency formulas of
//! Annex E apply regardless of the BSS channel width.

/// A global IEEE 802.11 operating class (802.11-2020 Annex E, Table E-1).
///
/// Local (country-specific) operating classes are mapped to [`Other`]; they
/// are rejected by [`channel_to_freq`].
///
/// [`Other`]: Ieee80211OperatingClass::Other
/// [`channel_to_freq`]: Ieee80211OperatingClass::channel_to_freq
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Ieee80211OperatingClass {
    /// Global operating classes 81-87. Classes 81-84 define 2.4 GHz
    /// channel mappings; classes 85-87 have no fixed channel set.
    Global2_4GHz(u8),
    /// Global operating classes 115-130 (5 GHz, channels 36-177).
    Global5GHz(u8),
    /// Global operating classes 131-136 (6 GHz, channel numbers 1-233).
    Global6GHz(u8),
    /// Any other operating class number.
    Other(u8),
}

impl Ieee80211OperatingClass {
    /// Map the primary channel number of this operating class to its
    /// frequency in MHz. Returns `None` for classes and channels without a
    /// global Annex E mapping.
    pub fn channel_to_freq(self, channel: u8) -> Option<u32> {
        match self {
            Self::Global2_4GHz(operating_class) => {
                match (operating_class, channel) {
                    (81, 1..=13) | (83, 1..=9) | (84, 5..=13) => {
                        Some(2407 + u32::from(channel) * 5)
                    }
                    (82, 14) => Some(2484),
                    _ => None,
                }
            }
            Self::Global5GHz(operating_class) => {
                let valid = match operating_class {
                    115 => {
                        (36..=48).contains(&channel) && (channel - 36) % 4 == 0
                    }
                    116 => matches!(channel, 36 | 44),
                    117 => matches!(channel, 40 | 48),
                    118 => {
                        (52..=64).contains(&channel) && (channel - 52) % 4 == 0
                    }
                    119 => matches!(channel, 52 | 60),
                    120 => matches!(channel, 56 | 64),
                    121 => {
                        (100..=144).contains(&channel)
                            && (channel - 100) % 4 == 0
                    }
                    122 => {
                        (100..=140).contains(&channel)
                            && (channel - 100) % 8 == 0
                    }
                    123 => {
                        (104..=144).contains(&channel)
                            && (channel - 104) % 8 == 0
                    }
                    124 => {
                        (149..=161).contains(&channel)
                            && (channel - 149) % 4 == 0
                    }
                    125 => {
                        (149..=177).contains(&channel)
                            && (channel - 149) % 4 == 0
                    }
                    126 => {
                        (149..=173).contains(&channel)
                            && (channel - 149) % 8 == 0
                    }
                    127 => {
                        (153..=177).contains(&channel)
                            && (channel - 153) % 8 == 0
                    }
                    128..=130 => (36..=177).contains(&channel),
                    _ => false,
                };
                valid.then(|| 5000 + u32::from(channel) * 5)
            }
            Self::Global6GHz(operating_class) => {
                let valid = match operating_class {
                    131 => {
                        (1..=233).contains(&channel) && (channel - 1) % 4 == 0
                    }
                    132 => {
                        (3..=227).contains(&channel) && (channel - 3) % 8 == 0
                    }
                    133 | 135 => {
                        (7..=215).contains(&channel) && (channel - 7) % 16 == 0
                    }
                    134 => {
                        (15..=207).contains(&channel)
                            && (channel - 15) % 32 == 0
                    }
                    136 => channel == 2,
                    _ => false,
                };
                if !valid {
                    return None;
                }
                let base = if operating_class == 136 { 5925 } else { 5950 };
                Some(base + u32::from(channel) * 5)
            }
            Self::Other(_) => None,
        }
    }
}

impl From<u8> for Ieee80211OperatingClass {
    fn from(operating_class: u8) -> Self {
        match operating_class {
            81..=87 => Self::Global2_4GHz(operating_class),
            115..=130 => Self::Global5GHz(operating_class),
            131..=136 => Self::Global6GHz(operating_class),
            _ => Self::Other(operating_class),
        }
    }
}

impl From<Ieee80211OperatingClass> for u8 {
    fn from(v: Ieee80211OperatingClass) -> u8 {
        match v {
            Ieee80211OperatingClass::Global2_4GHz(d)
            | Ieee80211OperatingClass::Global5GHz(d)
            | Ieee80211OperatingClass::Global6GHz(d)
            | Ieee80211OperatingClass::Other(d) => d,
        }
    }
}
