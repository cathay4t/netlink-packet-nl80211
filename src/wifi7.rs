// SPDX-License-Identifier: MIT

// WIFI 7(802.11be) specific data types

use netlink_packet_core::{
    append_bytes, append_u8, DecodeError, EmitWriter, Emitable, EncodeError,
    Parseable,
};

use crate::{bytes::parse_array, Ieee80211HePhyCapInfo};

const EHT_MAC_CAP_INFO_LEN: usize = 2;

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtMacCapInfo(pub [u8; EHT_MAC_CAP_INFO_LEN]);

impl Ieee80211EhtMacCapInfo {
    pub const LENGTH: usize = EHT_MAC_CAP_INFO_LEN;
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211EhtMacCapInfo {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        parse_array(buf.as_ref(), "EHT MAC Capabilities Information field")
            .map(Self)
    }
}

impl Emitable for Ieee80211EhtMacCapInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, &self.0);
        Ok(())
    }
}

const EHT_PHY_CAP_INFO_LEN: usize = 9;

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtPhyCapInfo(pub [u8; EHT_PHY_CAP_INFO_LEN]);

impl Ieee80211EhtPhyCapInfo {
    pub const LENGTH: usize = EHT_PHY_CAP_INFO_LEN;
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211EhtPhyCapInfo {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        parse_array(buf.as_ref(), "EHT PHY Capabilities Information field")
            .map(Self)
    }
}

impl Emitable for Ieee80211EhtPhyCapInfo {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, &self.0);
        Ok(())
    }
}

/// MCS/NSS support for 20 MHz-only STA.
// Kernel data type: `struct ieee80211_eht_mcs_nss_supp_20mhz_only`
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtMcsNssSuppOnly20Mhz {
    /// MCS 0 - 7
    pub rx_tx_mcs7_max_nss: u8,
    /// MCS 8 - 9
    pub rx_tx_mcs9_max_nss: u8,
    /// MCS 10 - 11
    pub rx_tx_mcs11_max_nss: u8,
    /// MCS 12 - 13
    pub rx_tx_mcs13_max_nss: u8,
}

impl Ieee80211EhtMcsNssSuppOnly20Mhz {
    pub const LENGTH: usize = 4;
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211EhtMcsNssSuppOnly20Mhz {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let [mcs7, mcs9, mcs11, mcs13] =
            parse_array(buf.as_ref(), "EHT-MCS Map (20 MHz-Only Non-AP STA)")?;
        Ok(Self {
            rx_tx_mcs7_max_nss: mcs7,
            rx_tx_mcs9_max_nss: mcs9,
            rx_tx_mcs11_max_nss: mcs11,
            rx_tx_mcs13_max_nss: mcs13,
        })
    }
}

impl Emitable for Ieee80211EhtMcsNssSuppOnly20Mhz {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.rx_tx_mcs7_max_nss);
        append_u8(out, self.rx_tx_mcs9_max_nss);
        append_u8(out, self.rx_tx_mcs11_max_nss);
        append_u8(out, self.rx_tx_mcs13_max_nss);
        Ok(())
    }
}

// Kernel data type: `struct ieee80211_eht_mcs_nss_supp_bw`
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtMcsNssSuppBw {
    /// MCS 8 - 9
    pub rx_tx_mcs9_max_nss: u8,
    /// MCS 10 - 11
    pub rx_tx_mcs11_max_nss: u8,
    /// MCS 12 - 13
    pub rx_tx_mcs13_max_nss: u8,
}

impl Ieee80211EhtMcsNssSuppBw {
    pub const LENGTH: usize = 3;
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211EhtMcsNssSuppBw {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let [mcs9, mcs11, mcs13] = parse_array(buf.as_ref(), "EHT-MCS Map")?;
        Ok(Self {
            rx_tx_mcs9_max_nss: mcs9,
            rx_tx_mcs11_max_nss: mcs11,
            rx_tx_mcs13_max_nss: mcs13,
        })
    }
}

impl Emitable for Ieee80211EhtMcsNssSuppBw {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.rx_tx_mcs9_max_nss);
        append_u8(out, self.rx_tx_mcs11_max_nss);
        append_u8(out, self.rx_tx_mcs13_max_nss);
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtMcsNssSuppBw80And160 {
    pub mhz_80: Ieee80211EhtMcsNssSuppBw,
    pub mhz_160: Ieee80211EhtMcsNssSuppBw,
}

impl Ieee80211EhtMcsNssSuppBw80And160 {
    pub const LENGTH: usize = Ieee80211EhtMcsNssSuppBw::LENGTH * 2;
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211EhtMcsNssSuppBw80And160
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf: &[u8] = buf.as_ref();
        if buf.len() != Self::LENGTH {
            return Err(format!(
                "Invalid EHT-MCS Maps for BW <= 80 and 160 MHz, expecting {} \
                 octets, but got {buf:?}",
                Self::LENGTH
            )
            .into());
        }
        const BW: usize = Ieee80211EhtMcsNssSuppBw::LENGTH;
        Ok(Self {
            mhz_80: Ieee80211EhtMcsNssSuppBw::parse(&buf[..BW])?,
            mhz_160: Ieee80211EhtMcsNssSuppBw::parse(&buf[BW..])?,
        })
    }
}

impl Emitable for Ieee80211EhtMcsNssSuppBw80And160 {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.mhz_80.emit_nested(out)?;
        self.mhz_160.emit_nested(out)?;
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtMcsNssSuppMoreThan20Mhz {
    pub mhz_80: Ieee80211EhtMcsNssSuppBw,
    pub mhz_160: Ieee80211EhtMcsNssSuppBw,
    pub mhz_320: Ieee80211EhtMcsNssSuppBw,
}

impl Ieee80211EhtMcsNssSuppMoreThan20Mhz {
    pub const LENGTH: usize = Ieee80211EhtMcsNssSuppBw::LENGTH * 3;
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211EhtMcsNssSuppMoreThan20Mhz
{
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf: &[u8] = buf.as_ref();
        if buf.len() != Self::LENGTH {
            return Err(format!(
                "Invalid EHT-MCS Maps for BW <= 80, 160 and 320 MHz, \
                 expecting {} octets, but got {buf:?}",
                Self::LENGTH
            )
            .into());
        }
        const BW: usize = Ieee80211EhtMcsNssSuppBw::LENGTH;
        Ok(Self {
            mhz_80: Ieee80211EhtMcsNssSuppBw::parse(&buf[..BW])?,
            mhz_160: Ieee80211EhtMcsNssSuppBw::parse(&buf[BW..2 * BW])?,
            mhz_320: Ieee80211EhtMcsNssSuppBw::parse(&buf[BW * 2..])?,
        })
    }
}

impl Emitable for Ieee80211EhtMcsNssSuppMoreThan20Mhz {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.mhz_80.emit_nested(out)?;
        self.mhz_160.emit_nested(out)?;
        self.mhz_320.emit_nested(out)?;
        Ok(())
    }
}

// Kernel data type: `struct ieee80211_eht_mcs_nss_supp`
///  EHT max supported NSS per MCS
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211EhtMcsNssSupp {
    Only20Mhz(Ieee80211EhtMcsNssSuppOnly20Mhz),
    Bw80(Ieee80211EhtMcsNssSuppBw),
    Bw80And160(Ieee80211EhtMcsNssSuppBw80And160),
    MoreThan20Mhz(Ieee80211EhtMcsNssSuppMoreThan20Mhz),
    /// This other might be removed once 802.11be standard published
    Other(Vec<u8>),
}

impl Emitable for Ieee80211EhtMcsNssSupp {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::Only20Mhz(v) => v.emit_nested(out),
            Self::Bw80(v) => v.emit_nested(out),
            Self::Bw80And160(v) => v.emit_nested(out),
            Self::MoreThan20Mhz(v) => v.emit_nested(out),
            Self::Other(v) => {
                append_bytes(out, v);
                Ok(())
            }
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211EhtMcsNssSupp {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf: &[u8] = buf.as_ref();
        match buf.len() {
            Ieee80211EhtMcsNssSuppOnly20Mhz::LENGTH => Ok(Self::Only20Mhz(
                Ieee80211EhtMcsNssSuppOnly20Mhz::parse(buf)?,
            )),
            Ieee80211EhtMcsNssSuppBw::LENGTH => {
                Ok(Self::Bw80(Ieee80211EhtMcsNssSuppBw::parse(buf)?))
            }
            Ieee80211EhtMcsNssSuppBw80And160::LENGTH => Ok(Self::Bw80And160(
                Ieee80211EhtMcsNssSuppBw80And160::parse(buf)?,
            )),
            Ieee80211EhtMcsNssSuppMoreThan20Mhz::LENGTH => {
                Ok(Self::MoreThan20Mhz(
                    Ieee80211EhtMcsNssSuppMoreThan20Mhz::parse(buf)?,
                ))
            }
            // The kernel's ieee80211_eht_mcs_nss_size() also accepts four
            // bandwidth records (12 octets).
            12 => Ok(Self::Other(buf.to_vec())),
            _ => Err(format!(
                "Invalid NL80211_BAND_IFTYPE_ATTR_EHT_CAP_MCS_SET data, \
                 expecting 3, 4, 6, 9, or 12 bytes, but got {}",
                buf.len()
            )
            .into()),
        }
    }
}

/// EHT PPE Thresholds field
///
/// IEEE 802.11be-2024 9.4.2.323.5. Its size depends on the NSS_PE and RU
/// Index Bitmask subfields it starts with. The kernel reports it empty when
/// the PPE Thresholds Present subfield of the EHT PHY Capabilities
/// Information field is 0.
#[derive(Debug, Default, PartialEq, Eq, Clone)]
pub struct Ieee80211EhtPpeThres(pub Vec<u8>);

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211EhtPpeThres {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        Ok(Self(buf.as_ref().to_vec()))
    }
}

impl Emitable for Ieee80211EhtPpeThres {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_bytes(out, &self.0);
        Ok(())
    }
}

/// EHT Capabilities element (IEEE 802.11be-2024 9.4.2.323).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ElementEhtCap {
    /// EHT MAC Capabilities Information field.
    pub mac_caps: Ieee80211EhtMacCapInfo,
    /// EHT PHY Capabilities Information field.
    pub phy_caps: Ieee80211EhtPhyCapInfo,
    /// Supported EHT-MCS And NSS Set field.
    pub mcs_nss_set: Ieee80211EhtMcsNssSupp,
    /// EHT PPE Thresholds field, present when the PPE Thresholds Present
    /// subfield is set.
    pub ppe_thresholds: Option<Ieee80211EhtPpeThres>,
}

impl Ieee80211ElementEhtCap {
    /// Octets of the fixed EHT MAC and PHY Capabilities Information fields.
    pub const FIXED_LENGTH: usize =
        Ieee80211EhtMacCapInfo::LENGTH + Ieee80211EhtPhyCapInfo::LENGTH;

    pub fn new(
        mac_caps: Ieee80211EhtMacCapInfo,
        phy_caps: Ieee80211EhtPhyCapInfo,
        mcs_nss_set: Ieee80211EhtMcsNssSupp,
        ppe_thresholds: Option<Ieee80211EhtPpeThres>,
    ) -> Self {
        Self {
            mac_caps,
            phy_caps,
            mcs_nss_set,
            ppe_thresholds,
        }
    }

    /// Length of the Supported EHT-MCS And NSS Set field, derived from the
    /// HE PHY Capabilities Information field and the Support For 320 MHz In
    /// 6 GHz subfield of the EHT PHY Capabilities Information field, as the
    /// kernel `ieee80211_eht_mcs_nss_size()` does.
    fn mcs_nss_len(
        he_phy: &Ieee80211HePhyCapInfo,
        eht_phy: &Ieee80211EhtPhyCapInfo,
    ) -> usize {
        let he_cap0 = he_phy.0[0];
        if he_cap0 & 0x02 != 0 {
            return Ieee80211EhtMcsNssSuppBw::LENGTH;
        }
        let mut count = 0;
        if he_cap0 & 0x04 != 0 {
            count += Ieee80211EhtMcsNssSuppBw::LENGTH;
        }
        if he_cap0 & 0x08 != 0 {
            count += Ieee80211EhtMcsNssSuppBw::LENGTH;
        }
        if eht_phy.0[0] & 0x02 != 0 {
            count += Ieee80211EhtMcsNssSuppBw::LENGTH;
        }
        if count > 0 {
            count
        } else {
            Ieee80211EhtMcsNssSuppOnly20Mhz::LENGTH
        }
    }

    /// Length of the EHT PPE Thresholds field, derived from its NSS_PE and
    /// RU Index Bitmask subfields like `ieee80211_eht_ppe_size()`.
    fn ppe_len(header: u16, phy_caps: &Ieee80211EhtPhyCapInfo) -> usize {
        if phy_caps.0[5] & 0x08 == 0 {
            return 0;
        }
        let nss_pe = usize::from(header & 0x0f);
        let ru_index_bitmask = u32::from((header >> 4) & 0x1f);
        let n = ru_index_bitmask.count_ones() as usize * (1 + nss_pe);
        (n * 6 + 9).div_ceil(8)
    }

    fn infer_mcs_nss_len(
        phy_caps: &Ieee80211EhtPhyCapInfo,
        rest: &[u8],
    ) -> Result<usize, DecodeError> {
        let ppe_present = phy_caps.0[5] & 0x08 != 0;
        let mut matches = Vec::new();
        for len in [3, 4, 6, 9, 12] {
            if rest.len() < len {
                continue;
            }
            let ppe = &rest[len..];
            if !ppe_present {
                if ppe.is_empty() {
                    matches.push(len);
                }
            } else if ppe.len() >= 2 {
                let header = u16::from_le_bytes([ppe[0], ppe[1]]);
                if ppe.len() == Self::ppe_len(header, phy_caps) {
                    matches.push(len);
                }
            }
        }
        match matches.as_slice() {
            [len] => Ok(*len),
            _ => Err(format!(
                "Cannot determine the Supported EHT-MCS And NSS Set length \
                 without the preceding HE Capabilities element: {rest:?}"
            )
            .into()),
        }
    }

    pub(crate) fn parse_with_he_phy(
        buf: &[u8],
        he_phy: Option<&Ieee80211HePhyCapInfo>,
    ) -> Result<Self, DecodeError> {
        if buf.len() < Self::FIXED_LENGTH {
            return Err(format!(
                "Invalid EHT Capabilities element, expecting at least {} \
                 octets, got {buf:?}",
                Self::FIXED_LENGTH
            )
            .into());
        }
        let mac_caps = Ieee80211EhtMacCapInfo::parse(&buf[..2])?;
        let phy_caps =
            Ieee80211EhtPhyCapInfo::parse(&buf[2..Self::FIXED_LENGTH])?;
        let rest = &buf[Self::FIXED_LENGTH..];
        let mcs_len = match he_phy {
            Some(he_phy) => Self::mcs_nss_len(he_phy, &phy_caps),
            None => Self::infer_mcs_nss_len(&phy_caps, rest)?,
        };
        if rest.len() < mcs_len {
            return Err(format!(
                "Invalid EHT Capabilities element: the EHT-MCS And NSS Set \
                 field needs {mcs_len} octets, but only {} follow the fixed \
                 fields",
                rest.len()
            )
            .into());
        }
        let (mcs, ppe) = rest.split_at(mcs_len);
        let mcs_nss_set = Ieee80211EhtMcsNssSupp::parse(mcs)?;
        let ppe_present = phy_caps.0[5] & 0x08 != 0;
        let ppe_thresholds = if ppe_present {
            if ppe.len() < 2 {
                return Err(format!(
                    "Invalid EHT Capabilities element: the PPE Thresholds \
                     Present subfield is set but only {} octets follow the \
                     EHT-MCS And NSS Set field",
                    ppe.len()
                )
                .into());
            }
            let header = u16::from_le_bytes([ppe[0], ppe[1]]);
            let needed = Self::ppe_len(header, &phy_caps);
            if ppe.len() < needed {
                return Err(format!(
                    "Invalid EHT Capabilities element: the EHT PPE Thresholds \
                     field needs {needed} octets, got {}",
                    ppe.len()
                )
                .into());
            }
            Some(Ieee80211EhtPpeThres::parse(ppe)?)
        } else {
            if !ppe.is_empty() {
                return Err(format!(
                    "Invalid EHT Capabilities element: the PPE Thresholds \
                     Present subfield is clear but {} octets follow the \
                     EHT-MCS And NSS Set field",
                    ppe.len()
                )
                .into());
            }
            None
        };
        Ok(Self {
            mac_caps,
            phy_caps,
            mcs_nss_set,
            ppe_thresholds,
        })
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ElementEhtCap {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        Self::parse_with_he_phy(buf.as_ref(), None)
    }
}

impl Emitable for Ieee80211ElementEhtCap {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.mac_caps.emit_nested(out)?;
        self.phy_caps.emit_nested(out)?;
        self.mcs_nss_set.emit_nested(out)?;
        if let Some(ppe) = &self.ppe_thresholds {
            ppe.emit_nested(out)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Emitable, Parseable};

    use super::Ieee80211EhtMcsNssSupp;

    #[test]
    fn parses_all_kernel_eht_mcs_set_sizes() {
        for size in [3, 4, 6, 9, 12] {
            let raw = vec![0xff; size];
            let parsed = Ieee80211EhtMcsNssSupp::parse(&raw).unwrap();
            match size {
                3 => {
                    assert!(matches!(&parsed, Ieee80211EhtMcsNssSupp::Bw80(_)))
                }
                4 => assert!(matches!(
                    &parsed,
                    Ieee80211EhtMcsNssSupp::Only20Mhz(_)
                )),
                6 => assert!(matches!(
                    &parsed,
                    Ieee80211EhtMcsNssSupp::Bw80And160(_)
                )),
                9 => assert!(matches!(
                    &parsed,
                    Ieee80211EhtMcsNssSupp::MoreThan20Mhz(_)
                )),
                12 => {
                    assert!(matches!(&parsed, Ieee80211EhtMcsNssSupp::Other(_)))
                }
                _ => unreachable!(),
            }
            let mut emitted = Vec::new();
            parsed.emit(&mut emitted).unwrap();
            assert_eq!(emitted, raw, "size {size} must round-trip");
        }
        assert!(Ieee80211EhtMcsNssSupp::parse(&[0; 5]).is_err());
    }
}
