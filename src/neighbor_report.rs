// SPDX-License-Identifier: MIT

//! The Neighbor Report element (IEEE 802.11-2024 9.4.2.35), carried by
//! Neighbor Report Response and BSS Transition Management frames.

use std::mem::{offset_of, size_of};

use netlink_packet_core::{
    append_bytes, append_u8, DecodeError, EmitWriter, Emitable, EncodeError,
    ErrorContext, Parseable,
};
use zerocopy::{
    byteorder::little_endian::{U16, U32, U64},
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
};

use crate::{
    bytes::append_u16_le, element::Ieee80211ElementBuffer, mac::ETH_ALEN,
    Ieee80211Element, Ieee80211ElementMeasurementReport,
    Ieee80211OperatingClass,
};

/// AP Reachability subfield of the BSSID Information field.
const BSSID_INFO_AP_REACHABILITY_MASK: u32 = 0b11;
const AP_REACHABILITY_RESERVED: u32 = 0;
const AP_REACHABILITY_NOT_REACHABLE: u32 = 1;
const AP_REACHABILITY_UNKNOWN: u32 = 2;
const AP_REACHABILITY_REACHABLE: u32 = 3;

const PHY_TYPE_DSSS: u8 = 2;
const PHY_TYPE_OFDM: u8 = 4;
const PHY_TYPE_HRDSSS: u8 = 5;
const PHY_TYPE_ERP: u8 = 6;
const PHY_TYPE_HT: u8 = 7;
const PHY_TYPE_DMG: u8 = 8;
const PHY_TYPE_VHT: u8 = 9;
const PHY_TYPE_TVHT: u8 = 10;
const PHY_TYPE_S1G: u8 = 11;
const PHY_TYPE_CDMG: u8 = 12;
const PHY_TYPE_CMMG: u8 = 13;
const PHY_TYPE_HE: u8 = 14;
const PHY_TYPE_EDMG: u8 = 15;
const PHY_TYPE_NGV: u8 = 17;
const PHY_TYPE_EHT: u8 = 18;

const SUBELEMENT_TSF: u8 = 1;
const SUBELEMENT_CONDENSED_COUNTRY_STRING: u8 = 2;
const SUBELEMENT_BSS_TRANSITION_CANDIDATE_PREFERENCE: u8 = 3;
pub(crate) const SUBELEMENT_BSS_TERMINATION_DURATION: u8 = 4;
const SUBELEMENT_WIDE_BANDWIDTH_CHANNEL: u8 = 6;
const SUBELEMENT_MEASUREMENT_REPORT: u8 = 39;

const CHANNEL_WIDTH_20: u8 = 0;
const CHANNEL_WIDTH_40: u8 = 1;
const CHANNEL_WIDTH_80: u8 = 2;
const CHANNEL_WIDTH_160: u8 = 3;
const CHANNEL_WIDTH_80P80: u8 = 4;

/// The fields of the Neighbor Report element body that precede the Optional
/// Subelements field (IEEE 802.11-2024 `Figure 9-416`).
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct Ieee80211NeighborReportBuffer {
    bssid: [u8; ETH_ALEN],
    bssid_info: U32,
    operating_class: u8,
    channel: u8,
    phy_type: u8,
}

/// Neighbor Report element (IEEE 802.11-2024 9.4.2.35): an AP reported to a
/// STA, for example in a Neighbor Report Response frame or as a candidate of
/// a BSS Transition Management Request frame.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211ElementNeighborReport {
    /// BSSID field: the BSSID of the reported BSS.
    pub bssid: [u8; ETH_ALEN],
    /// BSSID Information field.
    pub bssid_info: Ieee80211BssidInfo,
    /// Operating Class field: with [`Self::channel`], it gives the primary
    /// channel of the reported BSS.
    pub operating_class: Ieee80211OperatingClass,
    /// Channel Number field: the last known primary channel of the reported
    /// AP.
    pub channel: u8,
    /// PHY Type field.
    pub phy_type: Ieee80211PhyType,
    /// Optional Subelements field, in wire order.
    pub subelements: Vec<Ieee80211NeighborReportSubelement>,
}

impl Ieee80211ElementNeighborReport {
    /// A Neighbor Report element without subelements.
    pub fn new(
        bssid: [u8; ETH_ALEN],
        bssid_info: Ieee80211BssidInfo,
        operating_class: Ieee80211OperatingClass,
        channel: u8,
        phy_type: Ieee80211PhyType,
    ) -> Self {
        Self {
            bssid,
            bssid_info,
            operating_class,
            channel,
            phy_type,
            subelements: Vec::new(),
        }
    }

    /// The Preference field of the BSS Transition Candidate Preference
    /// subelement, `None` when the subelement is absent.
    pub fn candidate_preference(&self) -> Option<u8> {
        self.subelements
            .iter()
            .find_map(Ieee80211NeighborReportSubelement::candidate_preference)
    }
}

/// The Neighbor Report elements of `elements`.
pub(crate) fn neighbor_reports(
    elements: &[Ieee80211Element],
) -> impl Iterator<Item = &Ieee80211ElementNeighborReport> {
    elements.iter().filter_map(|element| match element {
        Ieee80211Element::NeighborReport(report) => Some(report),
        _ => None,
    })
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211ElementNeighborReport {
    /// Parse the body of a Neighbor Report element.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let (fixed, mut rest) = Ieee80211NeighborReportBuffer::ref_from_prefix(
            buf,
        )
        .map_err(|_| {
            DecodeError::from(format!(
                "Invalid Neighbor Report element, expecting at least {} \
                 octets, got {buf:?}",
                size_of::<Ieee80211NeighborReportBuffer>()
            ))
        })?;
        let mut subelements = Vec::new();
        while !rest.is_empty() {
            let (header, data) = Ieee80211ElementBuffer::split(rest)
                .context("Invalid subelement in the Neighbor Report element")?;
            subelements.push(Ieee80211NeighborReportSubelement::parse_data(
                header.element_id,
                data,
            ));
            rest = &rest[header.buffer_len()..];
        }
        Ok(Self {
            bssid: fixed.bssid,
            bssid_info: Ieee80211BssidInfo::from_bits_retain(
                fixed.bssid_info.get(),
            ),
            operating_class: fixed.operating_class.into(),
            channel: fixed.channel,
            phy_type: fixed.phy_type.into(),
            subelements,
        })
    }
}

impl Emitable for Ieee80211ElementNeighborReport {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let fixed = Ieee80211NeighborReportBuffer {
            bssid: self.bssid,
            bssid_info: U32::new(self.bssid_info.bits()),
            operating_class: self.operating_class.into(),
            channel: self.channel,
            phy_type: self.phy_type.into(),
        };
        append_bytes(out, fixed.as_bytes());
        for subelement in &self.subelements {
            subelement.emit_nested(out)?;
        }
        Ok(())
    }
}

bitflags::bitflags! {
    /// BSSID Information field of the Neighbor Report element (IEEE
    /// 802.11-2024 `Figure 9-417`, amended by IEEE 802.11be-2024).
    ///
    /// Bits B0 and B1 hold the AP Reachability subfield, which
    /// [`Self::ap_reachability`] and [`Self::set_ap_reachability`] access.
    /// Bits B4 to B9 are the Capabilities subfield (`Figure 9-418`), whose
    /// bits B4 to B7 copy the bits of the Capability Information field in
    /// the Beacon frames of the reported AP.
    #[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
    #[non_exhaustive]
    pub struct Ieee80211BssidInfo: u32 {
        /// The reported AP supports the security provisioning the STA uses
        /// in its current association.
        const Security = 1 << 2;
        /// The reported AP has the same Authenticator as the reporting AP.
        const KeyScope = 1 << 3;
        /// Spectrum Management bit of the Capabilities subfield.
        const SpectrumManagement = 1 << 4;
        /// QoS bit of the Capabilities subfield.
        const Qos = 1 << 5;
        /// APSD bit of the Capabilities subfield.
        const Apsd = 1 << 6;
        /// Radio Measurement bit of the Capabilities subfield.
        const RadioMeasurement = 1 << 7;
        /// The reported AP advertises the same Mobility Domain element as
        /// the reporting AP.
        const MobilityDomain = 1 << 10;
        /// High Throughput: the reported AP is an HT AP.
        const Ht = 1 << 11;
        /// Very High Throughput: the reported AP is a VHT AP.
        const Vht = 1 << 12;
        /// The reported AP is an FTM responder.
        const Ftm = 1 << 13;
        /// High Efficiency: the reported AP is an HE AP.
        const He = 1 << 14;
        /// The BSS of the reported HE AP is an ER BSS.
        const ErBss = 1 << 15;
        /// The reported AP is in the same colocated AP set as the reporting
        /// AP.
        const ColocatedAp = 1 << 16;
        /// All the APs of the ESS of the reported AP that operate on its
        /// channel and are in range of the receiving STA send unsolicited
        /// Probe Response frames every 20 TUs or less.
        const UnsolicitedProbeResponsesActive = 1 << 17;
        /// Member Of ESS With 2.4/5 GHz Colocated AP: the ESS of the
        /// reported 6 GHz AP has no 6 GHz-only AP in range of the receiving
        /// STA.
        const MemberOfEssWithColocatedAp = 1 << 18;
        /// The reporting AP supports on-channel tunneling (OCT) of
        /// management frames to the reported AP.
        const OctSupportedWithReportingAp = 1 << 19;
        /// The reported AP is in the same colocated AP set as a 6 GHz AP,
        /// which its Management frames advertise.
        const ColocatedWith6GhzAp = 1 << 20;
        /// Extremely High Throughput: the reported AP is an EHT AP (IEEE
        /// 802.11be-2024).
        const Eht = 1 << 21;
        /// The reported AP is a DMG AP supporting FTM.
        const DmgPositioning = 1 << 22;
        const _ = !0;
    }
}

impl Ieee80211BssidInfo {
    /// The AP Reachability subfield.
    pub fn ap_reachability(&self) -> Ieee80211ApReachability {
        match self.bits() & BSSID_INFO_AP_REACHABILITY_MASK {
            AP_REACHABILITY_RESERVED => Ieee80211ApReachability::Reserved,
            AP_REACHABILITY_NOT_REACHABLE => {
                Ieee80211ApReachability::NotReachable
            }
            AP_REACHABILITY_UNKNOWN => Ieee80211ApReachability::Unknown,
            _ => Ieee80211ApReachability::Reachable,
        }
    }

    /// Set the AP Reachability subfield.
    pub fn set_ap_reachability(
        &mut self,
        reachability: Ieee80211ApReachability,
    ) {
        let value = match reachability {
            Ieee80211ApReachability::Reserved => AP_REACHABILITY_RESERVED,
            Ieee80211ApReachability::NotReachable => {
                AP_REACHABILITY_NOT_REACHABLE
            }
            Ieee80211ApReachability::Unknown => AP_REACHABILITY_UNKNOWN,
            Ieee80211ApReachability::Reachable => AP_REACHABILITY_REACHABLE,
        };
        *self = Self::from_bits_retain(
            (self.bits() & !BSSID_INFO_AP_REACHABILITY_MASK) | value,
        );
    }
}

/// AP Reachability subfield of the BSSID Information field (IEEE
/// 802.11-2024 `Table 9-211`): whether the reported AP answers the
/// preauthentication frames of the STA.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211ApReachability {
    /// The reserved value 0.
    Reserved,
    /// A preauthentication frame sent to the reported AP gets no response.
    NotReachable,
    /// The reporting AP cannot tell whether the reported AP is reachable.
    Unknown,
    /// A preauthentication frame sent to the reported AP gets a response.
    Reachable,
}

/// PHY Type field of the Neighbor Report element: a `dot11PHYType` value
/// (IEEE 802.11-2024 Annex C, amended by IEEE 802.11be-2024).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211PhyType {
    Dsss,
    Ofdm,
    HrDsss,
    Erp,
    Ht,
    Dmg,
    Vht,
    Tvht,
    S1g,
    Cdmg,
    Cmmg,
    He,
    Edmg,
    Ngv,
    Eht,
    /// A value not listed above.
    Other(u8),
}

impl From<u8> for Ieee80211PhyType {
    fn from(d: u8) -> Self {
        match d {
            PHY_TYPE_DSSS => Self::Dsss,
            PHY_TYPE_OFDM => Self::Ofdm,
            PHY_TYPE_HRDSSS => Self::HrDsss,
            PHY_TYPE_ERP => Self::Erp,
            PHY_TYPE_HT => Self::Ht,
            PHY_TYPE_DMG => Self::Dmg,
            PHY_TYPE_VHT => Self::Vht,
            PHY_TYPE_TVHT => Self::Tvht,
            PHY_TYPE_S1G => Self::S1g,
            PHY_TYPE_CDMG => Self::Cdmg,
            PHY_TYPE_CMMG => Self::Cmmg,
            PHY_TYPE_HE => Self::He,
            PHY_TYPE_EDMG => Self::Edmg,
            PHY_TYPE_NGV => Self::Ngv,
            PHY_TYPE_EHT => Self::Eht,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211PhyType> for u8 {
    fn from(v: Ieee80211PhyType) -> u8 {
        match v {
            Ieee80211PhyType::Dsss => PHY_TYPE_DSSS,
            Ieee80211PhyType::Ofdm => PHY_TYPE_OFDM,
            Ieee80211PhyType::HrDsss => PHY_TYPE_HRDSSS,
            Ieee80211PhyType::Erp => PHY_TYPE_ERP,
            Ieee80211PhyType::Ht => PHY_TYPE_HT,
            Ieee80211PhyType::Dmg => PHY_TYPE_DMG,
            Ieee80211PhyType::Vht => PHY_TYPE_VHT,
            Ieee80211PhyType::Tvht => PHY_TYPE_TVHT,
            Ieee80211PhyType::S1g => PHY_TYPE_S1G,
            Ieee80211PhyType::Cdmg => PHY_TYPE_CDMG,
            Ieee80211PhyType::Cmmg => PHY_TYPE_CMMG,
            Ieee80211PhyType::He => PHY_TYPE_HE,
            Ieee80211PhyType::Edmg => PHY_TYPE_EDMG,
            Ieee80211PhyType::Ngv => PHY_TYPE_NGV,
            Ieee80211PhyType::Eht => PHY_TYPE_EHT,
            Ieee80211PhyType::Other(d) => d,
        }
    }
}

/// A subelement of the Optional Subelements field of the Neighbor Report
/// element (IEEE 802.11-2024 `Table 9-212`).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211NeighborReportSubelement {
    /// TSF subelement.
    Tsf(Ieee80211NeighborReportTsf),
    /// Condensed Country String subelement: the first two octets of the
    /// `dot11CountryString` of the reported AP, present when its country
    /// differs from the one of the reporting AP.
    CondensedCountryString([u8; 2]),
    /// BSS Transition Candidate Preference subelement (`Table 9-213`): 0
    /// excludes the reported BSS as a transition target, 1 to 255 rank the
    /// candidates, 255 being the most preferred.
    BssTransitionCandidatePreference(u8),
    /// BSS Termination Duration subelement.
    BssTerminationDuration(Ieee80211BssTerminationDuration),
    /// Wide Bandwidth Channel subelement.
    WideBandwidthChannel(Ieee80211WideBandwidthChannel),
    /// Measurement Report subelement.
    MeasurementReport(Ieee80211ElementMeasurementReport),
    /// A subelement not listed above, or one whose length does not match
    /// its format: the Subelement ID and the Data field.
    Other(u8, Vec<u8>),
}

impl Ieee80211NeighborReportSubelement {
    fn parse_data(id: u8, data: &[u8]) -> Self {
        let subelement = match id {
            SUBELEMENT_TSF => {
                Ieee80211NeighborReportTsf::parse(data).ok().map(Self::Tsf)
            }
            SUBELEMENT_CONDENSED_COUNTRY_STRING => <[u8; 2]>::try_from(data)
                .ok()
                .map(Self::CondensedCountryString),
            SUBELEMENT_BSS_TRANSITION_CANDIDATE_PREFERENCE => match data {
                [preference] => {
                    Some(Self::BssTransitionCandidatePreference(*preference))
                }
                _ => None,
            },
            SUBELEMENT_BSS_TERMINATION_DURATION => {
                Ieee80211BssTerminationDuration::parse(data)
                    .ok()
                    .map(Self::BssTerminationDuration)
            }
            SUBELEMENT_WIDE_BANDWIDTH_CHANNEL => {
                Ieee80211WideBandwidthChannel::parse(data)
                    .ok()
                    .map(Self::WideBandwidthChannel)
            }
            SUBELEMENT_MEASUREMENT_REPORT => {
                Ieee80211ElementMeasurementReport::parse(data)
                    .ok()
                    .map(Self::MeasurementReport)
            }
            _ => None,
        };
        subelement.unwrap_or_else(|| Self::Other(id, data.to_vec()))
    }

    fn candidate_preference(&self) -> Option<u8> {
        match self {
            Self::BssTransitionCandidatePreference(preference) => {
                Some(*preference)
            }
            _ => None,
        }
    }

    fn id(&self) -> u8 {
        match self {
            Self::Tsf(_) => SUBELEMENT_TSF,
            Self::CondensedCountryString(_) => {
                SUBELEMENT_CONDENSED_COUNTRY_STRING
            }
            Self::BssTransitionCandidatePreference(_) => {
                SUBELEMENT_BSS_TRANSITION_CANDIDATE_PREFERENCE
            }
            Self::BssTerminationDuration(_) => {
                SUBELEMENT_BSS_TERMINATION_DURATION
            }
            Self::WideBandwidthChannel(_) => SUBELEMENT_WIDE_BANDWIDTH_CHANNEL,
            Self::MeasurementReport(_) => SUBELEMENT_MEASUREMENT_REPORT,
            Self::Other(id, _) => *id,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T>
    for Ieee80211NeighborReportSubelement
{
    /// Parse one complete subelement: Subelement ID, Length and Data.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (header, data) = Ieee80211ElementBuffer::split(buf.as_ref())?;
        Ok(Self::parse_data(header.element_id, data))
    }
}

impl Emitable for Ieee80211NeighborReportSubelement {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let start = out.len();
        // The Length field is set once the Data field is emitted.
        let header = Ieee80211ElementBuffer::new(self.id(), 0);
        append_bytes(out, header.as_bytes());
        match self {
            Self::Tsf(v) => v.emit_nested(out)?,
            Self::CondensedCountryString(v) => append_bytes(out, v),
            Self::BssTransitionCandidatePreference(v) => append_u8(out, *v),
            Self::BssTerminationDuration(v) => v.emit_nested(out)?,
            Self::WideBandwidthChannel(v) => v.emit_nested(out)?,
            Self::MeasurementReport(v) => v.emit_nested(out)?,
            Self::Other(_, data) => append_bytes(out, data),
        }
        let length = out.len() - start - Ieee80211ElementBuffer::LEN;
        let length = u8::try_from(length).map_err(|_| {
            EncodeError::too_large(format!(
                "Neighbor Report subelement {} does not fit in its Length \
                 field: {length} octets of data",
                self.id()
            ))
        })?;
        out.patch(
            start + offset_of!(Ieee80211ElementBuffer, length),
            &[length],
        )
    }
}

/// Data of the TSF subelement of the Neighbor Report element (IEEE
/// 802.11-2024 `Figure 9-419`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211NeighborReportTsf {
    /// TSF Offset subfield: the TSF timer offset, in TUs, of the reported AP
    /// to the reporting AP, modulo the beacon interval of the reported AP.
    pub tsf_offset: u16,
    /// Beacon Interval field of the reported AP, in TUs.
    pub beacon_interval: u16,
}

impl Ieee80211NeighborReportTsf {
    pub fn new(tsf_offset: u16, beacon_interval: u16) -> Self {
        Self {
            tsf_offset,
            beacon_interval,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211NeighborReportTsf {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let [offset0, offset1, interval0, interval1] = <[u8; 4]>::try_from(buf)
            .map_err(|_| {
                DecodeError::from(format!(
                    "Invalid TSF subelement, expecting 4 octets, got {buf:?}"
                ))
            })?;
        Ok(Self::new(
            u16::from_le_bytes([offset0, offset1]),
            u16::from_le_bytes([interval0, interval1]),
        ))
    }
}

impl Emitable for Ieee80211NeighborReportTsf {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u16_le(out, self.tsf_offset);
        append_u16_le(out, self.beacon_interval);
        Ok(())
    }
}

#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct Ieee80211BssTerminationDurationBuffer {
    tsf: U64,
    duration: U16,
}

/// Data of the BSS Termination Duration subelement (IEEE 802.11-2024
/// `Figure 9-421`): when a BSS terminates and for how long. In a Neighbor
/// Report element it describes the reported BSS; the BSS Termination
/// Duration field of the BSS Transition Management Request frame carries the
/// complete subelement for the BSS of the sending AP.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211BssTerminationDuration {
    /// BSS Termination TSF field: the value of the TSF timer of the BSS
    /// sending the frame at which the BSS terminates. 0 means that the BSS
    /// terminates imminently.
    pub tsf: u64,
    /// Duration field: the number of minutes for which the BSS is not
    /// present. 0 is reserved and 65535 means 65535 minutes or longer.
    pub duration: u16,
}

impl Ieee80211BssTerminationDuration {
    pub fn new(tsf: u64, duration: u16) -> Self {
        Self { tsf, duration }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211BssTerminationDuration {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let data = Ieee80211BssTerminationDurationBuffer::ref_from_bytes(buf)
            .map_err(|_| {
            DecodeError::from(format!(
                "Invalid BSS Termination Duration subelement, expecting {} \
                 octets, got {buf:?}",
                size_of::<Ieee80211BssTerminationDurationBuffer>()
            ))
        })?;
        Ok(Self::new(data.tsf.get(), data.duration.get()))
    }
}

impl Emitable for Ieee80211BssTerminationDuration {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let data = Ieee80211BssTerminationDurationBuffer {
            tsf: U64::new(self.tsf),
            duration: U16::new(self.duration),
        };
        append_bytes(out, data.as_bytes());
        Ok(())
    }
}

/// Data of the Wide Bandwidth Channel subelement of the Neighbor Report
/// element (IEEE 802.11-2024 `Figure 9-423`), whose subfields `Table 9-214`
/// defines.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub struct Ieee80211WideBandwidthChannel {
    /// Channel Width subfield: the BSS bandwidth.
    pub channel_width: Ieee80211WideBandwidthChannelWidth,
    /// Channel Center Frequency Segment 0 subfield: the channel number of
    /// the center frequency of the BSS channel, or of its frequency segment
    /// 0 for an 80+80 MHz BSS.
    pub center_freq_seg0: u8,
    /// Channel Center Frequency Segment 1 subfield: the channel number of
    /// the center frequency of frequency segment 1 of an 80+80 MHz BSS,
    /// reserved otherwise.
    pub center_freq_seg1: u8,
}

impl Ieee80211WideBandwidthChannel {
    pub fn new(
        channel_width: Ieee80211WideBandwidthChannelWidth,
        center_freq_seg0: u8,
        center_freq_seg1: u8,
    ) -> Self {
        Self {
            channel_width,
            center_freq_seg0,
            center_freq_seg1,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211WideBandwidthChannel {
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let buf = buf.as_ref();
        let [channel_width, center_freq_seg0, center_freq_seg1] =
            <[u8; 3]>::try_from(buf).map_err(|_| {
                DecodeError::from(format!(
                    "Invalid Wide Bandwidth Channel subelement, expecting 3 \
                     octets, got {buf:?}"
                ))
            })?;
        Ok(Self::new(
            channel_width.into(),
            center_freq_seg0,
            center_freq_seg1,
        ))
    }
}

impl Emitable for Ieee80211WideBandwidthChannel {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u8(out, self.channel_width.into());
        append_u8(out, self.center_freq_seg0);
        append_u8(out, self.center_freq_seg1);
        Ok(())
    }
}

/// Channel Width subfield of the Wide Bandwidth Channel subelement (IEEE
/// 802.11-2024 `Table 9-214`).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211WideBandwidthChannelWidth {
    Mhz20,
    Mhz40,
    Mhz80,
    Mhz160,
    Mhz80Plus80,
    /// A reserved value.
    Other(u8),
}

impl From<u8> for Ieee80211WideBandwidthChannelWidth {
    fn from(d: u8) -> Self {
        match d {
            CHANNEL_WIDTH_20 => Self::Mhz20,
            CHANNEL_WIDTH_40 => Self::Mhz40,
            CHANNEL_WIDTH_80 => Self::Mhz80,
            CHANNEL_WIDTH_160 => Self::Mhz160,
            CHANNEL_WIDTH_80P80 => Self::Mhz80Plus80,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211WideBandwidthChannelWidth> for u8 {
    fn from(v: Ieee80211WideBandwidthChannelWidth) -> u8 {
        match v {
            Ieee80211WideBandwidthChannelWidth::Mhz20 => CHANNEL_WIDTH_20,
            Ieee80211WideBandwidthChannelWidth::Mhz40 => CHANNEL_WIDTH_40,
            Ieee80211WideBandwidthChannelWidth::Mhz80 => CHANNEL_WIDTH_80,
            Ieee80211WideBandwidthChannelWidth::Mhz160 => CHANNEL_WIDTH_160,
            Ieee80211WideBandwidthChannelWidth::Mhz80Plus80 => {
                CHANNEL_WIDTH_80P80
            }
            Ieee80211WideBandwidthChannelWidth::Other(d) => d,
        }
    }
}
