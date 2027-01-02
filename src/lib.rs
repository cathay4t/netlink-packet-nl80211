// SPDX-License-Identifier: MIT

//! The `netlink-packet-nl80211` crate provides Rust types for parsing and
//! emitting nl80211 Netlink packets.
//!
//! Every type is exported from the crate root. [`Nl80211Message`] combines
//! an [`Nl80211Command`] with its [`Nl80211Attr`] attributes. Nested
//! attributes describe wireless interfaces, scan results, stations, channel
//! surveys and physical device capabilities. The IEEE 802.11 management
//! frames, information elements and EAPOL frames carried in nl80211
//! attributes have their own types. Unknown attributes and values are
//! preserved whenever their wire representation is available.

mod ap;
mod attr;
mod band;
pub(crate) mod bytes;
mod channel;
mod command;
mod connect;
mod cqm;
mod eapol;
mod element;
mod event_status;
mod ext_cap;
mod feature;
mod frame;
mod ft;
mod iface;
mod key;
mod mac;
mod measurement;
mod message;
mod mlo;
mod neighbor_report;
mod rekey;
mod scan;
mod ssid;
mod station;
mod stats;
mod survey;
mod wifi4;
mod wifi5;
mod wifi6;
mod wifi7;
mod wiphy;

// Test data are using hard coded little endian byte order, not for big-endian.
#[cfg(not(target_endian = "big"))]
#[cfg(test)]
mod tests;

pub(crate) use self::feature::Nl80211ExtFeatures;
pub use self::{
    ap::{Nl80211ApSettingsFlags, Nl80211ProbeRespOffloadSupport},
    attr::{
        Nl80211AclPolicy, Nl80211Attr, Nl80211RadarEvent, Nl80211RegRule,
        Nl80211RegRuleAttr, Nl80211RegRuleFlags,
    },
    band::Ieee80211OperatingClass,
    channel::Nl80211ChannelWidth,
    command::Nl80211Command,
    connect::{
        Nl80211AuthType, Nl80211ExternalAuthAction, Nl80211TimeoutReason,
        Nl80211UseMfp, Nl80211WpaVersions,
    },
    cqm::{Nl80211CqmAttr, Nl80211CqmRssiThresholdEvent},
    eapol::{
        Ieee80211EapolEapFrame, Ieee80211EapolFrame,
        Ieee80211EapolKeyDescriptorVersion, Ieee80211EapolKeyFrame,
        Ieee80211EapolKeyInfoFlags, Ieee80211EapolLogoffFrame, Ieee80211GtkKde,
        Ieee80211KeyData, Ieee80211KeyDataElement, Ieee80211MgmtKeyKde,
        Ieee80211Oci, Ieee80211TransitionDisable,
    },
    element::{
        Ieee80211AkmSuite, Ieee80211CipherSuite, Ieee80211Element,
        Ieee80211ElementBssIntolerantChannelReport,
        Ieee80211ElementBssMaxIdlePeriod, Ieee80211ElementCountry,
        Ieee80211ElementCountryEnvironment, Ieee80211ElementCountryTriplet,
        Ieee80211ElementErp, Ieee80211ElementIbssParameterSet,
        Ieee80211ElementOperating, Ieee80211ElementPowerCapability,
        Ieee80211ElementRmEnabledCapabilities, Ieee80211ElementRsn,
        Ieee80211ElementRsnExt, Ieee80211ElementSubBand,
        Ieee80211ElementSupportedOperatingClasses, Ieee80211Elements,
        Ieee80211ErpParameters, Ieee80211IdleOptions, Ieee80211Pmkid,
        Ieee80211RateAndSelector, Ieee80211RmEnabledCapabilities,
        Ieee80211RsnCapabilities, Ieee80211RsnExtCapabilities,
        Ieee80211SenderRole,
    },
    event_status::{Ieee80211ReasonCode, Ieee80211StatusCode},
    ext_cap::{Ieee80211ExtendedCapability, Nl80211IftypeExtCapa},
    feature::{Nl80211ExtFeature, Nl80211Features},
    frame::{
        Ieee80211ActionFrame, Ieee80211ActionFrameBtmQuery,
        Ieee80211ActionFrameBtmRequest, Ieee80211ActionFrameBtmResponse,
        Ieee80211ActionFrameNeighborReportRequest,
        Ieee80211ActionFrameNeighborReportResponse, Ieee80211ActionFrameOther,
        Ieee80211AssocRespFrame, Ieee80211AuthAlgorithm, Ieee80211AuthFrame,
        Ieee80211AuthFrameEppke, Ieee80211AuthFrameFastBssTransition,
        Ieee80211AuthFrameFilsPublicKey, Ieee80211AuthFrameFilsSharedKey,
        Ieee80211AuthFrameFilsSharedKeyPfs, Ieee80211AuthFrameIeee8021x,
        Ieee80211AuthFrameLeap, Ieee80211AuthFrameOpenSystem,
        Ieee80211AuthFrameOther, Ieee80211AuthFramePasn, Ieee80211AuthFrameSae,
        Ieee80211AuthFrameSharedKey, Ieee80211AuthFrameVendorSpecific,
        Ieee80211BtmQuery, Ieee80211BtmQueryReason, Ieee80211BtmRequest,
        Ieee80211BtmRequestMode, Ieee80211BtmResponse, Ieee80211BtmStatusCode,
        Ieee80211CapabilityInfo, Ieee80211DeauthFrame, Ieee80211DisassocFrame,
        Ieee80211Frame, Ieee80211FrameControlFlags, Ieee80211FrameOther,
        Ieee80211FrameType, Ieee80211FrameTypeCtl, Ieee80211FrameTypeData,
        Ieee80211FrameTypeExt, Ieee80211FrameTypeMgmt, Ieee80211MgmtHeader,
        Ieee80211NeighborReportRequest, Ieee80211NeighborReportResponse,
        Nl80211IftypeFrameType, Nl80211IftypeFrameTypeAttr,
    },
    ft::{
        Ieee80211ElementFastBssTransition, Ieee80211ElementMobilityDomain,
        Ieee80211FtCapabilities, Ieee80211FtGtkSubelement,
        Ieee80211FtMgmtKeySubelement, Ieee80211FtMicLength,
        Ieee80211FtSubelement,
    },
    iface::{
        Nl80211IfaceComb, Nl80211IfaceCombAttr, Nl80211IfaceLimit,
        Nl80211IfaceLimitAttr, Nl80211Iftype,
    },
    key::{Nl80211KeyAttr, Nl80211KeyDefaultType, Nl80211KeyType},
    measurement::{
        Ieee80211CivicLocationType, Ieee80211ElementMeasurementReport,
        Ieee80211ElementMeasurementRequest, Ieee80211LciMeasurementReport,
        Ieee80211LciMeasurementRequest,
        Ieee80211LocationCivicMeasurementReport,
        Ieee80211LocationCivicMeasurementRequest,
        Ieee80211LocationServiceIntervalUnits, Ieee80211LocationSubject,
        Ieee80211MeasurementReportField, Ieee80211MeasurementReportMode,
        Ieee80211MeasurementRequestField, Ieee80211MeasurementRequestMode,
        Ieee80211MeasurementSubelement, Ieee80211MeasurementType,
    },
    message::Nl80211Message,
    mlo::Nl80211MloLink,
    neighbor_report::{
        Ieee80211ApReachability, Ieee80211BssTerminationDuration,
        Ieee80211BssidInfo, Ieee80211ElementNeighborReport,
        Ieee80211NeighborReportSubelement, Ieee80211NeighborReportTsf,
        Ieee80211PhyType, Ieee80211WideBandwidthChannel,
        Ieee80211WideBandwidthChannelWidth,
    },
    rekey::Nl80211RekeyData,
    scan::{
        Nl80211BssInfo, Nl80211BssUseFor, Nl80211ScanFlags,
        Nl80211SchedScanMatch, Nl80211SchedScanMatchAttr, Nl80211SchedScanPlan,
        Nl80211SchedScanPlanAttr,
    },
    ssid::{Nl80211HiddenSsid, Nl80211Ssid},
    station::{
        Nl80211ChainSignal, Nl80211EhtGi, Nl80211EhtRuAllocation, Nl80211HeGi,
        Nl80211HeRuAllocation, Nl80211MeshPowerMode, Nl80211PeerLinkState,
        Nl80211RateInfo, Nl80211StaBssParam, Nl80211StaFlagUpdate,
        Nl80211StaFlags, Nl80211StaInfo,
    },
    stats::{Nl80211TidStats, Nl80211TidStatsEntry, Nl80211TxqStats},
    survey::Nl80211SurveyInfo,
    wifi4::{
        Ieee80211ElementHtCap, Ieee80211HtAMpduPara, Ieee80211HtAselCaps,
        Ieee80211HtCapabilityMask, Ieee80211HtCaps, Ieee80211HtExtendedCap,
        Ieee80211HtMcsInfo, Ieee80211HtTransmitBeamformingCaps,
        Ieee80211HtTxParameter, Nl80211HtWiphyChannelType,
    },
    wifi5::{Ieee80211ElementVhtCap, Ieee80211VhtCapInfo, Ieee80211VhtMcsInfo},
    wifi6::{
        Ieee80211ElementHeCap, Ieee80211He6GhzCapa, Ieee80211HeMacCapInfo,
        Ieee80211HeMcsNssSupp, Ieee80211HePhyCapInfo, Ieee80211HePpeThreshold,
    },
    wifi7::{
        Ieee80211EhtMacCapInfo, Ieee80211EhtMcsNssSupp,
        Ieee80211EhtMcsNssSuppBw, Ieee80211EhtMcsNssSuppBw80And160,
        Ieee80211EhtMcsNssSuppMoreThan20Mhz, Ieee80211EhtMcsNssSuppOnly20Mhz,
        Ieee80211EhtPhyCapInfo, Ieee80211EhtPpeThres, Ieee80211ElementEhtCap,
    },
    wiphy::{
        Nl80211Band, Nl80211BandAttr, Nl80211BandIftypeAttr,
        Nl80211BandIftypeData, Nl80211BandType, Nl80211BandTypes,
        Nl80211BitrateAttr, Nl80211DfsState, Nl80211Frequency,
        Nl80211FrequencyAttr, Nl80211PacketPattern, Nl80211PacketPatternAttr,
        Nl80211PatternSupport, Nl80211TxPowerSetting, Nl80211WmmRule,
        Nl80211WowlanNetDetectMatch, Nl80211WowlanTcpAttr,
        Nl80211WowlanTcpDataSeq, Nl80211WowlanTcpDataToken,
        Nl80211WowlanTcpDataTokenFeature, Nl80211WowlanTcpSupport,
        Nl80211WowlanTrigger, Nl80211WowlanTriggerSupport,
    },
};
