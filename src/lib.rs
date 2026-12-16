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
mod message;
mod mlo;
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

pub use self::{
    attr::{
        Nl80211AclPolicy, Nl80211Attr, Nl80211RadarEvent, Nl80211RegRule,
        Nl80211RegRuleAttr, NL80211_ATTR_MLD_ADDR,
    },
    band::Ieee80211OperatingClass,
    channel::Nl80211ChannelWidth,
    command::Nl80211Command,
    connect::{
        Nl80211AuthType, Nl80211ExternalAuthAction, Nl80211UseMfp,
        Nl80211WpaVersions,
    },
    cqm::{Nl80211CqmAttr, Nl80211CqmRssiEvent, Nl80211CqmRssiThresholdEvent},
    eapol::{
        Ieee80211EapolEapFrame, Ieee80211EapolFrame, Ieee80211EapolKeyFrame,
        Ieee80211GtkKde, Ieee80211KeyData, Ieee80211KeyDataElement,
        Ieee80211MgmtKeyKde, Ieee80211Oci, Ieee80211TransitionDisable,
    },
    element::{
        ap_rsne_supports_ext_key_id, ap_rsne_supports_ocv,
        ap_rsnxe_supports_sae_h2e, ap_supports_btm,
        ap_supports_rm_neighbor_report, find_ie, find_ie_pos, ft_psk_ie_cipher,
        ft_psk_rsne_cipher, ft_sae_ext_key_ie_cipher,
        ft_sae_ext_key_rsne_cipher, ft_sae_ie_cipher, ft_sae_rsne_cipher,
        ie_at, owe_ie_cipher, parse_group_mgmt_cipher, rsne_first_pmkid,
        rsne_match_ignore_pmkid, rsne_set_ext_key_id, rsne_set_ocvc,
        sae_ext_key_ie_cipher, sae_ext_key_ie_with_pmkid_cipher, sae_ie_cipher,
        sae_ie_with_pmkid_cipher, sae_rsnxe, wpa2_ent_ie_cipher,
        wpa2_ent_sha256_ie_cipher, wpa2_psk_ie_cipher,
        wpa2_psk_ie_with_pmkid_cipher, wpa2_psk_sha256_ie_cipher,
        wpa2_psk_sha256_ie_with_pmkid_cipher, Ieee80211AkmSuite,
        Ieee80211CipherSuite, Ieee80211Element, Ieee80211ElementBuffer,
        Ieee80211ElementCountry, Ieee80211ElementCountryEnvironment,
        Ieee80211ElementCountryTriplet, Ieee80211ElementOperating,
        Ieee80211ElementRsn, Ieee80211ElementRsnExt, Ieee80211ElementSubBand,
        Ieee80211Elements, Ieee80211Pmkid, Ieee80211RateAndSelector,
        Ieee80211RsnCapabilities, Ieee80211RsnExtCapabilities,
        ELEMENT_ID_EXTENSION, ELEMENT_ID_EXT_CAPAB, ELEMENT_ID_FTIE,
        ELEMENT_ID_MDIE, ELEMENT_ID_RM_ENABLED_CAPAB, ELEMENT_ID_RSN,
        ELEMENT_ID_RSN_EXT,
    },
    event_status::{Ieee80211ReasonCode, Ieee80211StatusCode},
    ext_cap::{
        Ieee80211ExtendedCapability, Nl80211IfTypeExtCapa,
        Nl80211IfTypeExtCapas,
    },
    feature::{Nl80211ExtFeature, Nl80211Features},
    frame::{
        Ieee80211ActionFrame, Ieee80211ActionFrameBtmRequest,
        Ieee80211ActionFrameBtmResponse,
        Ieee80211ActionFrameNeighborReportRequest,
        Ieee80211ActionFrameNeighborReportResponse, Ieee80211ActionFrameOther,
        Ieee80211AssocRespFrame, Ieee80211AuthAlgorithm, Ieee80211AuthFrame,
        Ieee80211AuthFrameEppke, Ieee80211AuthFrameFastBssTransition,
        Ieee80211AuthFrameFilsPublicKey, Ieee80211AuthFrameFilsSharedKey,
        Ieee80211AuthFrameFilsSharedKeyPfs, Ieee80211AuthFrameIeee8021x,
        Ieee80211AuthFrameLeap, Ieee80211AuthFrameOpenSystem,
        Ieee80211AuthFrameOther, Ieee80211AuthFramePasn, Ieee80211AuthFrameSae,
        Ieee80211AuthFrameSharedKey, Ieee80211AuthFrameVendorSpecific,
        Ieee80211BtmCandidate, Ieee80211BtmRequest, Ieee80211BtmResponse,
        Ieee80211CapabilityInfo, Ieee80211Frame, Ieee80211FrameOther,
        Ieee80211FrameType, Ieee80211FrameTypeCtl, Ieee80211FrameTypeData,
        Ieee80211FrameTypeExt, Ieee80211FrameTypeMgmt,
        Ieee80211NeighborReportEntry, Ieee80211NeighborReportRequest,
        Ieee80211NeighborReportResponse, Nl80211IfaceFrameType,
    },
    ft::{
        Ieee80211ElementFastBssTransition, Ieee80211ElementMobilityDomain,
        Ieee80211FtCapabilities, Ieee80211FtGtkSubelement,
        Ieee80211FtMgmtKeySubelement, Ieee80211FtMicLength,
        Ieee80211FtSubelement,
    },
    iface::{
        Nl80211IfaceComb, Nl80211IfaceCombAttribute, Nl80211IfaceCombLimit,
        Nl80211IfaceCombLimitAttribute, Nl80211InterfaceType,
    },
    key::{Nl80211KeyAttr, Nl80211KeyDefaultType, Nl80211KeyType},
    mac::ETH_ALEN,
    message::Nl80211Message,
    mlo::Nl80211MloLink,
    rekey::Nl80211RekeyData,
    scan::{
        Nl80211BssInfo, Nl80211BssUseFor, Nl80211ScanFlags,
        Nl80211SchedScanMatch, Nl80211SchedScanMatchAttr, Nl80211SchedScanPlan,
        Nl80211SchedScanPlanAttr,
    },
    ssid::Nl80211Ssid,
    station::{
        Nl80211EhtGi, Nl80211EhtRuAllocation, Nl80211HeGi,
        Nl80211HeRuAllocation, Nl80211MeshPowerMode, Nl80211PeerLinkState,
        Nl80211RateInfo, Nl80211StationBssParam, Nl80211StationFlagUpdate,
        Nl80211StationFlags, Nl80211StationInfo,
    },
    stats::{NestedNl80211TidStats, Nl80211TidStats, Nl80211TransmitQueueStat},
    survey::Nl80211SurveyInfo,
    wifi4::{
        Ieee80211ElementHtCap, Ieee80211HtAMpduPara, Ieee80211HtAselCaps,
        Ieee80211HtCapabilityMask, Ieee80211HtCaps, Ieee80211HtExtendedCap,
        Ieee80211HtMcsInfo, Ieee80211HtTransmitBeamformingCaps,
        Ieee80211HtTxParameter, Nl80211HtWiphyChannelType,
    },
    wifi5::{
        Ieee80211ElementVhtCap, Ieee80211VhtCapInfo, Ieee80211VhtCapability,
        Ieee80211VhtMcsInfo,
    },
    wifi6::{
        Ieee80211ElementHeCap, Ieee80211He6GhzCapa, Ieee80211HeMacCapInfo,
        Ieee80211HeMcsNssSupp, Ieee80211HePhyCapInfo, Ieee80211HePpeThreshold,
    },
    wifi7::{
        Ieee80211EhtMacCapInfo, Ieee80211EhtMcsNssSupp,
        Ieee80211EhtMcsNssSuppBw, Ieee80211EhtMcsNssSuppMoreThan20Mhz,
        Ieee80211EhtMcsNssSuppOnly20Mhz, Ieee80211EhtPhyCapInfo,
        Ieee80211EhtPpeThres,
    },
    wiphy::{
        Nl80211Band, Nl80211BandIftypeAttr, Nl80211BandIftypeData,
        Nl80211BandInfo, Nl80211BandType, Nl80211BandTypes, Nl80211DfsState,
        Nl80211Frequency, Nl80211FrequencyInfo, Nl80211Rate, Nl80211WmmRule,
        Nl80211WowlanTcpTriggerSupport, Nl80211WowlanTriggerPatternSupport,
        Nl80211WowlanTriggersSupport, Nl80211WowlanWakeup,
    },
};
pub(crate) use self::{
    feature::Nl80211ExtFeatures, iface::Nl80211InterfaceTypes,
};
