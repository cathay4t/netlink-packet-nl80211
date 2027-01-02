// SPDX-License-Identifier: MIT

mod action;
mod assoc;
mod auth;
mod capability;
mod deauth;
mod disassoc;
mod header;

use netlink_packet_core::{
    append_u16, parse_u16, DecodeError, DefaultNla, EmitWriter, Emitable,
    EncodeError, ErrorContext, Nla, NlaBuffer, Parseable,
};

use self::header::parse_mgmt_frame;
pub use self::{
    action::{
        Ieee80211ActionFrame, Ieee80211ActionFrameBtmQuery,
        Ieee80211ActionFrameBtmRequest, Ieee80211ActionFrameBtmResponse,
        Ieee80211ActionFrameNeighborReportRequest,
        Ieee80211ActionFrameNeighborReportResponse, Ieee80211ActionFrameOther,
        Ieee80211BtmQuery, Ieee80211BtmQueryReason, Ieee80211BtmRequest,
        Ieee80211BtmRequestMode, Ieee80211BtmResponse, Ieee80211BtmStatusCode,
        Ieee80211NeighborReportRequest, Ieee80211NeighborReportResponse,
    },
    assoc::Ieee80211AssocRespFrame,
    auth::{
        Ieee80211AuthAlgorithm, Ieee80211AuthFrame, Ieee80211AuthFrameEppke,
        Ieee80211AuthFrameFastBssTransition, Ieee80211AuthFrameFilsPublicKey,
        Ieee80211AuthFrameFilsSharedKey, Ieee80211AuthFrameFilsSharedKeyPfs,
        Ieee80211AuthFrameIeee8021x, Ieee80211AuthFrameLeap,
        Ieee80211AuthFrameOpenSystem, Ieee80211AuthFrameOther,
        Ieee80211AuthFramePasn, Ieee80211AuthFrameSae,
        Ieee80211AuthFrameSharedKey, Ieee80211AuthFrameVendorSpecific,
    },
    capability::Ieee80211CapabilityInfo,
    deauth::Ieee80211DeauthFrame,
    disassoc::Ieee80211DisassocFrame,
    header::{Ieee80211FrameControlFlags, Ieee80211MgmtHeader},
};
use crate::{
    attr::NL80211_ATTR_FRAME_TYPE, bytes::emit_indexed_entry,
    Ieee80211ReasonCode, Nl80211Iftype,
};

/// A management frame whose subtype has no typed variant in
/// [`Ieee80211Frame`], or whose typed body is malformed.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Ieee80211FrameOther {
    /// MAC header.
    pub header: Ieee80211MgmtHeader,
    /// Frame body after the MAC header.
    body: Vec<u8>,
}

impl Ieee80211FrameOther {
    /// Create a management frame from its MAC header and frame body.
    pub fn new(header: Ieee80211MgmtHeader, body: Vec<u8>) -> Self {
        Self { header, body }
    }

    /// The frame body after the MAC header.
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211FrameOther {
    /// Parse a full IEEE 802.11 management frame, whatever its subtype.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let (header, body) = parse_mgmt_frame(buf.as_ref())?;
        Ok(Self::new(header, body.to_vec()))
    }
}

impl Emitable for Ieee80211FrameOther {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.header.emit_nested(out)?;
        out.extend_from_slice(&self.body);
        Ok(())
    }
}

/// A parsed IEEE 802.11 management frame, as carried by
/// `NL80211_ATTR_FRAME`.
///
/// Subtypes with a full-frame codec are typed variants; other subtypes and
/// malformed typed frames are kept losslessly in [`Other`](Self::Other).
/// Parsing fails on data shorter than the MAC header, or that does not
/// start with the Frame Control field of a protocol version 0 management
/// frame. `NL80211_CMD_CONTROL_PORT_FRAME` and
/// `NL80211_CMD_CONTROL_PORT_FRAME_TX_STATUS` carry control port frames,
/// not management frames, in `NL80211_ATTR_FRAME`: check the command
/// rather than rely on parsing to fail.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Ieee80211Frame {
    /// Association Response or Reassociation Response management frame.
    AssocResp(Ieee80211AssocRespFrame),
    /// Authentication management frame.
    Auth(Ieee80211AuthFrame),
    /// Deauthentication management frame.
    Deauth(Ieee80211DeauthFrame),
    /// Disassociation management frame.
    Disassoc(Ieee80211DisassocFrame),
    /// Action management frame.
    Action(Ieee80211ActionFrame),
    /// Any other management frame, with its raw body kept.
    Other(Ieee80211FrameOther),
}

impl Ieee80211Frame {
    /// The MAC header.
    pub fn header(&self) -> &Ieee80211MgmtHeader {
        match self {
            Self::AssocResp(frame) => &frame.header,
            Self::Auth(frame) => frame.header(),
            Self::Deauth(frame) => &frame.header,
            Self::Disassoc(frame) => &frame.header,
            Self::Action(frame) => frame.header(),
            Self::Other(frame) => &frame.header,
        }
    }

    /// The Reason Code field of a Deauthentication or Disassociation frame.
    ///
    /// Deauthentication and Disassociation frames carry the Reason Code field
    /// directly after the MAC header (IEEE 802.11-2024 §9.3.3.12 and
    /// §9.3.3.4). Frames of other subtypes, or frames too short to hold the
    /// field, return `None`.
    pub fn reason_code(&self) -> Option<Ieee80211ReasonCode> {
        let frame = match self {
            Self::Deauth(frame) => return Some(frame.reason_code),
            Self::Disassoc(frame) => return Some(frame.reason_code),
            Self::Other(frame) => frame,
            _ => return None,
        };
        if !matches!(
            frame.header.subtype,
            Ieee80211FrameTypeMgmt::Deauth | Ieee80211FrameTypeMgmt::Disassoc
        ) {
            return None;
        }
        match frame.body() {
            [first, second, ..] => {
                Some(u16::from_le_bytes([*first, *second]).into())
            }
            _ => None,
        }
    }
}

impl<T: AsRef<[u8]> + ?Sized> Parseable<T> for Ieee80211Frame {
    /// Parse a full IEEE 802.11 management frame.
    ///
    /// Unmodelled subtypes and malformed typed frames are returned as
    /// [`Other`](Self::Other) instead of being dropped.
    fn parse(buf: &T) -> Result<Self, DecodeError> {
        let data = buf.as_ref();
        let (header, body) = parse_mgmt_frame(data)?;
        let typed = match header.subtype {
            Ieee80211FrameTypeMgmt::AssocResp
            | Ieee80211FrameTypeMgmt::ReassocResp => {
                Ieee80211AssocRespFrame::parse(data)
                    .ok()
                    .map(Self::AssocResp)
            }
            Ieee80211FrameTypeMgmt::Auth => {
                Ieee80211AuthFrame::parse(data).ok().map(Self::Auth)
            }
            Ieee80211FrameTypeMgmt::Deauth => {
                Ieee80211DeauthFrame::parse(data).ok().map(Self::Deauth)
            }
            Ieee80211FrameTypeMgmt::Disassoc => {
                Ieee80211DisassocFrame::parse(data).ok().map(Self::Disassoc)
            }
            Ieee80211FrameTypeMgmt::Action => {
                Ieee80211ActionFrame::parse(data).ok().map(Self::Action)
            }
            _ => None,
        };
        Ok(typed.unwrap_or_else(|| {
            Self::Other(Ieee80211FrameOther::new(header, body.to_vec()))
        }))
    }
}

impl Emitable for Ieee80211Frame {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::AssocResp(frame) => frame.emit_nested(out),
            Self::Auth(frame) => frame.emit_nested(out),
            Self::Deauth(frame) => frame.emit_nested(out),
            Self::Disassoc(frame) => frame.emit_nested(out),
            Self::Action(frame) => frame.emit_nested(out),
            Self::Other(frame) => frame.emit_nested(out),
        }
    }
}

/// The management frame subtypes allowed on one interface type, an entry of
/// `NL80211_ATTR_TX_FRAME_TYPES` (subtypes userspace may transmit) or
/// `NL80211_ATTR_RX_FRAME_TYPES` (subtypes userspace may register to receive).
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub struct Nl80211IftypeFrameType {
    /// Interface type, carried as the attribute type of the entry.
    pub iftype: Nl80211Iftype,
    /// Frame types and unknown attributes in wire order.
    pub attributes: Vec<Nl80211IftypeFrameTypeAttr>,
}

impl Nl80211IftypeFrameType {
    pub fn new(
        iftype: Nl80211Iftype,
        attributes: Vec<Ieee80211FrameType>,
    ) -> Self {
        Self {
            iftype,
            attributes: attributes
                .into_iter()
                .map(Nl80211IftypeFrameTypeAttr::FrameType)
                .collect(),
        }
    }
}

impl Emitable for Nl80211IftypeFrameType {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        emit_indexed_entry(
            out,
            u32::from(self.iftype),
            self.attributes.as_slice(),
        )
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211IftypeFrameType {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            iftype: Nl80211Iftype::from(u32::from(buf.kind_bare())),
            attributes: Vec::parse(buf)?,
        })
    }
}

/// A child of an interface's RX or TX frame type list.
#[derive(Debug, PartialEq, Eq, Clone)]
#[non_exhaustive]
pub enum Nl80211IftypeFrameTypeAttr {
    FrameType(Ieee80211FrameType),
    Other(DefaultNla),
}

impl Nla for Nl80211IftypeFrameTypeAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::FrameType(frame) => frame.kind(),
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::FrameType(frame) => frame.emit_value(out),
            Self::Other(attr) => attr.emit_value(out),
        }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for Nl80211IftypeFrameTypeAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(match buf.kind_bare() {
            NL80211_ATTR_FRAME_TYPE => Self::FrameType(
                parse_u16(buf.value())
                    .context("Invalid NL80211_ATTR_FRAME_TYPE value")?
                    .into(),
            ),
            _ => Self::Other(DefaultNla::parse(buf)?),
        })
    }
}

const IEEE80211_FTYPE_MGMT: u8 = 0x00;
const IEEE80211_FTYPE_CTL: u8 = 0x04;
const IEEE80211_FTYPE_DATA: u8 = 0x08;
const IEEE80211_FTYPE_EXT: u8 = 0x0c;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211FrameType {
    Management(Ieee80211FrameTypeMgmt),
    Control(Ieee80211FrameTypeCtl),
    Data(Ieee80211FrameTypeData),
    Extension(Ieee80211FrameTypeExt),
    Other(u16),
}

impl Nla for Ieee80211FrameType {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        append_u16(out, u16::from(*self));
        Ok(())
    }

    fn kind(&self) -> u16 {
        NL80211_ATTR_FRAME_TYPE
    }
}

impl From<u16> for Ieee80211FrameType {
    fn from(d: u16) -> Self {
        let frame_type = (d & 0xf) as u8;
        let sub_type = d - frame_type as u16;
        match frame_type {
            IEEE80211_FTYPE_MGMT => {
                Self::Management(Ieee80211FrameTypeMgmt::from(sub_type))
            }
            IEEE80211_FTYPE_CTL => {
                Self::Control(Ieee80211FrameTypeCtl::from(sub_type))
            }
            IEEE80211_FTYPE_DATA => {
                Self::Data(Ieee80211FrameTypeData::from(sub_type))
            }
            IEEE80211_FTYPE_EXT => {
                Self::Extension(Ieee80211FrameTypeExt::from(sub_type))
            }
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211FrameType> for u16 {
    fn from(v: Ieee80211FrameType) -> u16 {
        match v {
            Ieee80211FrameType::Management(s) => {
                IEEE80211_FTYPE_MGMT as u16 | u16::from(s)
            }
            Ieee80211FrameType::Control(s) => {
                IEEE80211_FTYPE_CTL as u16 | u16::from(s)
            }
            Ieee80211FrameType::Data(s) => {
                IEEE80211_FTYPE_DATA as u16 | u16::from(s)
            }
            Ieee80211FrameType::Extension(s) => {
                IEEE80211_FTYPE_EXT as u16 | u16::from(s)
            }
            Ieee80211FrameType::Other(d) => d,
        }
    }
}

const IEEE80211_STYPE_ASSOC_REQ: u16 = 0x0000;
const IEEE80211_STYPE_ASSOC_RESP: u16 = 0x0010;
const IEEE80211_STYPE_REASSOC_REQ: u16 = 0x0020;
const IEEE80211_STYPE_REASSOC_RESP: u16 = 0x0030;
const IEEE80211_STYPE_PROBE_REQ: u16 = 0x0040;
const IEEE80211_STYPE_PROBE_RESP: u16 = 0x0050;
const IEEE80211_STYPE_TIMING_ADV: u16 = 0x0060;
const IEEE80211_STYPE_BEACON: u16 = 0x0080;
const IEEE80211_STYPE_ATIM: u16 = 0x0090;
const IEEE80211_STYPE_DISASSOC: u16 = 0x00A0;
const IEEE80211_STYPE_AUTH: u16 = 0x00B0;
const IEEE80211_STYPE_DEAUTH: u16 = 0x00C0;
const IEEE80211_STYPE_ACTION: u16 = 0x00D0;
const IEEE80211_STYPE_ACTION_NO_ACK: u16 = 0x00E0;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211FrameTypeMgmt {
    AssocReq,
    AssocResp,
    ReassocReq,
    ReassocResp,
    ProbeReq,
    ProbeResp,
    TimingAdvertisement,
    Beacon,
    Atim,
    Disassoc,
    Auth,
    Deauth,
    Action,
    ActionNoAck,
    Other(u16),
}

impl From<u16> for Ieee80211FrameTypeMgmt {
    fn from(d: u16) -> Self {
        match d {
            IEEE80211_STYPE_ASSOC_REQ => Self::AssocReq,
            IEEE80211_STYPE_ASSOC_RESP => Self::AssocResp,
            IEEE80211_STYPE_REASSOC_REQ => Self::ReassocReq,
            IEEE80211_STYPE_REASSOC_RESP => Self::ReassocResp,
            IEEE80211_STYPE_PROBE_REQ => Self::ProbeReq,
            IEEE80211_STYPE_PROBE_RESP => Self::ProbeResp,
            IEEE80211_STYPE_TIMING_ADV => Self::TimingAdvertisement,
            IEEE80211_STYPE_BEACON => Self::Beacon,
            IEEE80211_STYPE_ATIM => Self::Atim,
            IEEE80211_STYPE_DISASSOC => Self::Disassoc,
            IEEE80211_STYPE_AUTH => Self::Auth,
            IEEE80211_STYPE_DEAUTH => Self::Deauth,
            IEEE80211_STYPE_ACTION => Self::Action,
            IEEE80211_STYPE_ACTION_NO_ACK => Self::ActionNoAck,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211FrameTypeMgmt> for u16 {
    fn from(v: Ieee80211FrameTypeMgmt) -> u16 {
        match v {
            Ieee80211FrameTypeMgmt::AssocReq => IEEE80211_STYPE_ASSOC_REQ,
            Ieee80211FrameTypeMgmt::AssocResp => IEEE80211_STYPE_ASSOC_RESP,
            Ieee80211FrameTypeMgmt::ReassocReq => IEEE80211_STYPE_REASSOC_REQ,
            Ieee80211FrameTypeMgmt::ReassocResp => IEEE80211_STYPE_REASSOC_RESP,
            Ieee80211FrameTypeMgmt::ProbeReq => IEEE80211_STYPE_PROBE_REQ,
            Ieee80211FrameTypeMgmt::ProbeResp => IEEE80211_STYPE_PROBE_RESP,
            Ieee80211FrameTypeMgmt::TimingAdvertisement => {
                IEEE80211_STYPE_TIMING_ADV
            }
            Ieee80211FrameTypeMgmt::Beacon => IEEE80211_STYPE_BEACON,
            Ieee80211FrameTypeMgmt::Atim => IEEE80211_STYPE_ATIM,
            Ieee80211FrameTypeMgmt::Disassoc => IEEE80211_STYPE_DISASSOC,
            Ieee80211FrameTypeMgmt::Auth => IEEE80211_STYPE_AUTH,
            Ieee80211FrameTypeMgmt::Deauth => IEEE80211_STYPE_DEAUTH,
            Ieee80211FrameTypeMgmt::Action => IEEE80211_STYPE_ACTION,
            Ieee80211FrameTypeMgmt::ActionNoAck => {
                IEEE80211_STYPE_ACTION_NO_ACK
            }
            Ieee80211FrameTypeMgmt::Other(d) => d,
        }
    }
}

const IEEE80211_STYPE_TRIGGER: u16 = 0x0020;
const IEEE80211_STYPE_TACK: u16 = 0x0030;
const IEEE80211_STYPE_BEAMFORMING_REPORT_POLL: u16 = 0x0040;
const IEEE80211_STYPE_VHT_HE_NDP_ANNOUNCEMENT: u16 = 0x0050;
const IEEE80211_STYPE_CTL_EXT: u16 = 0x0060;
const IEEE80211_STYPE_CTL_WRAPPER: u16 = 0x0070;
const IEEE80211_STYPE_BACK_REQ: u16 = 0x0080;
const IEEE80211_STYPE_BACK: u16 = 0x0090;
const IEEE80211_STYPE_PSPOLL: u16 = 0x00A0;
const IEEE80211_STYPE_RTS: u16 = 0x00B0;
const IEEE80211_STYPE_CTS: u16 = 0x00C0;
const IEEE80211_STYPE_ACK: u16 = 0x00D0;
const IEEE80211_STYPE_CFEND: u16 = 0x00E0;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211FrameTypeCtl {
    Trigger,
    Tack,
    BeamformingReportPoll,
    VhtHeNdpAnnouncement,
    CtlExt,
    ControlWrapper,
    BackReq,
    Back,
    Pspoll,
    Rts,
    Cts,
    Ack,
    Cfend,
    Other(u16),
}

impl From<u16> for Ieee80211FrameTypeCtl {
    fn from(d: u16) -> Self {
        match d {
            IEEE80211_STYPE_TRIGGER => Self::Trigger,
            IEEE80211_STYPE_TACK => Self::Tack,
            IEEE80211_STYPE_BEAMFORMING_REPORT_POLL => {
                Self::BeamformingReportPoll
            }
            IEEE80211_STYPE_VHT_HE_NDP_ANNOUNCEMENT => {
                Self::VhtHeNdpAnnouncement
            }
            IEEE80211_STYPE_CTL_EXT => Self::CtlExt,
            IEEE80211_STYPE_CTL_WRAPPER => Self::ControlWrapper,
            IEEE80211_STYPE_BACK_REQ => Self::BackReq,
            IEEE80211_STYPE_BACK => Self::Back,
            IEEE80211_STYPE_PSPOLL => Self::Pspoll,
            IEEE80211_STYPE_RTS => Self::Rts,
            IEEE80211_STYPE_CTS => Self::Cts,
            IEEE80211_STYPE_ACK => Self::Ack,
            IEEE80211_STYPE_CFEND => Self::Cfend,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211FrameTypeCtl> for u16 {
    fn from(v: Ieee80211FrameTypeCtl) -> u16 {
        match v {
            Ieee80211FrameTypeCtl::Trigger => IEEE80211_STYPE_TRIGGER,
            Ieee80211FrameTypeCtl::Tack => IEEE80211_STYPE_TACK,
            Ieee80211FrameTypeCtl::BeamformingReportPoll => {
                IEEE80211_STYPE_BEAMFORMING_REPORT_POLL
            }
            Ieee80211FrameTypeCtl::VhtHeNdpAnnouncement => {
                IEEE80211_STYPE_VHT_HE_NDP_ANNOUNCEMENT
            }
            Ieee80211FrameTypeCtl::CtlExt => IEEE80211_STYPE_CTL_EXT,
            Ieee80211FrameTypeCtl::ControlWrapper => {
                IEEE80211_STYPE_CTL_WRAPPER
            }
            Ieee80211FrameTypeCtl::BackReq => IEEE80211_STYPE_BACK_REQ,
            Ieee80211FrameTypeCtl::Back => IEEE80211_STYPE_BACK,
            Ieee80211FrameTypeCtl::Pspoll => IEEE80211_STYPE_PSPOLL,
            Ieee80211FrameTypeCtl::Rts => IEEE80211_STYPE_RTS,
            Ieee80211FrameTypeCtl::Cts => IEEE80211_STYPE_CTS,
            Ieee80211FrameTypeCtl::Ack => IEEE80211_STYPE_ACK,
            Ieee80211FrameTypeCtl::Cfend => IEEE80211_STYPE_CFEND,
            Ieee80211FrameTypeCtl::Other(d) => d,
        }
    }
}

const IEEE80211_STYPE_DATA: u16 = 0x0000;
const IEEE80211_STYPE_EBCS_DATA: u16 = 0x0010;
const IEEE80211_STYPE_NULLFUNC: u16 = 0x0040;
const IEEE80211_STYPE_QOS_DATA: u16 = 0x0080;
const IEEE80211_STYPE_QOS_DATA_CFACK: u16 = 0x0090;
const IEEE80211_STYPE_QOS_DATA_CFPOLL: u16 = 0x00A0;
const IEEE80211_STYPE_QOS_DATA_CFACKPOLL: u16 = 0x00B0;
const IEEE80211_STYPE_QOS_NULLFUNC: u16 = 0x00C0;
const IEEE80211_STYPE_QOS_CFPOLL: u16 = 0x00E0;
const IEEE80211_STYPE_QOS_CFACKPOLL: u16 = 0x00F0;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211FrameTypeData {
    Data,
    EbcData,
    Nullfunc,
    QosData,
    QosDataCfack,
    QosDataCfpoll,
    QosDataCfackpoll,
    QosNullfunc,
    QosCfpoll,
    QosCfackpoll,
    Other(u16),
}

impl From<u16> for Ieee80211FrameTypeData {
    fn from(d: u16) -> Self {
        match d {
            IEEE80211_STYPE_DATA => Self::Data,
            IEEE80211_STYPE_EBCS_DATA => Self::EbcData,
            IEEE80211_STYPE_NULLFUNC => Self::Nullfunc,
            IEEE80211_STYPE_QOS_DATA => Self::QosData,
            IEEE80211_STYPE_QOS_DATA_CFACK => Self::QosDataCfack,
            IEEE80211_STYPE_QOS_DATA_CFPOLL => Self::QosDataCfpoll,
            IEEE80211_STYPE_QOS_DATA_CFACKPOLL => Self::QosDataCfackpoll,
            IEEE80211_STYPE_QOS_NULLFUNC => Self::QosNullfunc,
            IEEE80211_STYPE_QOS_CFPOLL => Self::QosCfpoll,
            IEEE80211_STYPE_QOS_CFACKPOLL => Self::QosCfackpoll,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211FrameTypeData> for u16 {
    fn from(v: Ieee80211FrameTypeData) -> u16 {
        match v {
            Ieee80211FrameTypeData::Data => IEEE80211_STYPE_DATA,
            Ieee80211FrameTypeData::EbcData => IEEE80211_STYPE_EBCS_DATA,
            Ieee80211FrameTypeData::Nullfunc => IEEE80211_STYPE_NULLFUNC,
            Ieee80211FrameTypeData::QosData => IEEE80211_STYPE_QOS_DATA,
            Ieee80211FrameTypeData::QosDataCfack => {
                IEEE80211_STYPE_QOS_DATA_CFACK
            }
            Ieee80211FrameTypeData::QosDataCfpoll => {
                IEEE80211_STYPE_QOS_DATA_CFPOLL
            }
            Ieee80211FrameTypeData::QosDataCfackpoll => {
                IEEE80211_STYPE_QOS_DATA_CFACKPOLL
            }
            Ieee80211FrameTypeData::QosNullfunc => IEEE80211_STYPE_QOS_NULLFUNC,
            Ieee80211FrameTypeData::QosCfpoll => IEEE80211_STYPE_QOS_CFPOLL,
            Ieee80211FrameTypeData::QosCfackpoll => {
                IEEE80211_STYPE_QOS_CFACKPOLL
            }
            Ieee80211FrameTypeData::Other(d) => d,
        }
    }
}

const IEEE80211_STYPE_DMG_BEACON: u16 = 0x0000;
const IEEE80211_STYPE_S1G_BEACON: u16 = 0x0010;

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
#[non_exhaustive]
pub enum Ieee80211FrameTypeExt {
    DmgBeacon,
    S1gBeacon,
    Other(u16),
}

impl From<u16> for Ieee80211FrameTypeExt {
    fn from(d: u16) -> Self {
        match d {
            IEEE80211_STYPE_DMG_BEACON => Self::DmgBeacon,
            IEEE80211_STYPE_S1G_BEACON => Self::S1gBeacon,
            _ => Self::Other(d),
        }
    }
}

impl From<Ieee80211FrameTypeExt> for u16 {
    fn from(v: Ieee80211FrameTypeExt) -> u16 {
        match v {
            Ieee80211FrameTypeExt::DmgBeacon => IEEE80211_STYPE_DMG_BEACON,
            Ieee80211FrameTypeExt::S1gBeacon => IEEE80211_STYPE_S1G_BEACON,
            Ieee80211FrameTypeExt::Other(d) => d,
        }
    }
}
